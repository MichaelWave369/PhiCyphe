//! Experimental in-memory pocket sealing. No identity or durable key custody.
use crate::{Domain, DomainState, Mesh, PocketPath};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Wire magic, version 1, suite 1 (AES-256-GCM).
const HEADER: &[u8; 6] = b"PHIC\x01\x01";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const PREFIX_LEN: usize = HEADER.len() + NONCE_LEN;
pub const MAX_PLAINTEXT: usize = 1024 * 1024;
pub const MAX_SEALS_PER_KEY: u64 = 1 << 16;
const MAX_KEY_REFERENCE: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub enum SealError {
    Boundary(crate::Error),
    Inactive,
    AlreadyProvisioned,
    MissingKey,
    InvalidKeyReference,
    Entropy,
    Limit,
    Malformed,
    Authentication,
}

impl From<crate::Error> for SealError {
    fn from(error: crate::Error) -> Self {
        Self::Boundary(error)
    }
}

struct PocketKey {
    material: Zeroizing<[u8; 32]>,
    next_nonce: u64,
}

impl PocketKey {
    fn generate() -> Result<Self, SealError> {
        Self::generate_with(|bytes| getrandom::getrandom(bytes).map_err(|_| SealError::Entropy))
    }

    fn generate_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), SealError>,
    ) -> Result<Self, SealError> {
        let mut material = Zeroizing::new([0; 32]);
        fill(&mut material[..])?;
        Ok(Self {
            material,
            next_nonce: 0,
        })
    }

    fn cipher(&self) -> Result<Aes256Gcm, SealError> {
        Aes256Gcm::new_from_slice(&self.material[..]).map_err(|_| SealError::Authentication)
    }
}

/// The sole owner of a mesh and its ephemeral, non-exportable key registry.
/// A trusted caller holds this vault; this is NOT an identity/authorization service.
/// No key import, clone, serialization, or caller-selected nonce is provided.
pub struct SealVault {
    mesh: Mesh,
    keys: BTreeMap<PocketPath, PocketKey>,
}

impl SealVault {
    pub fn new(mesh: Mesh) -> Self {
        Self {
            mesh,
            keys: BTreeMap::new(),
        }
    }

    pub fn mesh(&self) -> &Mesh {
        &self.mesh
    }

    pub fn add_domain(&mut self, path: PocketPath, key_reference: String) -> Result<(), SealError> {
        validate_reference(&key_reference)?;
        let parent = path.parent().ok_or(crate::Error::InvalidPath)?;
        active_domain(&self.mesh, &parent)?;
        self.mesh.add(path, key_reference)?;
        Ok(())
    }

    pub fn provision(&mut self, path: &PocketPath) -> Result<(), SealError> {
        let domain = active_domain(&self.mesh, path)?;
        validate_reference(&domain.key_reference)?;
        if self.keys.contains_key(path) {
            return Err(SealError::AlreadyProvisioned);
        }
        self.keys.insert(path.clone(), PocketKey::generate()?);
        Ok(())
    }

    pub fn quarantine(&mut self, path: &PocketPath) -> Result<(), SealError> {
        self.mesh.quarantine(path)?;
        Ok(())
    }

    /// Rotation invalidates the old key (and ciphertext under it).
    /// Migration/recovery is intentionally not implemented. Provision explicitly afterward.
    pub fn rotate(&mut self, path: &PocketPath, key_reference: String) -> Result<(), SealError> {
        validate_reference(&key_reference)?;
        self.mesh.rotate(path, key_reference)?;
        self.keys.remove(path);
        Ok(())
    }

    pub fn retire(&mut self, path: &PocketPath) -> Result<(), SealError> {
        self.mesh.retire(path)?;
        self.keys.remove(path);
        Ok(())
    }

    /// Seals one object under an independently generated pocket key.
    /// The expected object ID must come from the trusted application, not the ciphertext.
    pub fn seal(
        &mut self,
        path: &PocketPath,
        object_id: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(SealError::Limit);
        }
        let domain = active_domain(&self.mesh, path)?;
        let aad = associated_data(domain, object_id);
        let key = self.keys.get_mut(path).ok_or(SealError::MissingKey)?;
        if key.next_nonce >= MAX_SEALS_PER_KEY {
            return Err(SealError::Limit);
        }
        let mut nonce = [0; NONCE_LEN];
        nonce[4..].copy_from_slice(&key.next_nonce.to_be_bytes());
        // Reserve BEFORE encryption; failed attempts never recycle a nonce.
        key.next_nonce += 1;
        let ciphertext = key
            .cipher()?
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SealError::Authentication)?;
        let mut wire = Vec::with_capacity(PREFIX_LEN + ciphertext.len());
        wire.extend_from_slice(HEADER);
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&ciphertext);
        Ok(wire)
    }

    /// Opens only the exact expected pocket/epoch/key reference/object context.
    /// Authentication failures never return plaintext. Replay is not prevented.
    pub fn open(
        &self,
        path: &PocketPath,
        object_id: &[u8; 32],
        wire: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        if !(PREFIX_LEN + TAG_LEN..=PREFIX_LEN + TAG_LEN + MAX_PLAINTEXT).contains(&wire.len())
            || !wire.starts_with(HEADER)
        {
            return Err(SealError::Malformed);
        }
        let domain = active_domain(&self.mesh, path)?;
        let aad = associated_data(domain, object_id);
        let key = self.keys.get(path).ok_or(SealError::MissingKey)?;
        key.cipher()?
            .decrypt(
                Nonce::from_slice(&wire[HEADER.len()..PREFIX_LEN]),
                Payload {
                    msg: &wire[PREFIX_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| SealError::Authentication)
    }
}

fn validate_reference(reference: &str) -> Result<(), SealError> {
    if reference.is_empty() || reference.len() > MAX_KEY_REFERENCE {
        return Err(SealError::InvalidKeyReference);
    }
    Ok(())
}

fn active_domain<'a>(mesh: &'a Mesh, path: &PocketPath) -> Result<&'a Domain, SealError> {
    let domain = mesh.get(path).ok_or(crate::Error::MissingDomain)?;
    if domain.state != DomainState::Active {
        return Err(SealError::Inactive);
    }
    let mut ancestor = path.parent();
    while let Some(parent) = ancestor {
        if mesh.get(&parent).ok_or(crate::Error::MissingDomain)?.state != DomainState::Active {
            return Err(SealError::Inactive);
        }
        ancestor = parent.parent();
    }
    Ok(domain)
}

fn associated_data(domain: &Domain, object_id: &[u8; 32]) -> Vec<u8> {
    let path = domain.path.canonical();
    let mut aad = b"PHICYPHE-SEAL-AAD-V1\0".to_vec();
    aad.extend_from_slice(HEADER);
    aad.extend_from_slice(&(path.len() as u32).to_be_bytes());
    aad.extend_from_slice(path.as_bytes());
    aad.extend_from_slice(&domain.epoch.to_be_bytes());
    aad.extend_from_slice(&(domain.key_reference.len() as u32).to_be_bytes());
    aad.extend_from_slice(domain.key_reference.as_bytes());
    aad.extend_from_slice(object_id);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    const OBJECT: [u8; 32] = [42; 32];

    fn fixture() -> (SealVault, PocketPath, PocketPath) {
        let mut vault = SealVault::new(Mesh::new("root".into()));
        let a = PocketPath::parse("3").unwrap();
        let b = PocketPath::parse("6").unwrap();
        vault.add_domain(a.clone(), "a".into()).unwrap();
        vault.add_domain(b.clone(), "b".into()).unwrap();
        vault.provision(&a).unwrap();
        vault.provision(&b).unwrap();
        (vault, a, b)
    }

    #[test]
    fn published_aes256_gcm_empty_message_vector() {
        // NIST GCM example, zero 256-bit key, zero 96-bit IV, empty AAD/message.
        let cipher = Aes256Gcm::new_from_slice(&[0; 32]).unwrap();
        let tag = cipher
            .encrypt(Nonce::from_slice(&[0; 12]), b"".as_ref())
            .unwrap();
        assert_eq!(
            tag,
            [
                0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
                0x73, 0x8b
            ]
        );
    }

    #[test]
    fn round_trip_and_object_binding() {
        let (mut vault, a, _) = fixture();
        let wire = vault.seal(&a, &OBJECT, b"synthetic fragment").unwrap();
        assert_eq!(
            vault.open(&a, &OBJECT, &wire).unwrap(),
            b"synthetic fragment"
        );
        assert_eq!(
            vault.open(&a, &[0; 32], &wire),
            Err(SealError::Authentication)
        );
    }

    #[test]
    fn independent_sibling_keys_and_context_binding() {
        let (mut vault, a, b) = fixture();
        let wire = vault.seal(&a, &OBJECT, b"fragment").unwrap();
        assert_eq!(
            vault.open(&b, &OBJECT, &wire),
            Err(SealError::Authentication)
        );
        // Even an accidental key collision would not make the path interchangeable.
        let same_key = Zeroizing::new(*vault.keys.get(&a).unwrap().material);
        vault.keys.get_mut(&b).unwrap().material = same_key;
        assert_eq!(
            vault.open(&b, &OBJECT, &wire),
            Err(SealError::Authentication)
        );
    }

    #[test]
    fn altered_wire_and_unknown_suite_fail_closed() {
        let (mut vault, a, _) = fixture();
        let wire = vault.seal(&a, &OBJECT, b"fragment").unwrap();
        for i in 0..wire.len() {
            let mut altered = wire.clone();
            altered[i] ^= 1;
            assert!(vault.open(&a, &OBJECT, &altered).is_err());
        }
        for n in 0..wire.len() {
            assert!(vault.open(&a, &OBJECT, &wire[..n]).is_err());
        }
    }

    #[test]
    fn nonce_counter_and_exhaustion() {
        let (mut vault, a, _) = fixture();
        let first = vault.seal(&a, &OBJECT, b"same").unwrap();
        let second = vault.seal(&a, &OBJECT, b"same").unwrap();
        assert_ne!(
            &first[HEADER.len()..PREFIX_LEN],
            &second[HEADER.len()..PREFIX_LEN]
        );
        assert_eq!(vault.provision(&a), Err(SealError::AlreadyProvisioned));
        vault.keys.get_mut(&a).unwrap().next_nonce = MAX_SEALS_PER_KEY - 1;
        vault.seal(&a, &OBJECT, b"last").unwrap();
        assert_eq!(vault.seal(&a, &OBJECT, b"overflow"), Err(SealError::Limit));
    }

    #[test]
    fn quarantine_blocks_subtree_but_not_sibling() {
        let (mut vault, a, b) = fixture();
        let child = a.child(1).unwrap();
        vault.add_domain(child.clone(), "child".into()).unwrap();
        vault.provision(&child).unwrap();
        let wire = vault.seal(&child, &OBJECT, b"child").unwrap();
        vault.quarantine(&a).unwrap();
        assert_eq!(vault.open(&child, &OBJECT, &wire), Err(SealError::Inactive));
        assert_eq!(vault.seal(&child, &OBJECT, b"x"), Err(SealError::Inactive));
        assert!(vault.seal(&b, &OBJECT, b"unaffected").is_ok());
    }

    #[test]
    fn rotation_drops_previous_key_without_reactivation() {
        let (mut vault, a, b) = fixture();
        let wire = vault.seal(&a, &OBJECT, b"old").unwrap();
        vault.rotate(&a, "new".into()).unwrap();
        assert_eq!(vault.open(&a, &OBJECT, &wire), Err(SealError::MissingKey));
        vault.provision(&a).unwrap();
        assert_eq!(
            vault.open(&a, &OBJECT, &wire),
            Err(SealError::Authentication)
        );
        vault.quarantine(&b).unwrap();
        vault.rotate(&b, "new-b".into()).unwrap();
        assert_eq!(vault.provision(&b), Err(SealError::Inactive));
    }

    #[test]
    fn entropy_failure_and_size_limits() {
        assert!(matches!(
            PocketKey::generate_with(|_| Err(SealError::Entropy)),
            Err(SealError::Entropy)
        ));
        let (mut vault, a, _) = fixture();
        assert_eq!(
            vault.seal(&a, &OBJECT, &vec![0; MAX_PLAINTEXT + 1]),
            Err(SealError::Limit)
        );
        assert_eq!(
            vault.open(
                &a,
                &OBJECT,
                &vec![0; PREFIX_LEN + TAG_LEN + MAX_PLAINTEXT + 1]
            ),
            Err(SealError::Malformed)
        );
    }
}
