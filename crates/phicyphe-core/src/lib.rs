//! PhiCyphe Operation First Seal candidate.
//!
//! Experimental policy, topology and ephemeral authenticated encryption.
//! No real secrets should be stored or protected using this prototype alone.

pub mod seal;

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// A bounded recursive nine-way address. Digits 0..=8 correspond to pockets.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PocketPath(Vec<u8>);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPath,
    MissingDomain,
    DuplicateDomain,
    ParentMissing,
    PermissionDenied,
    Expired,
    WrongEpoch,
    InvalidQuorum,
    Revoked,
    IntegrityFailure,
    InvalidTransition,
}

impl PocketPath {
    pub const MAX_DEPTH: usize = 18;

    pub fn root() -> Self {
        Self(vec![])
    }

    pub fn parse(path: &str) -> Result<Self, Error> {
        if path.is_empty() {
            return Ok(Self::root());
        }
        let digits: Vec<u8> = path
            .split('.')
            .map(|v| {
                if v.len() != 1 {
                    return Err(Error::InvalidPath);
                }
                let c = v.as_bytes()[0];
                if !(b'0'..=b'8').contains(&c) {
                    return Err(Error::InvalidPath);
                }
                Ok(c - b'0')
            })
            .collect::<Result<_, _>>()?;
        if digits.len() > Self::MAX_DEPTH {
            return Err(Error::InvalidPath);
        }
        Ok(Self(digits))
    }

    pub fn child(&self, slot: u8) -> Result<Self, Error> {
        if slot > 8 || self.0.len() >= Self::MAX_DEPTH {
            return Err(Error::InvalidPath);
        }
        let mut p = self.0.clone();
        p.push(slot);
        Ok(Self(p))
    }

    pub fn parent(&self) -> Option<Self> {
        if self.0.is_empty() {
            None
        } else {
            Some(Self(self.0[..self.0.len() - 1].to_vec()))
        }
    }

    pub fn is_ancestor_of(&self, other: &Self) -> bool {
        self.0.len() < other.0.len() && other.0.starts_with(&self.0)
    }

    pub fn canonical(&self) -> String {
        self.0
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(".")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Operation {
    Read,
    Write,
    Compute,
    Reconstruct,
    Rotate,
    Delegate,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Capability {
    pub subject: String,
    pub domain: PocketPath,
    pub operations: BTreeSet<Operation>,
    pub epoch: u64,
    pub expires_at: u64,
    pub max_uses: u64,
    pub uses: u64,
    pub revoked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    pub subject: &'a str,
    pub domain: &'a PocketPath,
    pub operation: Operation,
    pub epoch: u64,
    pub timestamp: u64,
}

impl Capability {
    /// Checks *exact* domain authority. Parent or sibling authority is not implicit.
    pub fn authorize(&mut self, req: &Request<'_>) -> Result<(), Error> {
        if self.revoked {
            return Err(Error::Revoked);
        }
        if req.timestamp >= self.expires_at {
            return Err(Error::Expired);
        }
        if self.epoch != req.epoch {
            return Err(Error::WrongEpoch);
        }
        if self.subject != req.subject
            || &self.domain != req.domain
            || !self.operations.contains(&req.operation)
            || self.uses >= self.max_uses
        {
            return Err(Error::PermissionDenied);
        }
        self.uses = self.uses.checked_add(1).ok_or(Error::PermissionDenied)?;
        Ok(())
    }

    /// Delegation cannot expand the source authority's domain, operations, epoch or lifetime.
    /// The parent must explicitly possess the Delegate operation.
    pub fn delegate(
        &self,
        subject: String,
        domain: PocketPath,
        operations: BTreeSet<Operation>,
        expires_at: u64,
        max_uses: u64,
    ) -> Result<Self, Error> {
        if self.revoked
            || !self.operations.contains(&Operation::Delegate)
            || self.uses >= self.max_uses
            || self.domain != domain
            || expires_at > self.expires_at
            || max_uses == 0
            || max_uses > self.max_uses.saturating_sub(self.uses)
            || !operations.is_subset(&self.operations)
        {
            return Err(Error::PermissionDenied);
        }
        Ok(Self {
            subject,
            domain,
            operations,
            epoch: self.epoch,
            expires_at,
            max_uses,
            uses: 0,
            revoked: false,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainState {
    Active,
    Quarantined,
    Retired,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Domain {
    pub path: PocketPath,
    pub epoch: u64,
    pub state: DomainState,
    /// Human-readable reference to an external key custody provider. Never a secret.
    pub key_reference: String,
}

#[derive(Default)]
pub struct Mesh {
    domains: BTreeMap<PocketPath, Domain>,
}

impl Mesh {
    pub fn new(root_key_reference: String) -> Self {
        let root = PocketPath::root();
        let mut domains = BTreeMap::new();
        domains.insert(
            root.clone(),
            Domain {
                path: root,
                epoch: 0,
                state: DomainState::Active,
                key_reference: root_key_reference,
            },
        );
        Self { domains }
    }

    pub fn get(&self, path: &PocketPath) -> Option<&Domain> {
        self.domains.get(path)
    }

    pub fn add(&mut self, path: PocketPath, key_reference: String) -> Result<(), Error> {
        if self.domains.contains_key(&path) {
            return Err(Error::DuplicateDomain);
        }
        let parent = path.parent().ok_or(Error::InvalidPath)?;
        let ancestor = self.domains.get(&parent).ok_or(Error::ParentMissing)?;
        if ancestor.state != DomainState::Active {
            return Err(Error::InvalidTransition);
        }
        self.domains.insert(
            path.clone(),
            Domain {
                path,
                epoch: 0,
                state: DomainState::Active,
                key_reference,
            },
        );
        Ok(())
    }

    pub fn quarantine(&mut self, path: &PocketPath) -> Result<(), Error> {
        let d = self.domains.get_mut(path).ok_or(Error::MissingDomain)?;
        if d.state != DomainState::Active {
            return Err(Error::InvalidTransition);
        }
        d.state = DomainState::Quarantined;
        Ok(())
    }

    pub fn rotate(&mut self, path: &PocketPath, new_key_reference: String) -> Result<(), Error> {
        let d = self.domains.get_mut(path).ok_or(Error::MissingDomain)?;
        if d.state == DomainState::Retired {
            return Err(Error::InvalidTransition);
        }
        d.epoch = d.epoch.checked_add(1).ok_or(Error::InvalidTransition)?;
        d.key_reference = new_key_reference;
        // A quarantined domain does NOT automatically become active after rotation.
        Ok(())
    }

    pub fn activate(&mut self, path: &PocketPath) -> Result<(), Error> {
        let d = self.domains.get_mut(path).ok_or(Error::MissingDomain)?;
        if d.state != DomainState::Quarantined {
            return Err(Error::InvalidTransition);
        }
        // Activation requires a separate verification workflow in a future milestone.
        Err(Error::PermissionDenied)
    }

    pub fn retire(&mut self, path: &PocketPath) -> Result<(), Error> {
        if self.domains.keys().any(|p| path.is_ancestor_of(p)) {
            return Err(Error::InvalidTransition);
        }
        let d = self.domains.get_mut(path).ok_or(Error::MissingDomain)?;
        d.state = DomainState::Retired;
        Ok(())
    }
}

/// A strictly increasing, domain-separated hash-chain receipt.
/// Tamper-evident only: without signed checkpoints it is NOT tamper-proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub sequence: u64,
    pub event: String,
    pub previous: [u8; 32],
    pub hash: [u8; 32],
}

fn digest(seq: u64, event: &str, previous: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"PHICYPHE-RECEIPT-V1\0");
    h.update(seq.to_be_bytes());
    h.update(previous);
    h.update((event.len() as u64).to_be_bytes());
    h.update(event.as_bytes());
    h.finalize().into()
}

#[derive(Default)]
pub struct Ledger {
    entries: Vec<Receipt>,
}

impl Ledger {
    pub fn append(&mut self, event: impl Into<String>) -> Result<[u8; 32], Error> {
        let seq = u64::try_from(self.entries.len()).map_err(|_| Error::IntegrityFailure)?;
        let previous = self.entries.last().map(|e| e.hash).unwrap_or([0; 32]);
        let event = event.into();
        let hash = digest(seq, &event, &previous);
        self.entries.push(Receipt {
            sequence: seq,
            event,
            previous,
            hash,
        });
        Ok(hash)
    }

    pub fn entries(&self) -> &[Receipt] {
        &self.entries
    }

    pub fn verify(entries: &[Receipt]) -> Result<[u8; 32], Error> {
        let mut previous = [0u8; 32];
        for (i, entry) in entries.iter().enumerate() {
            let seq = u64::try_from(i).map_err(|_| Error::IntegrityFailure)?;
            if entry.sequence != seq
                || entry.previous != previous
                || entry.hash != digest(seq, &entry.event, &previous)
            {
                return Err(Error::IntegrityFailure);
            }
            previous = entry.hash;
        }
        Ok(previous)
    }
}

/// Simple availability predicate, NOT a secret sharing implementation.
pub fn quorum_satisfied(available: usize, required: usize, total: usize) -> Result<bool, Error> {
    if required == 0 || total == 0 || required > total || available > total {
        return Err(Error::InvalidQuorum);
    }
    Ok(available >= required)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ops(values: &[Operation]) -> BTreeSet<Operation> {
        values.iter().copied().collect()
    }
    fn cap() -> Capability {
        Capability {
            subject: "collaborator-1".into(),
            domain: PocketPath::parse("6.3").unwrap(),
            operations: ops(&[Operation::Read, Operation::Delegate]),
            epoch: 4,
            expires_at: 100,
            max_uses: 2,
            uses: 0,
            revoked: false,
        }
    }

    #[test]
    fn paths_are_canonical_and_bounded() {
        assert_eq!(PocketPath::parse("0.8.3").unwrap().canonical(), "0.8.3");
        assert_eq!(PocketPath::parse("").unwrap(), PocketPath::root());
        for p in ["9", "01", "0..1", ".1", "1.", "1/2", "a", "0.3.9"] {
            assert_eq!(PocketPath::parse(p), Err(Error::InvalidPath));
        }
        assert!(PocketPath::parse(&vec!["1"; 19].join(".")).is_err());
    }

    #[test]
    fn isolated_siblings_and_missing_parent() {
        let mut mesh = Mesh::new("root-key".into());
        let a = PocketPath::parse("6").unwrap();
        let b = PocketPath::parse("7").unwrap();
        mesh.add(a.clone(), "a-key".into()).unwrap();
        mesh.add(b.clone(), "b-key".into()).unwrap();
        mesh.quarantine(&a).unwrap();
        assert_eq!(mesh.get(&b).unwrap().state, DomainState::Active);
        assert_eq!(
            mesh.add(PocketPath::parse("3.2").unwrap(), "bad".into()),
            Err(Error::ParentMissing)
        );
    }

    #[test]
    fn cannot_create_under_quarantine_or_reactivate_without_evidence() {
        let mut mesh = Mesh::new("root".into());
        let a = PocketPath::parse("1").unwrap();
        mesh.add(a.clone(), "v1".into()).unwrap();
        mesh.quarantine(&a).unwrap();
        assert_eq!(
            mesh.add(PocketPath::parse("1.2").unwrap(), "v2".into()),
            Err(Error::InvalidTransition)
        );
        mesh.rotate(&a, "v2".into()).unwrap();
        assert_eq!(mesh.get(&a).unwrap().state, DomainState::Quarantined);
        assert_eq!(mesh.activate(&a), Err(Error::PermissionDenied));
    }

    #[test]
    fn no_implicit_parent_or_sibling_authority() {
        let mut c = cap();
        let sibling = PocketPath::parse("6.4").unwrap();
        let req = Request {
            subject: "collaborator-1",
            domain: &sibling,
            operation: Operation::Read,
            epoch: 4,
            timestamp: 1,
        };
        assert_eq!(c.authorize(&req), Err(Error::PermissionDenied));
        assert_eq!(c.uses, 0);
    }

    #[test]
    fn expiry_revocation_epoch_and_use_limits_fail_closed() {
        let mut c = cap();
        let p = c.domain.clone();
        let mut r = Request {
            subject: "collaborator-1",
            domain: &p,
            operation: Operation::Read,
            epoch: 4,
            timestamp: 1,
        };
        c.authorize(&r).unwrap();
        c.authorize(&r).unwrap();
        assert_eq!(c.authorize(&r), Err(Error::PermissionDenied));
        c.uses = 0;
        r.epoch = 5;
        assert_eq!(c.authorize(&r), Err(Error::WrongEpoch));
        r.epoch = 4;
        r.timestamp = 100;
        assert_eq!(c.authorize(&r), Err(Error::Expired));
        c.revoked = true;
        r.timestamp = 1;
        assert_eq!(c.authorize(&r), Err(Error::Revoked));
    }

    #[test]
    fn delegation_cannot_expand_authority() {
        let c = cap();
        assert!(c
            .delegate(
                "agent".into(),
                c.domain.clone(),
                ops(&[Operation::Read]),
                50,
                1
            )
            .is_ok());
        assert_eq!(
            c.delegate(
                "agent".into(),
                PocketPath::parse("6.4").unwrap(),
                ops(&[Operation::Read]),
                50,
                1
            ),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            c.delegate(
                "agent".into(),
                c.domain.clone(),
                ops(&[Operation::Write]),
                50,
                1
            ),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            c.delegate(
                "agent".into(),
                c.domain.clone(),
                ops(&[Operation::Read]),
                101,
                1
            ),
            Err(Error::PermissionDenied)
        );
    }

    #[test]
    fn receipt_replay_detects_modification_and_reordering() {
        let mut l = Ledger::default();
        l.append("domain:create:6").unwrap();
        let head = l.append("domain:quarantine:6").unwrap();
        assert_eq!(Ledger::verify(l.entries()), Ok(head));
        let mut damaged = l.entries().to_vec();
        damaged[0].event.push('!');
        assert_eq!(Ledger::verify(&damaged), Err(Error::IntegrityFailure));
        damaged = l.entries().to_vec();
        damaged.swap(0, 1);
        assert_eq!(Ledger::verify(&damaged), Err(Error::IntegrityFailure));
    }

    #[test]
    fn quorum_is_explicit_and_invalid_thresholds_fail() {
        assert_eq!(quorum_satisfied(6, 6, 9), Ok(true));
        assert_eq!(quorum_satisfied(5, 6, 9), Ok(false));
        assert_eq!(quorum_satisfied(9, 0, 9), Err(Error::InvalidQuorum));
    }

    #[test]
    fn retire_rejects_domains_with_descendants() {
        let mut m = Mesh::new("root".into());
        let a = PocketPath::parse("4").unwrap();
        m.add(a.clone(), "a".into()).unwrap();
        m.add(PocketPath::parse("4.2").unwrap(), "b".into())
            .unwrap();
        assert_eq!(m.retire(&a), Err(Error::InvalidTransition));
    }
}
