//! Experimental ML-KEM-768 provider boundary. Not an authenticated protocol.
//! Never use raw KEM output as an application key without a reviewed protocol.
#![forbid(unsafe_code)]

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, SharedSecret, ML_KEM_768};

pub const PUBLIC_KEY_BYTES: usize = 1184;
pub const CIPHERTEXT_BYTES: usize = 1088;
pub const SHARED_SECRET_BYTES: usize = 32;
const OFFER_HEADER: &[u8; 7] = b"PHIK\x01\x01\x01";
const RESPONSE_HEADER: &[u8; 7] = b"PHIK\x01\x01\x02";

#[derive(Debug, Eq, PartialEq)]
pub enum KemError {
    MalformedFrame,
    InvalidPublicKey,
    ProviderFailure,
}

/// Provider-owned secret erased on drop. Neither Clone nor Debug is exposed.
/// This is unconfirmed and unauthenticated, even after successful decapsulation.
pub struct UnconfirmedSecret(SharedSecret);

impl UnconfirmedSecret {
    fn new(secret: SharedSecret) -> Result<Self, KemError> {
        if secret.as_ref().len() != SHARED_SECRET_BYTES {
            return Err(KemError::ProviderFailure);
        }
        Ok(Self(secret))
    }

    /// Only for a future reviewed, authenticated key-establishment protocol.
    /// Not an AES key; callers must not log, persist or directly encrypt with it.
    pub fn as_bytes_for_protocol(&self) -> &[u8] {
        self.0.as_ref()
    }
}

/// A fresh, ephemeral recipient; no private-key export, import, Clone or Debug.
/// One decapsulation attempt consumes the recipient, including malformed input.
pub struct Recipient(DecapsulationKey);

impl Recipient {
    /// Generate an independent keypair using the provider's random source.
    pub fn generate() -> Result<Self, KemError> {
        DecapsulationKey::generate(&ML_KEM_768)
            .map(Self)
            .map_err(|_| KemError::ProviderFailure)
    }

    /// Public offer only. Distribution/authentication is the caller's responsibility.
    pub fn offer(&self) -> Result<Vec<u8>, KemError> {
        let public = self
            .0
            .encapsulation_key()
            .map_err(|_| KemError::ProviderFailure)?;
        let bytes = public.key_bytes().map_err(|_| KemError::ProviderFailure)?;
        frame(OFFER_HEADER, bytes.as_ref(), PUBLIC_KEY_BYTES)
    }

    /// Correctly sized modified ciphertext may yield an implicit rejection secret,
    /// not an error. Success does NOT establish peer identity or key confirmation.
    pub fn decapsulate(self, response: &[u8]) -> Result<UnconfirmedSecret, KemError> {
        let raw = parse_frame(response, RESPONSE_HEADER, CIPHERTEXT_BYTES)?;
        let secret = self
            .0
            .decapsulate(Ciphertext::from(raw))
            .map_err(|_| KemError::ProviderFailure)?;
        UnconfirmedSecret::new(secret)
    }
}

/// Encapsulate only to the exact ML-KEM-768 profile. No negotiation or fallback.
/// The offer must have been authenticated by an external protocol.
pub fn encapsulate(offer: &[u8]) -> Result<(Vec<u8>, UnconfirmedSecret), KemError> {
    let raw = parse_frame(offer, OFFER_HEADER, PUBLIC_KEY_BYTES)?;
    let public = EncapsulationKey::new(&ML_KEM_768, raw).map_err(|_| KemError::InvalidPublicKey)?;
    let (ciphertext, secret) = public
        .encapsulate()
        .map_err(|_| KemError::ProviderFailure)?;
    let response = frame(RESPONSE_HEADER, ciphertext.as_ref(), CIPHERTEXT_BYTES)?;
    Ok((response, UnconfirmedSecret::new(secret)?))
}

fn frame(header: &[u8; 7], raw: &[u8], expected: usize) -> Result<Vec<u8>, KemError> {
    if raw.len() != expected {
        return Err(KemError::ProviderFailure);
    }
    let mut result = Vec::with_capacity(header.len() + expected);
    result.extend_from_slice(header);
    result.extend_from_slice(raw);
    Ok(result)
}

fn parse_frame<'a>(
    wire: &'a [u8],
    header: &[u8; 7],
    expected: usize,
) -> Result<&'a [u8], KemError> {
    if wire.len() != header.len() + expected || !wire.starts_with(header) {
        return Err(KemError::MalformedFrame);
    }
    Ok(&wire[header.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER_LEN: usize = OFFER_HEADER.len();

    #[test]
    fn independent_parties_exchange_real_mlkem_secrets() {
        let recipient = Recipient::generate().unwrap();
        let offer = recipient.offer().unwrap();
        assert_eq!(offer.len(), HEADER_LEN + PUBLIC_KEY_BYTES);
        let (response, sender_secret) = encapsulate(&offer).unwrap();
        assert_eq!(response.len(), HEADER_LEN + CIPHERTEXT_BYTES);
        let recipient_secret = recipient.decapsulate(&response).unwrap();
        assert_eq!(
            sender_secret.as_bytes_for_protocol().len(),
            SHARED_SECRET_BYTES
        );
        assert!(sender_secret.as_bytes_for_protocol() == recipient_secret.as_bytes_for_protocol());
    }

    #[test]
    fn independent_recipients_do_not_share_keys() {
        let a = Recipient::generate().unwrap();
        let b = Recipient::generate().unwrap();
        let offer_a = a.offer().unwrap();
        let offer_b = b.offer().unwrap();
        assert_ne!(offer_a, offer_b);
        let (response, expected) = encapsulate(&offer_a).unwrap();
        let wrong = b.decapsulate(&response).unwrap();
        assert!(wrong.as_bytes_for_protocol() != expected.as_bytes_for_protocol());
        let right = a.decapsulate(&response).unwrap();
        assert!(right.as_bytes_for_protocol() == expected.as_bytes_for_protocol());
    }

    #[test]
    fn modified_ciphertext_is_implicitly_rejected() {
        let recipient = Recipient::generate().unwrap();
        let (mut response, sender_secret) = encapsulate(&recipient.offer().unwrap()).unwrap();
        response[HEADER_LEN] ^= 1;
        let rejected = recipient.decapsulate(&response).unwrap();
        assert!(rejected.as_bytes_for_protocol() != sender_secret.as_bytes_for_protocol());
    }

    #[test]
    fn malformed_offers_fail_without_fallback() {
        let recipient = Recipient::generate().unwrap();
        let offer = recipient.offer().unwrap();
        for i in 0..HEADER_LEN {
            let mut bad = offer.clone();
            bad[i] ^= 1;
            assert!(matches!(encapsulate(&bad), Err(KemError::MalformedFrame)));
        }
        for end in 0..offer.len() {
            assert!(matches!(
                encapsulate(&offer[..end]),
                Err(KemError::MalformedFrame)
            ));
        }
        let mut oversized = offer;
        oversized.push(0);
        assert!(matches!(
            encapsulate(&oversized),
            Err(KemError::MalformedFrame)
        ));
    }

    #[test]
    fn malformed_responses_fail_without_fallback() {
        let recipient = Recipient::generate().unwrap();
        let (response, _) = encapsulate(&recipient.offer().unwrap()).unwrap();
        for i in 0..HEADER_LEN {
            let mut bad = response.clone();
            bad[i] ^= 1;
            let r = Recipient::generate().unwrap();
            assert!(matches!(r.decapsulate(&bad), Err(KemError::MalformedFrame)));
        }
        let r = Recipient::generate().unwrap();
        assert!(matches!(
            r.decapsulate(&response[..response.len() - 1]),
            Err(KemError::MalformedFrame)
        ));
        let mut oversized = response;
        oversized.push(0);
        assert!(matches!(
            recipient.decapsulate(&oversized),
            Err(KemError::MalformedFrame)
        ));
    }

    #[test]
    fn noncanonical_public_key_is_rejected() {
        let offer = frame(OFFER_HEADER, &[255; PUBLIC_KEY_BYTES], PUBLIC_KEY_BYTES).unwrap();
        assert!(matches!(
            encapsulate(&offer),
            Err(KemError::InvalidPublicKey | KemError::ProviderFailure)
        ));
    }

    #[test]
    fn fresh_encapsulation_has_independent_secret() {
        let recipient = Recipient::generate().unwrap();
        let offer = recipient.offer().unwrap();
        let (a, secret_a) = encapsulate(&offer).unwrap();
        let (b, secret_b) = encapsulate(&offer).unwrap();
        assert_ne!(a, b);
        assert!(secret_a.as_bytes_for_protocol() != secret_b.as_bytes_for_protocol());
    }

    // Only prescribed PUBLIC sample private keys are imported in tests.
    // No runtime private-key import exists in this crate.
    fn run_vector(vector: &str) {
        let mut lines = vector.lines();
        let sk = decode_hex(lines.next().unwrap());
        let ct = decode_hex(lines.next().unwrap());
        let expected = decode_hex(lines.next().unwrap());
        assert_eq!(sk.len(), 2400);
        assert_eq!(ct.len(), CIPHERTEXT_BYTES);
        assert_eq!(expected.len(), SHARED_SECRET_BYTES);
        assert!(lines.next().is_none());
        let recipient = Recipient(DecapsulationKey::new(&ML_KEM_768, &sk).unwrap());
        let response = frame(RESPONSE_HEADER, &ct, CIPHERTEXT_BYTES).unwrap();
        let actual = recipient.decapsulate(&response).unwrap();
        assert!(actual.as_bytes_for_protocol() == expected);
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn nist_acvp_valid_decapsulation_tc86() {
        run_vector(include_str!("../vectors/nist-tc86.txt"));
    }

    #[test]
    fn nist_acvp_implicit_rejection_tc87() {
        run_vector(include_str!("../vectors/nist-tc87.txt"));
    }
}
