//! Challenge binding (Section 3.3 of `draft-jms-mole-protocols-00`).
//!
//! ```text
//! challenge_digest = SHA-256(challenge)
//! ```
//!
//! where `challenge` is "the challenge structure in its binary form: the octets
//! of its TLS-presentation encoding."
//!
//! The draft calls out the mistake to avoid: when a challenge arrives base64url
//! encoded in an HTTP header, "the Client first decodes it, then hashes the
//! resulting octets. The digest is never computed over the ASCII form."
//!
//! [`ChallengeDigest::from_base64url`] is the only base64-aware constructor, and
//! it decodes before hashing. There is deliberately no constructor that takes a
//! `&str` and hashes it directly.

use sha2::{Digest, Sha256};

use crate::codec::{Decode, Encode, Reader};
use crate::error::Result;
use crate::http::b64url_decode;

/// The 32-byte SHA-256 binding value that ties a redemption or presentation to
/// the challenge that triggered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChallengeDigest(pub [u8; 32]);

impl ChallengeDigest {
    /// Hashes the challenge's TLS-presentation octets.
    #[must_use]
    pub fn new(challenge_octets: &[u8]) -> Self {
        Self(Sha256::digest(challenge_octets).into())
    }

    /// Encodes a challenge structure, then hashes the result.
    pub fn of<T: Encode>(challenge: &T) -> Self {
        let mut octets = alloc::vec::Vec::new();
        challenge.encode(&mut octets);
        Self::new(&octets)
    }

    /// Decodes a base64url (unpadded) challenge from an HTTP header, then hashes
    /// the resulting octets.
    ///
    /// # Errors
    /// Returns [`crate::Error::Base64`] if the value is not valid base64url.
    pub fn from_base64url(value: &str) -> Result<Self> {
        Ok(Self::new(&b64url_decode(value)?))
    }

    /// The raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Encode for ChallengeDigest {
    fn encode(&self, out: &mut alloc::vec::Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for ChallengeDigest {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self(r.array::<32>()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::b64url_encode;

    #[test]
    fn digest_is_over_octets_not_ascii() {
        let challenge = [0x00u8, 0x02, 0x01, 0xFF];
        let ascii = b64url_encode(&challenge);

        let correct = ChallengeDigest::from_base64url(&ascii).unwrap();
        let wrong = ChallengeDigest::new(ascii.as_bytes());

        assert_eq!(correct, ChallengeDigest::new(&challenge));
        assert_ne!(
            correct, wrong,
            "hashing the ASCII form must not coincide with hashing the octets"
        );
    }

    #[test]
    fn known_answer_empty_challenge() {
        // SHA-256 of the empty string.
        let d = ChallengeDigest::new(&[]);
        assert_eq!(
            d.0,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
    }

    #[test]
    fn digest_round_trips_through_the_codec() {
        let d = ChallengeDigest::new(b"hello");
        let mut out = alloc::vec::Vec::new();
        d.encode(&mut out);
        assert_eq!(out.len(), 32);
        assert_eq!(ChallengeDigest::decode(&mut Reader::new(&out)).unwrap(), d);
    }
}
