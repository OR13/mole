//! Endorsement protocol messages (Section 4 of `draft-jms-mole-protocols-00`).
//!
//! An endorsement protocol has two parts. The Client runs one or more
//! request/response exchanges with an Anchor and finalizes the result into an
//! Endorsement (the *grant*), then redeems that Endorsement at a Moderator,
//! proving it came from an Anchor in the Moderator's accepted set without
//! revealing which one.

use alloc::vec::Vec;

use crate::codec::{write_opaque_v, Decode, Encode, Message, Reader};
use crate::error::{Error, Result};
use crate::registry::EndorsementType;

/// A P-256 point in SEC1 compressed form.
///
/// ```text
/// opaque Point[33];
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Point(pub [u8; 33]);

/// A big-endian integer modulo the group order.
///
/// ```text
/// opaque Scalar[32];
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scalar(pub [u8; 32]);

/// ```text
/// struct {
///   uint16 endorsement_type;
///   opaque body<V>;
/// } EndorsementRequest;
/// ```
///
/// Carried as an HTTP POST body with media type
/// `application/mole-endorsement-request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndorsementRequest {
    /// Which endorsement protocol this message belongs to.
    pub endorsement_type: EndorsementType,
    /// Protocol-specific body; opaque at this layer.
    pub body: Vec<u8>,
}

impl Encode for EndorsementRequest {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.endorsement_type.0.to_be_bytes());
        write_opaque_v(&self.body, out);
    }
}

impl Decode for EndorsementRequest {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            endorsement_type: EndorsementType(r.u16()?),
            body: r.opaque_v_vec()?,
        })
    }
}

impl Message for EndorsementRequest {
    fn validate(&self) -> Result<()> {
        self.endorsement_type.check_wire()
    }
}

/// ```text
/// struct {
///   uint16 endorsement_type;
///   opaque body<V>;
/// } EndorsementResponse;
/// ```
///
/// Carried with media type `application/mole-endorsement-response`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndorsementResponse {
    /// Which endorsement protocol this message belongs to.
    pub endorsement_type: EndorsementType,
    /// Protocol-specific body; opaque at this layer.
    pub body: Vec<u8>,
}

impl Encode for EndorsementResponse {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.endorsement_type.0.to_be_bytes());
        write_opaque_v(&self.body, out);
    }
}

impl Decode for EndorsementResponse {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            endorsement_type: EndorsementType(r.u16()?),
            body: r.opaque_v_vec()?,
        })
    }
}

impl Message for EndorsementResponse {
    fn validate(&self) -> Result<()> {
        self.endorsement_type.check_wire()
    }
}

/// The media type of an [`EndorsementRequest`] body.
pub const ENDORSEMENT_REQUEST_MEDIA_TYPE: &str = "application/mole-endorsement-request";
/// The media type of an [`EndorsementResponse`] body.
pub const ENDORSEMENT_RESPONSE_MEDIA_TYPE: &str = "application/mole-endorsement-response";

/// Issuer-Hiding Anonymous Token, endorsement type `0x0002` (Section 4.1).
///
/// IHAT is a pairing-free, issuer-hiding endorsement scheme over P-256: the
/// Anchor blindly signs a Client-chosen nullifier, and the Client later proves
/// with a 1-of-n OR proof that its Endorsement verifies under one of the Anchor
/// keys the Moderator accepts.
///
/// # The cryptography is not specified yet
///
/// Section 4.1 defers every cryptographic operation to a `[CRYPTO]` document
/// ("MoLE Cryptography") that has not been published, and says: "Until that
/// document is complete, bodies in this section are opaque byte strings produced
/// and consumed by the functions named below." The draft also carries a TODO
/// noting that "IHAT is a placeholder name."
///
/// This module therefore models the message *structures*, which are specified,
/// and leaves `Prepare`/`Sign`/`RequestProof`/`Prove`/`Finalize`/`Present`/
/// `Verify` as the trait methods in [`crate::crypto`].
pub mod ihat {
    use super::{write_opaque_v, Decode, Encode, Error, Message, Point, Reader, Result, Vec};

    /// Endorsement type value for IHAT.
    pub const ENDORSEMENT_TYPE: super::EndorsementType = super::EndorsementType::IHAT;

    /// Number of request/response exchanges the grant requires (Section 9.1.1).
    pub const GRANT_EXCHANGES: usize = 2;

    /// The Moderator's challenge carries the set of Anchor keys it accepts.
    ///
    /// ```text
    /// struct {
    ///   Point keys<V>;      /* accepted Anchor public keys */
    /// } Challenge;
    /// ```
    ///
    /// # Order is normative
    ///
    /// "The order of keys is significant: OR-proof branches are matched to keys
    /// by position. Moderators MUST present the set in the order published in
    /// their configuration."
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Challenge {
        /// Accepted Anchor public keys, in the Moderator's published order.
        pub keys: Vec<Point>,
    }

    impl Encode for Challenge {
        fn encode(&self, out: &mut Vec<u8>) {
            let mut body = Vec::with_capacity(self.keys.len() * 33);
            for k in &self.keys {
                body.extend_from_slice(&k.0);
            }
            write_opaque_v(&body, out);
        }
    }

    impl Decode for Challenge {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                keys: r.vector_of::<33>()?.into_iter().map(Point).collect(),
            })
        }
    }

    impl Message for Challenge {}

    /// ```text
    /// struct {
    ///   opaque bytes<V>;    /* output of Present */
    /// } Presentation;
    /// ```
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Presentation {
        /// The output of `Present`, defined in `[CRYPTO]`.
        pub bytes: Vec<u8>,
    }

    impl Encode for Presentation {
        fn encode(&self, out: &mut Vec<u8>) {
            write_opaque_v(&self.bytes, out);
        }
    }

    impl Decode for Presentation {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                bytes: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for Presentation {
        fn validate(&self) -> Result<()> {
            if self.bytes.is_empty() {
                Err(Error::EmptyField("Presentation.bytes"))
            } else {
                Ok(())
            }
        }
    }
}

/// Longfellow, endorsement type `0x0003` (Section 4.2).
///
/// The Client proves in zero knowledge, using the scheme of
/// `draft-google-cfrg-libzk`, that it holds a valid credential from one of an
/// accepted set of issuers, without revealing which issuer or any attribute.
///
/// There is no grant exchange: the Client obtains its credential from the Anchor
/// out of band, through whatever legacy issuance that credential uses, and the
/// circuit is distributed out of band and identified by its hash.
///
/// # No proving system here
///
/// This crate does not implement the Longfellow prover or verifier. The
/// structures below are the wire format; proving and verifying are
/// [`crate::crypto::LongfellowVerifier`].
pub mod longfellow {
    use super::{write_opaque_v, Decode, Encode, Error, Message, Reader, Result, Vec};

    /// Endorsement type value for Longfellow.
    pub const ENDORSEMENT_TYPE: super::EndorsementType = super::EndorsementType::LONGFELLOW;

    /// This protocol needs no type-specific challenge content: "`Challenge` is
    /// empty. The accepted issuer set, circuit, and epoch come from
    /// configuration."
    ///
    /// Encodes to zero octets.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Challenge;

    impl Encode for Challenge {
        fn encode(&self, _out: &mut Vec<u8>) {}
    }

    impl Decode for Challenge {
        fn decode(_r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self)
        }
    }

    impl Message for Challenge {}

    /// ```text
    /// struct {
    ///   opaque circuit_id[32];
    ///   opaque nullifier<V>;
    ///   opaque proof<V>;
    /// } Presentation;
    /// ```
    ///
    /// The public inputs to the proof are the accepted issuer set, the epoch, the
    /// nullifier, and `challenge_digest`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Presentation {
        /// SHA-256 hash of the circuit both parties use.
        pub circuit_id: [u8; 32],
        /// Derived inside the circuit from a credential-bound secret and the
        /// current epoch, so one credential yields exactly one valid nullifier
        /// per epoch.
        pub nullifier: Vec<u8>,
        /// The zero-knowledge proof.
        pub proof: Vec<u8>,
    }

    impl Encode for Presentation {
        fn encode(&self, out: &mut Vec<u8>) {
            out.extend_from_slice(&self.circuit_id);
            write_opaque_v(&self.nullifier, out);
            write_opaque_v(&self.proof, out);
        }
    }

    impl Decode for Presentation {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                circuit_id: r.array::<32>()?,
                nullifier: r.opaque_v_vec()?,
                proof: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for Presentation {
        fn validate(&self) -> Result<()> {
            if self.nullifier.is_empty() {
                return Err(Error::EmptyField("Presentation.nullifier"));
            }
            if self.proof.is_empty() {
                return Err(Error::EmptyField("Presentation.proof"));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn endorsement_request_round_trips() {
        let msg = EndorsementRequest {
            endorsement_type: EndorsementType::IHAT,
            body: vec![1, 2, 3],
        };
        let wire = msg.to_wire().unwrap();
        assert_eq!(wire, vec![0x00, 0x02, 0x03, 1, 2, 3]);
        assert_eq!(EndorsementRequest::from_wire(&wire).unwrap(), msg);
    }

    #[test]
    fn reserved_endorsement_type_is_rejected_both_ways() {
        let msg = EndorsementRequest {
            endorsement_type: EndorsementType::RESERVED,
            body: vec![],
        };
        assert_eq!(msg.to_wire().err(), Some(Error::ReservedTypeOnWire));
        assert_eq!(
            EndorsementRequest::from_wire(&[0x00, 0x00, 0x00]).err(),
            Some(Error::ReservedTypeOnWire)
        );
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        assert_eq!(
            EndorsementRequest::from_wire(&[0x00, 0x02, 0x00, 0xFF]).err(),
            Some(Error::TrailingBytes(1))
        );
    }

    #[test]
    fn ihat_challenge_preserves_key_order() {
        let keys = vec![Point([0xAA; 33]), Point([0xBB; 33]), Point([0xCC; 33])];
        let ch = ihat::Challenge { keys: keys.clone() };
        let wire = ch.to_wire().unwrap();
        // 3 * 33 = 99 bytes, which needs a two-byte varint (99 > 63).
        assert_eq!(wire[0..2], [0x40, 0x63]);
        assert_eq!(ihat::Challenge::from_wire(&wire).unwrap().keys, keys);
    }

    #[test]
    fn ihat_challenge_rejects_ragged_key_vector() {
        // Length 34: not a multiple of 33.
        let mut wire = vec![0x22];
        wire.extend_from_slice(&[0u8; 34]);
        assert_eq!(
            ihat::Challenge::from_wire(&wire).err(),
            Some(Error::RaggedVector {
                len: 34,
                element_size: 33
            })
        );
    }

    #[test]
    fn longfellow_challenge_is_empty() {
        assert_eq!(longfellow::Challenge.to_wire().unwrap(), Vec::<u8>::new());
        assert!(longfellow::Challenge::from_wire(&[]).is_ok());
        assert_eq!(
            longfellow::Challenge::from_wire(&[0x00]).err(),
            Some(Error::TrailingBytes(1))
        );
    }

    #[test]
    fn longfellow_presentation_round_trips() {
        let p = longfellow::Presentation {
            circuit_id: [7u8; 32],
            nullifier: vec![1, 2],
            proof: vec![3, 4, 5],
        };
        let wire = p.to_wire().unwrap();
        assert_eq!(wire.len(), 32 + 1 + 2 + 1 + 3);
        assert_eq!(longfellow::Presentation::from_wire(&wire).unwrap(), p);
    }
}
