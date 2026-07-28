//! Credential protocol messages (Section 5 of `draft-jms-mole-protocols-00`).
//!
//! A credential protocol has two parts: *Redeem & Issue*, in which the Client
//! redeems an Endorsement and receives a Credential from the Moderator, and
//! *presentation*, in which the Client shows the Credential and receives an
//! update. Presentation and update happen in one exchange, following
//! `draft-meunier-privacypass-reverse-flow`.

use alloc::vec::Vec;

use crate::codec::{write_opaque_v, Decode, Encode, Message, Reader};
use crate::error::{Error, Result};
use crate::registry::{CredentialType, EndorsementType};

/// ```text
/// struct {
///   uint16 endorsement_type;
///   opaque endorsement_presentation<V>;
///   uint16 credential_type;
///   opaque issuance_request<V>;
/// } CredentialRequest;
/// ```
///
/// Sent in the `Authorization` header as the `credential-request` parameter.
///
/// With `endorsement_type` `0x0001` the `endorsement_presentation` field is
/// empty and the Moderator relies on its own trust establishment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequest {
    /// Endorsement protocol whose `Presentation` is carried below.
    pub endorsement_type: EndorsementType,
    /// The `Presentation` structure of the named endorsement type.
    pub endorsement_presentation: Vec<u8>,
    /// Credential protocol being requested.
    pub credential_type: CredentialType,
    /// The `IssuanceRequest` structure of the named credential type.
    pub issuance_request: Vec<u8>,
}

impl Encode for CredentialRequest {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.endorsement_type.0.to_be_bytes());
        write_opaque_v(&self.endorsement_presentation, out);
        out.extend_from_slice(&self.credential_type.0.to_be_bytes());
        write_opaque_v(&self.issuance_request, out);
    }
}

impl Decode for CredentialRequest {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            endorsement_type: EndorsementType(r.u16()?),
            endorsement_presentation: r.opaque_v_vec()?,
            credential_type: CredentialType(r.u16()?),
            issuance_request: r.opaque_v_vec()?,
        })
    }
}

impl Message for CredentialRequest {
    fn validate(&self) -> Result<()> {
        self.endorsement_type.check_wire()?;
        self.credential_type.check_wire()?;
        // "With endorsement_type 0x0001 it is empty, and the Moderator relies on
        // its own trust establishment."
        if self.endorsement_type == EndorsementType::MODERATOR_TRUST_ESTABLISHMENT
            && !self.endorsement_presentation.is_empty()
        {
            return Err(Error::MalformedHeader(
                "endorsement_presentation must be empty for endorsement_type 0x0001",
            ));
        }
        Ok(())
    }
}

/// ```text
/// struct {
///   uint16 credential_type;
///   opaque issuance_response<V>;
/// } CredentialResponse;
/// ```
///
/// Returned in the `Mole-Credential` response header as the `response` parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialResponse {
    /// Credential protocol being issued.
    pub credential_type: CredentialType,
    /// The `IssuanceResponse` structure of the named credential type.
    pub issuance_response: Vec<u8>,
}

impl Encode for CredentialResponse {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.credential_type.0.to_be_bytes());
        write_opaque_v(&self.issuance_response, out);
    }
}

impl Decode for CredentialResponse {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            credential_type: CredentialType(r.u16()?),
            issuance_response: r.opaque_v_vec()?,
        })
    }
}

impl Message for CredentialResponse {
    fn validate(&self) -> Result<()> {
        self.credential_type.check_wire()
    }
}

/// Anonymous Credit Tokens, credential type `0x0001` (Section 5.1).
///
/// An ACT credential is "an anonymous state machine: the Moderator can test a
/// predicate against the Credential's hidden state and update that state, without
/// learning the state or linking presentations." It is the only credential
/// protocol in the draft with **bound updates** — updates provably apply to the
/// credential that was presented (Section 9.2.1).
///
/// The `request`, `response`, `spend_proof`, and `refund` fields are defined in
/// `draft-schlesinger-cfrg-act`, which this crate does not implement.
///
/// # `Challenge` is undefined
///
/// Section 5.1.3 carries an explicit TODO: "the exact mapping between the spend
/// and refund operations of \[ACT\] and MoLE's predicate and update is not
/// settled. In particular, Challenge for this type must express the predicate and
/// the charged amount, and its contents are not yet defined." [`act::Challenge`]
/// is therefore an opaque passthrough, not a structure.
pub mod act {
    use super::{write_opaque_v, Decode, Encode, Message, Reader, Result, Vec};
    use crate::binding::ChallengeDigest;

    /// Credential type value for ACT.
    pub const CREDENTIAL_TYPE: super::CredentialType = super::CredentialType::ACT;

    /// Placeholder for the not-yet-defined ACT challenge.
    ///
    /// The draft says this must eventually "identify the predicate, including any
    /// public bound, and the update to apply". Until it does, the bytes are
    /// carried through verbatim so that challenge binding still works.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Challenge {
        /// Undefined-but-carried challenge octets.
        pub opaque: Vec<u8>,
    }

    impl Encode for Challenge {
        fn encode(&self, out: &mut Vec<u8>) {
            out.extend_from_slice(&self.opaque);
        }
    }

    impl Decode for Challenge {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                opaque: r.take_rest().to_vec(),
            })
        }
    }

    impl Message for Challenge {}

    /// ```text
    /// struct {
    ///   uint8 truncated_key_id;
    ///   opaque request<V>;
    /// } IssuanceRequest;
    /// ```
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct IssuanceRequest {
        /// Truncated identifier of the Moderator ACT key being used.
        pub truncated_key_id: u8,
        /// Defined in `[ACT]`.
        pub request: Vec<u8>,
    }

    impl Encode for IssuanceRequest {
        fn encode(&self, out: &mut Vec<u8>) {
            out.push(self.truncated_key_id);
            write_opaque_v(&self.request, out);
        }
    }

    impl Decode for IssuanceRequest {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                truncated_key_id: r.u8()?,
                request: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for IssuanceRequest {}

    /// ```text
    /// struct {
    ///   opaque response<V>;
    /// } IssuanceResponse;
    /// ```
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct IssuanceResponse {
        /// Defined in `[ACT]`.
        pub response: Vec<u8>,
    }

    impl Encode for IssuanceResponse {
        fn encode(&self, out: &mut Vec<u8>) {
            write_opaque_v(&self.response, out);
        }
    }

    impl Decode for IssuanceResponse {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                response: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for IssuanceResponse {}

    /// ```text
    /// struct {
    ///   opaque challenge_digest[32];
    ///   opaque key_id[32];
    ///   opaque spend_proof<V>;
    /// } PresentationAndUpdate;
    /// ```
    ///
    /// This is the one credential type that carries `challenge_digest`
    /// explicitly in its presentation.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PresentationAndUpdate {
        /// Binding to the challenge that triggered this presentation.
        pub challenge_digest: ChallengeDigest,
        /// Full identifier of the Moderator ACT key.
        pub key_id: [u8; 32],
        /// Defined in `[ACT]`.
        pub spend_proof: Vec<u8>,
    }

    impl Encode for PresentationAndUpdate {
        fn encode(&self, out: &mut Vec<u8>) {
            self.challenge_digest.encode(out);
            out.extend_from_slice(&self.key_id);
            write_opaque_v(&self.spend_proof, out);
        }
    }

    impl Decode for PresentationAndUpdate {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                challenge_digest: ChallengeDigest::decode(r)?,
                key_id: r.array::<32>()?,
                spend_proof: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for PresentationAndUpdate {}

    /// ```text
    /// struct {
    ///   opaque refund<V>;
    /// } Update;
    /// ```
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Update {
        /// Defined in `[ACT]`. Guaranteed to apply to the state that was
        /// presented.
        pub refund: Vec<u8>,
    }

    impl Encode for Update {
        fn encode(&self, out: &mut Vec<u8>) {
            write_opaque_v(&self.refund, out);
        }
    }

    impl Decode for Update {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                refund: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for Update {}
}

/// Privacy Pass with a Reverse Flow, credential type `0x0002` (Section 5.2).
///
/// "The Credential is a single privately verifiable Privacy Pass token... The
/// Credential encodes one bit: the Client either holds a valid token or it does
/// not."
///
/// # Anti-replay does not come from challenge binding
///
/// Section 5.2.2 is worth reading carefully: the token's own `challenge_digest`
/// field "is fixed when the token is issued, one exchange before it is presented,
/// and MUST equal the Moderator's constant `challenge_digest`. This binds the
/// token to the Moderator, not to the exchange that presents it. Anti-replay
/// therefore does not come from challenge binding: it comes from the token being
/// single-use. The Moderator MUST reject a token whose nonce it has already
/// seen."
///
/// See [`crate::moderator::NonceStore`].
pub mod reverse_flow {
    use super::{write_opaque_v, Decode, Encode, Error, Message, Reader, Result, Vec};

    /// Credential type value for Privacy Pass Reverse Flow.
    pub const CREDENTIAL_TYPE: super::CredentialType =
        super::CredentialType::PRIVACY_PASS_REVERSE_FLOW;

    // Section 5.2.1 defines no MoLE structures for Redeem & Issue: "IssuanceRequest
    // is a TokenRequest and IssuanceResponse is a TokenResponse, both as defined for
    // the configured token type in [PRIVACYPASS-PROTOCOLS]." Those bytes therefore
    // go into `CredentialRequest::issuance_request` and
    // `CredentialResponse::issuance_response` verbatim, and this module
    // deliberately defines no wrapper types for them.

    /// "`Challenge` is empty for this type. The challenge octets, and therefore
    /// `challenge_digest`, are constant for a given Moderator configuration."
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
    ///   opaque token<V>;
    ///   opaque token_request<V>;  /* TokenRequest */
    /// } PresentationAndUpdate;
    /// ```
    ///
    /// The `token` field carries a `Token` as defined in RFC 9577.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PresentationAndUpdate {
        /// An RFC 9577 `Token`, being spent.
        pub token: Vec<u8>,
        /// A `TokenRequest` for the replacement, per RFC 9578.
        pub token_request: Vec<u8>,
    }

    impl Encode for PresentationAndUpdate {
        fn encode(&self, out: &mut Vec<u8>) {
            write_opaque_v(&self.token, out);
            write_opaque_v(&self.token_request, out);
        }
    }

    impl Decode for PresentationAndUpdate {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                token: r.opaque_v_vec()?,
                token_request: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for PresentationAndUpdate {
        fn validate(&self) -> Result<()> {
            if self.token.is_empty() {
                return Err(Error::EmptyField("PresentationAndUpdate.token"));
            }
            Ok(())
        }
    }

    /// ```text
    /// struct {
    ///   opaque token_response<V>; /* TokenResponse */
    /// } Update;
    /// ```
    ///
    /// "If the Moderator's policy allows continued access, it returns an Update.
    /// If not, it returns an empty update and the Client is out of credentials."
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Update {
        /// A `TokenResponse` per RFC 9578, or empty to consume the Credential.
        pub token_response: Vec<u8>,
    }

    impl Encode for Update {
        fn encode(&self, out: &mut Vec<u8>) {
            write_opaque_v(&self.token_response, out);
        }
    }

    impl Decode for Update {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                token_response: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for Update {}
}

/// Budget Privacy Pass, credential type `0x0003` (Section 5.3).
///
/// "The Credential is a balance, represented as Privacy Pass tokens drawn from N
/// issuers operated by the same Moderator, where issuer `i` denominates `2^i`
/// units."
pub mod budget {
    use super::{write_opaque_v, Decode, Encode, Error, Message, Reader, Result, Vec};

    /// Credential type value for Budget Privacy Pass.
    pub const CREDENTIAL_TYPE: super::CredentialType = super::CredentialType::BUDGET_PRIVACY_PASS;

    /// ```text
    /// struct {
    ///   uint64 amount;
    /// } Challenge;
    /// ```
    ///
    /// # The amount is a policy constant, not a per-Client value
    ///
    /// "A Moderator MUST use the same amount for every Client under a policy:
    /// varying it partitions Clients."
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Challenge {
        /// Units to spend. Must be identical for every Client under a policy.
        pub amount: u64,
    }

    impl Encode for Challenge {
        fn encode(&self, out: &mut Vec<u8>) {
            out.extend_from_slice(&self.amount.to_be_bytes());
        }
    }

    impl Decode for Challenge {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self { amount: r.u64()? })
        }
    }

    impl Message for Challenge {}

    /// ```text
    /// struct {
    ///   opaque tokens<V>;         /* one or more Tokens */
    ///   opaque token_request<V>;  /* BatchTokenRequest */
    /// } PresentationAndUpdate;
    /// ```
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PresentationAndUpdate {
        /// One or more RFC 9577 `Token` structures, concatenated.
        pub tokens: Vec<u8>,
        /// A `BatchTokenRequest` per `draft-ietf-privacypass-batched-tokens`.
        pub token_request: Vec<u8>,
    }

    impl Encode for PresentationAndUpdate {
        fn encode(&self, out: &mut Vec<u8>) {
            write_opaque_v(&self.tokens, out);
            write_opaque_v(&self.token_request, out);
        }
    }

    impl Decode for PresentationAndUpdate {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                tokens: r.opaque_v_vec()?,
                token_request: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for PresentationAndUpdate {
        fn validate(&self) -> Result<()> {
            if self.tokens.is_empty() {
                // "one or more Tokens"
                return Err(Error::EmptyField("PresentationAndUpdate.tokens"));
            }
            Ok(())
        }
    }

    /// ```text
    /// struct {
    ///   opaque token_response<V>; /* BatchTokenResponse */
    /// } Update;
    /// ```
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Update {
        /// A `BatchTokenResponse` carrying change plus any policy adjustment.
        pub token_response: Vec<u8>,
    }

    impl Encode for Update {
        fn encode(&self, out: &mut Vec<u8>) {
            write_opaque_v(&self.token_response, out);
        }
    }

    impl Decode for Update {
        fn decode(r: &mut Reader<'_>) -> Result<Self> {
            Ok(Self {
                token_response: r.opaque_v_vec()?,
            })
        }
    }

    impl Message for Update {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn credential_request_round_trips() {
        let req = CredentialRequest {
            endorsement_type: EndorsementType::IHAT,
            endorsement_presentation: vec![0xAA, 0xBB],
            credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
            issuance_request: vec![0xCC],
        };
        let wire = req.to_wire().unwrap();
        assert_eq!(
            wire,
            vec![0x00, 0x02, 0x02, 0xAA, 0xBB, 0x00, 0x02, 0x01, 0xCC]
        );
        assert_eq!(CredentialRequest::from_wire(&wire).unwrap(), req);
    }

    #[test]
    fn moderator_trust_establishment_requires_empty_presentation() {
        let bad = CredentialRequest {
            endorsement_type: EndorsementType::MODERATOR_TRUST_ESTABLISHMENT,
            endorsement_presentation: vec![1],
            credential_type: CredentialType::ACT,
            issuance_request: vec![],
        };
        assert!(bad.to_wire().is_err());

        let good = CredentialRequest {
            endorsement_presentation: vec![],
            ..bad.clone()
        };
        assert!(good.to_wire().is_ok());
    }

    #[test]
    fn budget_challenge_is_big_endian() {
        let ch = budget::Challenge { amount: 1 };
        assert_eq!(ch.to_wire().unwrap(), vec![0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            budget::Challenge::from_wire(&[0, 0, 0, 0, 0, 0, 0, 1])
                .unwrap()
                .amount,
            1
        );
    }

    #[test]
    fn act_presentation_carries_the_digest_verbatim() {
        let digest = crate::binding::ChallengeDigest::new(b"challenge octets");
        let p = act::PresentationAndUpdate {
            challenge_digest: digest,
            key_id: [9u8; 32],
            spend_proof: vec![1, 2, 3],
        };
        let wire = p.to_wire().unwrap();
        assert_eq!(&wire[..32], digest.as_bytes());
        assert_eq!(act::PresentationAndUpdate::from_wire(&wire).unwrap(), p);
    }

    #[test]
    fn budget_presentation_requires_at_least_one_token() {
        let p = budget::PresentationAndUpdate {
            tokens: vec![],
            token_request: vec![1],
        };
        assert_eq!(
            p.to_wire().err(),
            Some(Error::EmptyField("PresentationAndUpdate.tokens"))
        );
    }

    #[test]
    fn reverse_flow_empty_update_means_credential_consumed() {
        let u = reverse_flow::Update {
            token_response: vec![],
        };
        let wire = u.to_wire().unwrap();
        assert_eq!(wire, vec![0x00]);
        assert!(reverse_flow::Update::from_wire(&wire)
            .unwrap()
            .token_response
            .is_empty());
    }
}
