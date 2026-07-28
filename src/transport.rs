//! Transport-layer structures from `draft-jms-mole-http-transport-00`.
//!
//! These wrap the protocol messages of [`crate::endorsement`] and
//! [`crate::credential`] for carriage in HTTP header fields. The header encoding
//! itself is in [`crate::http`].

use alloc::vec::Vec;

use crate::codec::{
    decode_optional, encode_optional, write_opaque_v, Decode, Encode, Message, Reader,
};
use crate::error::{Error, Result};
use crate::registry::{CredentialType, EndorsementType};

/// An Anchor's challenge to a Client (Section 6.1.1).
///
/// ```text
/// struct {
///   uint16 endorsement_type;
///   opaque anchor_context<V>;
/// } EndorsementChallenge;
/// ```
///
/// Carried as `WWW-Authenticate: Mole challenge="...", realm="anchor"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndorsementChallenge {
    /// Endorsement protocol the Anchor offers.
    pub endorsement_type: EndorsementType,
    /// Carried into the first grant request as the endorsement type specifies.
    pub anchor_context: Vec<u8>,
}

impl Encode for EndorsementChallenge {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.endorsement_type.0.to_be_bytes());
        write_opaque_v(&self.anchor_context, out);
    }
}

impl Decode for EndorsementChallenge {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            endorsement_type: EndorsementType(r.u16()?),
            anchor_context: r.opaque_v_vec()?,
        })
    }
}

impl Message for EndorsementChallenge {
    fn validate(&self) -> Result<()> {
        self.endorsement_type.check_wire()
    }
}

/// A Moderator's issuance challenge (Section 6.2.1).
///
/// ```text
/// struct {
///   uint16 endorsement_type; // always present, see PROTOCOLS
///   opaque challenge<V>;
/// } ModeratorChallenge;
/// ```
///
/// The `challenge` field carries the `Challenge` structure of the named
/// endorsement type — for IHAT, [`crate::endorsement::ihat::Challenge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeratorChallenge {
    /// Endorsement protocol the Moderator will accept a redemption for.
    pub endorsement_type: EndorsementType,
    /// The endorsement type's `Challenge` structure, encoded.
    pub challenge: Vec<u8>,
}

impl Encode for ModeratorChallenge {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.endorsement_type.0.to_be_bytes());
        write_opaque_v(&self.challenge, out);
    }
}

impl Decode for ModeratorChallenge {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            endorsement_type: EndorsementType(r.u16()?),
            challenge: r.opaque_v_vec()?,
        })
    }
}

impl Message for ModeratorChallenge {
    fn validate(&self) -> Result<()> {
        self.endorsement_type.check_wire()
    }
}

/// The example refinement of [`ModeratorChallenge`] in Section 6.2.1.1.
///
/// ```text
/// struct {
///   opaque policy_context<V>; // Moderator-generated policy identifier
///   opaque anchor_set<V>; // Endorsement-type-specific Anchor material
/// } MoleModeratorChallenge;
/// ```
///
/// "In `MoleModeratorChallenge`, `anchor_set` is opaque. Clients MUST NOT assume
/// array semantics unless the endorsement type defines them."
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MoleModeratorChallenge {
    /// Moderator-generated policy identifier.
    pub policy_context: Vec<u8>,
    /// Endorsement-type-specific Anchor material. Opaque at this layer.
    pub anchor_set: Vec<u8>,
}

impl Encode for MoleModeratorChallenge {
    fn encode(&self, out: &mut Vec<u8>) {
        write_opaque_v(&self.policy_context, out);
        write_opaque_v(&self.anchor_set, out);
    }
}

impl Decode for MoleModeratorChallenge {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            policy_context: r.opaque_v_vec()?,
            anchor_set: r.opaque_v_vec()?,
        })
    }
}

impl Message for MoleModeratorChallenge {}

/// A Moderator's presentation challenge (Section 6.3.1).
///
/// ```text
/// struct {
///   uint16 credential_type; // always present, see PROTOCOLS
///   opaque challenge<V>;
/// } CredentialChallenge;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialChallenge {
    /// Credential protocol the Moderator expects a presentation for.
    pub credential_type: CredentialType,
    /// The credential type's `Challenge` structure, encoded.
    pub challenge: Vec<u8>,
}

impl Encode for CredentialChallenge {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.credential_type.0.to_be_bytes());
        write_opaque_v(&self.challenge, out);
    }
}

impl Decode for CredentialChallenge {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            credential_type: CredentialType(r.u16()?),
            challenge: r.opaque_v_vec()?,
        })
    }
}

impl Message for CredentialChallenge {
    fn validate(&self) -> Result<()> {
        self.credential_type.check_wire()
    }
}

/// The example refinement of [`CredentialChallenge`] in Section 6.3.1.1.
///
/// ```text
/// struct {
///   opaque moderator_uri<1..2^16-1>; // URI of the moderator
///   opaque presentation_context<V>;
/// } MoleCredentialChallenge;
/// ```
///
/// Note the classic TLS two-byte length header on `moderator_uri`, with a lower
/// bound of 1 — unlike the `<V>` fields elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoleCredentialChallenge {
    /// Names the endpoint where the Client runs Redeem & Issue if it holds no
    /// Credential.
    pub moderator_uri: Vec<u8>,
    /// Typically a [`MolePresentationContext`], encoded.
    pub presentation_context: Vec<u8>,
}

impl Encode for MoleCredentialChallenge {
    fn encode(&self, out: &mut Vec<u8>) {
        // Length is validated in `validate`; truncation here would be a bug.
        let len = u16::try_from(self.moderator_uri.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.moderator_uri);
        write_opaque_v(&self.presentation_context, out);
    }
}

impl Decode for MoleCredentialChallenge {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            moderator_uri: r.opaque_u16_nonempty("moderator_uri")?.to_vec(),
            presentation_context: r.opaque_v_vec()?,
        })
    }
}

impl Message for MoleCredentialChallenge {
    fn validate(&self) -> Result<()> {
        if self.moderator_uri.is_empty() {
            return Err(Error::EmptyField("moderator_uri"));
        }
        if self.moderator_uri.len() > usize::from(u16::MAX) {
            return Err(Error::FieldTooLong {
                field: "moderator_uri",
                len: self.moderator_uri.len(),
                max: usize::from(u16::MAX),
            });
        }
        Ok(())
    }
}

/// ```text
/// struct {
///   opaque policy_context<V>; // Moderator-generated policy identifier
///   opaque request_context<V>; // binding value, analogous to
///                              // redemption_context in RFC 9577
/// } MolePresentationContext;
/// ```
///
/// "In `MolePresentationContext`, `policy_context` identifies the Moderator
/// policy and accepted Anchor set used for this resource... The value MUST be
/// non-empty."
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MolePresentationContext {
    /// Identifies the Moderator policy and accepted Anchor set. MUST be
    /// non-empty.
    pub policy_context: Vec<u8>,
    /// Binds the presentation to a request, session, or time window. May be
    /// empty; "a non-empty value affects credential caching and replay handling."
    pub request_context: Vec<u8>,
}

impl Encode for MolePresentationContext {
    fn encode(&self, out: &mut Vec<u8>) {
        write_opaque_v(&self.policy_context, out);
        write_opaque_v(&self.request_context, out);
    }
}

impl Decode for MolePresentationContext {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            policy_context: r.opaque_v_vec()?,
            request_context: r.opaque_v_vec()?,
        })
    }
}

impl Message for MolePresentationContext {
    fn validate(&self) -> Result<()> {
        if self.policy_context.is_empty() {
            return Err(Error::EmptyField("policy_context"));
        }
        Ok(())
    }
}

/// A Client's presentation (Section 6.3.2).
///
/// ```text
/// struct {
///   uint16 credential_type; // always present, see PROTOCOLS
///   opaque presentation_and_update<V>;
/// } CredentialPresentation;
/// ```
///
/// Carried as `Authorization: Mole presentation="..."`.
///
/// A greased presentation is an ordinary value of this type whose
/// `credential_type` is one of [`crate::registry::GREASE_CREDENTIAL_TYPES`] and
/// whose body is random bytes; see [`crate::client::grease_presentation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialPresentation {
    /// Credential protocol being presented.
    pub credential_type: CredentialType,
    /// The credential type's `PresentationAndUpdate` structure, encoded.
    pub presentation_and_update: Vec<u8>,
}

impl Encode for CredentialPresentation {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.credential_type.0.to_be_bytes());
        write_opaque_v(&self.presentation_and_update, out);
    }
}

impl Decode for CredentialPresentation {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            credential_type: CredentialType(r.u16()?),
            presentation_and_update: r.opaque_v_vec()?,
        })
    }
}

impl Message for CredentialPresentation {
    fn validate(&self) -> Result<()> {
        self.credential_type.check_wire()
    }
}

/// A Moderator's post-presentation update (Section 6.3.3).
///
/// ```text
/// struct {
///   uint16 credential_type;
///   opaque update_response<V>;
/// } CredentialUpdate;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialUpdate {
    /// Credential protocol being updated.
    pub credential_type: CredentialType,
    /// The credential type's `Update` structure, encoded.
    pub update_response: Vec<u8>,
}

impl Encode for CredentialUpdate {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.credential_type.0.to_be_bytes());
        write_opaque_v(&self.update_response, out);
    }
}

impl Decode for CredentialUpdate {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            credential_type: CredentialType(r.u16()?),
            update_response: r.opaque_v_vec()?,
        })
    }
}

impl Message for CredentialUpdate {
    fn validate(&self) -> Result<()> {
        self.credential_type.check_wire()
    }
}

/// ```text
/// struct {
///   optional<CredentialUpdate> update;
/// } OptionalCredentialUpdate;
/// ```
///
/// "The Moderator MUST send `Mole-Credential` with the update parameter after a
/// presentation. It sets the update when the Credential remains usable after
/// presentation. It marks the update as absent to intentionally consume the
/// Credential."
///
/// Absent is therefore a meaningful signal, distinct from omitting the header.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OptionalCredentialUpdate(pub Option<CredentialUpdate>);

impl OptionalCredentialUpdate {
    /// An explicitly absent update: the Moderator consumed the Credential.
    #[must_use]
    pub const fn absent() -> Self {
        Self(None)
    }

    /// An update that keeps the Credential usable.
    #[must_use]
    pub const fn present(update: CredentialUpdate) -> Self {
        Self(Some(update))
    }

    /// True when the Moderator intentionally consumed the Credential.
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        self.0.is_none()
    }
}

impl Encode for OptionalCredentialUpdate {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_optional(self.0.as_ref(), out);
    }
}

impl Decode for OptionalCredentialUpdate {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self(decode_optional::<CredentialUpdate>(r)?))
    }
}

impl Message for OptionalCredentialUpdate {
    fn validate(&self) -> Result<()> {
        match &self.0 {
            Some(u) => u.validate(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn optional_update_absent_is_one_zero_octet() {
        let absent = OptionalCredentialUpdate::absent();
        assert_eq!(absent.to_wire().unwrap(), vec![0x00]);
        assert!(OptionalCredentialUpdate::from_wire(&[0x00])
            .unwrap()
            .is_absent());
    }

    #[test]
    fn optional_update_present_round_trips() {
        let u = OptionalCredentialUpdate::present(CredentialUpdate {
            credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
            update_response: vec![0xDE, 0xAD],
        });
        let wire = u.to_wire().unwrap();
        assert_eq!(wire, vec![0x01, 0x00, 0x02, 0x02, 0xDE, 0xAD]);
        assert_eq!(OptionalCredentialUpdate::from_wire(&wire).unwrap(), u);
    }

    #[test]
    fn optional_update_rejects_bad_presence_octet() {
        assert_eq!(
            OptionalCredentialUpdate::from_wire(&[0x02, 0x00, 0x02, 0x00]).err(),
            Some(Error::InvalidPresenceOctet(2))
        );
    }

    #[test]
    fn mole_credential_challenge_uses_two_byte_uri_length() {
        let ch = MoleCredentialChallenge {
            moderator_uri: b"https://moderator.example/mole".to_vec(),
            presentation_context: vec![],
        };
        let wire = ch.to_wire().unwrap();
        assert_eq!(&wire[0..2], &[0x00, 0x1E]); // 30 bytes
        assert_eq!(MoleCredentialChallenge::from_wire(&wire).unwrap(), ch);
    }

    #[test]
    fn mole_credential_challenge_rejects_empty_uri() {
        let ch = MoleCredentialChallenge {
            moderator_uri: vec![],
            presentation_context: vec![],
        };
        assert_eq!(ch.to_wire().err(), Some(Error::EmptyField("moderator_uri")));
        assert_eq!(
            MoleCredentialChallenge::from_wire(&[0x00, 0x00, 0x00]).err(),
            Some(Error::EmptyField("moderator_uri"))
        );
    }

    #[test]
    fn presentation_context_requires_policy_context() {
        let ctx = MolePresentationContext {
            policy_context: vec![],
            request_context: vec![1],
        };
        assert_eq!(
            ctx.to_wire().err(),
            Some(Error::EmptyField("policy_context"))
        );
    }
}
