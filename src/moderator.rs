//! Moderator-side state: nullifier freshness, token nonce replay, and the
//! dispatch that gives unknown credential types their required "ignore"
//! treatment.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::binding::ChallengeDigest;
use crate::crypto::{IhatVerifier, VerifiedEndorsement};
use crate::endorsement::Point;
use crate::error::{Error, Result};
use crate::registry::{CredentialType, EndorsementType};

/// Per-epoch store of spent endorsement nullifiers (Sections 4.1.3 and 6).
///
/// "The `endorsement_context` of IHAT and the `epoch` of Longfellow name the
/// epoch an Endorsement is granted in, which is also the window the Moderator's
/// nullifier store covers."
///
/// # Eviction re-admits spent Endorsements
///
/// Section 8 lists this as a security consideration: "the store is per epoch, and
/// a Moderator that evicts early re-admits spent Endorsements." This type
/// therefore has no capacity bound and no eviction. [`NullifierStore::rotate`]
/// clears it, and doing so is only correct when the epoch has genuinely ended.
#[derive(Debug, Clone)]
pub struct NullifierStore {
    epoch: Vec<u8>,
    seen: BTreeSet<Vec<u8>>,
}

impl NullifierStore {
    /// Creates a store covering `epoch`.
    #[must_use]
    pub fn new(epoch: impl Into<Vec<u8>>) -> Self {
        Self {
            epoch: epoch.into(),
            seen: BTreeSet::new(),
        }
    }

    /// The epoch this store covers.
    #[must_use]
    pub fn epoch(&self) -> &[u8] {
        &self.epoch
    }

    /// Number of nullifiers spent so far in this epoch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True when no nullifier has been spent yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Checks that `endorsement_context` names the current epoch.
    ///
    /// # Errors
    /// Returns [`Error::WrongEpoch`] otherwise.
    pub fn check_epoch(&self, endorsement_context: &[u8]) -> Result<()> {
        if endorsement_context == self.epoch.as_slice() {
            Ok(())
        } else {
            Err(Error::WrongEpoch)
        }
    }

    /// Records a nullifier, rejecting one already seen in this epoch.
    ///
    /// This is the check that makes an Endorsement single-use: "The Endorsement is
    /// spent: redeeming it again MUST fail check 2."
    ///
    /// # Errors
    /// Returns [`Error::NullifierAlreadySpent`] on a repeat.
    pub fn admit(&mut self, nullifier: &[u8]) -> Result<()> {
        if self.seen.insert(nullifier.to_vec()) {
            Ok(())
        } else {
            Err(Error::NullifierAlreadySpent)
        }
    }

    /// Starts a new epoch, discarding the previous epoch's nullifiers.
    ///
    /// Only sound once the previous epoch has ended; see the type-level note.
    pub fn rotate(&mut self, epoch: impl Into<Vec<u8>>) {
        self.epoch = epoch.into();
        self.seen.clear();
    }
}

/// Store of spent Privacy Pass token nonces.
///
/// For credential type `0x0002` the token's challenge binding is constant, so
/// "anti-replay therefore does not come from challenge binding: it comes from the
/// token being single-use. The Moderator MUST reject a token whose nonce it has
/// already seen." This store is that check, and it is separate from
/// [`NullifierStore`] because it is not scoped to an endorsement epoch.
#[derive(Debug, Clone, Default)]
pub struct NonceStore {
    seen: BTreeSet<Vec<u8>>,
}

impl NonceStore {
    /// A store with nothing spent.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a token nonce, rejecting one already seen.
    ///
    /// # Errors
    /// Returns [`Error::NullifierAlreadySpent`] on a repeat.
    pub fn admit(&mut self, nonce: &[u8]) -> Result<()> {
        if self.seen.insert(nonce.to_vec()) {
            Ok(())
        } else {
            Err(Error::NullifierAlreadySpent)
        }
    }

    /// Number of nonces spent.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True when nothing has been spent.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// What a Moderator does with a message whose type it read.
///
/// Section 3.1: "A recipient that does not recognize the type MUST ignore the
/// message." [`Disposition::Ignored`] is that outcome — it is deliberately not an
/// error, because an unknown type is not a protocol violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// The type is one this Moderator implements.
    Handled(CredentialType),
    /// The type is unrecognized and the message is ignored.
    ///
    /// Greased values land here, and so does anything else the Moderator does not
    /// implement — which is the point: the two are indistinguishable.
    Ignored,
}

/// A Moderator's view of which credential types it implements.
#[derive(Debug, Clone)]
pub struct Moderator {
    supported: Vec<CredentialType>,
    nullifiers: NullifierStore,
}

impl Moderator {
    /// Creates a Moderator supporting `supported` in the given epoch.
    #[must_use]
    pub fn new(supported: Vec<CredentialType>, epoch: impl Into<Vec<u8>>) -> Self {
        Self {
            supported,
            nullifiers: NullifierStore::new(epoch),
        }
    }

    /// The epoch nullifier store.
    #[must_use]
    pub fn nullifiers(&self) -> &NullifierStore {
        &self.nullifiers
    }

    /// Mutable access to the epoch nullifier store.
    pub fn nullifiers_mut(&mut self) -> &mut NullifierStore {
        &mut self.nullifiers
    }

    /// Decides how to treat a presentation's credential type.
    ///
    /// # Greasing is not special-cased
    ///
    /// This is a membership test against the types this Moderator actually
    /// implements. It never consults [`crate::registry::is_grease`], so a greased
    /// value takes exactly the same path as any other unimplemented type — which
    /// is what Section 3.2 requires: a Moderator "MUST NOT special-case the
    /// reserved list."
    #[must_use]
    pub fn dispatch(&self, credential_type: CredentialType) -> Disposition {
        if self.supported.contains(&credential_type) {
            Disposition::Handled(credential_type)
        } else {
            Disposition::Ignored
        }
    }

    /// Completes an IHAT redemption: verify, check the epoch, spend the nullifier.
    ///
    /// This is the full check list of Section 4.1.3 in order — the proof first,
    /// then `endorsement_context` names the current epoch, then the nullifier has
    /// not been seen before in this epoch.
    ///
    /// # Errors
    /// Propagates verification failure, [`Error::WrongEpoch`], or
    /// [`Error::NullifierAlreadySpent`].
    ///
    /// # Side channels
    /// Section 8 flags "distinguishing 'bad proof' from 'spent nullifier'" as a
    /// side channel to consider. The distinct error variants here are for the
    /// implementer; a deployment must not surface them to the Client.
    pub fn redeem<V: IhatVerifier>(
        &mut self,
        verifier: &V,
        presentation: &[u8],
        keys: &[Point],
        challenge_digest: &ChallengeDigest,
    ) -> Result<VerifiedEndorsement> {
        let endorsement = verifier.verify(presentation, keys, challenge_digest)?;
        self.nullifiers
            .check_epoch(&endorsement.endorsement_context)?;
        self.nullifiers.admit(&endorsement.nullifier)?;
        Ok(endorsement)
    }
}

/// The HTTP status a Moderator should use for a given outcome
/// (Section 6 of `draft-jms-mole-http-transport-00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeMode {
    /// "A 200 response MAY include a `WWW-Authenticate: Mole` challenge. This
    /// tells the Client that a later request can include a presentation, for
    /// example to get a higher limit or avoid other friction."
    Optional,
    /// "A 401 response with a `WWW-Authenticate: Mole` challenge means that the
    /// Moderator requires MoLE, or another acceptable authentication scheme,
    /// before serving the resource."
    Required,
    /// "A 403 response means that the Moderator understood the presented MoLE
    /// material but did not accept it under policy."
    RejectedUnderPolicy,
}

impl ChallengeMode {
    /// The HTTP status code for this outcome.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::Optional => 200,
            Self::Required => 401,
            Self::RejectedUnderPolicy => 403,
        }
    }

    /// Whether the response carries a `WWW-Authenticate: Mole` challenge.
    #[must_use]
    pub const fn carries_challenge(self) -> bool {
        matches!(self, Self::Optional | Self::Required)
    }
}

/// Whether an endorsement type requires a redemption at all.
///
/// Endorsement type `0x0001` means "the Moderator establishes trust in the Client
/// on its own, and no Endorsement is redeemed."
#[must_use]
pub const fn requires_redemption(ty: EndorsementType) -> bool {
    !matches!(ty.0, 0x0001)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::GREASE_CREDENTIAL_TYPES;
    use alloc::vec;

    #[test]
    fn nullifier_is_single_use_within_an_epoch() {
        let mut store = NullifierStore::new(b"epoch-1".to_vec());
        assert!(store.admit(b"nf-a").is_ok());
        assert_eq!(
            store.admit(b"nf-a").err(),
            Some(Error::NullifierAlreadySpent)
        );
        assert!(store.admit(b"nf-b").is_ok());
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn rotating_the_epoch_clears_the_store() {
        let mut store = NullifierStore::new(b"epoch-1".to_vec());
        store.admit(b"nf").unwrap();
        assert!(store.check_epoch(b"epoch-1").is_ok());
        assert_eq!(store.check_epoch(b"epoch-2").err(), Some(Error::WrongEpoch));

        store.rotate(b"epoch-2".to_vec());
        assert!(store.is_empty());
        assert!(store.check_epoch(b"epoch-2").is_ok());
        // The same nullifier is admissible again in the new epoch — which is why
        // early eviction re-admits spent Endorsements.
        assert!(store.admit(b"nf").is_ok());
    }

    #[test]
    fn greased_types_are_indistinguishable_from_other_unknown_types() {
        let m = Moderator::new(
            vec![CredentialType::PRIVACY_PASS_REVERSE_FLOW],
            b"e".to_vec(),
        );

        assert_eq!(
            m.dispatch(CredentialType::PRIVACY_PASS_REVERSE_FLOW),
            Disposition::Handled(CredentialType::PRIVACY_PASS_REVERSE_FLOW)
        );

        // Every greased value is ignored...
        for g in GREASE_CREDENTIAL_TYPES {
            assert_eq!(m.dispatch(g), Disposition::Ignored, "{:#06x}", g.0);
        }
        // ...and so is an arbitrary unassigned value that is not on the grease
        // list. The Moderator's behaviour is identical, which is the requirement.
        for other in [
            CredentialType(0x0004),
            CredentialType(0x1234),
            CredentialType(0xFF01),
        ] {
            assert_eq!(m.dispatch(other), Disposition::Ignored);
        }
    }

    #[test]
    fn nonce_store_rejects_replayed_tokens() {
        let mut store = NonceStore::new();
        assert!(store.admit(b"nonce").is_ok());
        assert_eq!(
            store.admit(b"nonce").err(),
            Some(Error::NullifierAlreadySpent)
        );
    }

    #[test]
    fn challenge_modes_map_to_status_codes() {
        assert_eq!(ChallengeMode::Optional.status(), 200);
        assert_eq!(ChallengeMode::Required.status(), 401);
        assert_eq!(ChallengeMode::RejectedUnderPolicy.status(), 403);
        assert!(ChallengeMode::Optional.carries_challenge());
        assert!(!ChallengeMode::RejectedUnderPolicy.carries_challenge());
    }

    #[test]
    fn type_0x0001_needs_no_redemption() {
        assert!(!requires_redemption(
            EndorsementType::MODERATOR_TRUST_ESTABLISHMENT
        ));
        assert!(requires_redemption(EndorsementType::IHAT));
        assert!(requires_redemption(EndorsementType::LONGFELLOW));
    }
}
