//! Traits for the cryptographic operations the drafts name but do not define.
//!
//! # Why these are traits and not implementations
//!
//! Section 4.1 of `draft-jms-mole-protocols-00` specifies IHAT's message
//! *structures* and then defers every cryptographic operation:
//!
//! > The cryptographic operations, and the contents of every message body, are
//! > defined in \[CRYPTO\]. Until that document is complete, bodies in this
//! > section are opaque byte strings produced and consumed by the functions named
//! > below.
//!
//! `[CRYPTO]` ("MoLE Cryptography", `draft-authors-mole-crypto`) is cited with no
//! date in `draft-jms-mole-protocols-00`. It has since been written — the file
//! landed in the upstream repository on 15 July 2026 — but it is not on the IETF
//! Datatracker, is not submitted, and does not specify enough to implement
//! interoperably: the group is named only by a forward reference the architecture
//! draft does not satisfy, there are no domain separation tags, and there are no
//! test vectors. The draft additionally
//! notes that "IHAT is a placeholder name" and that the two grant exchanges still
//! need a correlation mechanism.
//!
//! `crypto::exp_ihat` (feature `exp-ihat`) implements the construction anyway, over
//! P-256, by following
//! [`ihat-rs`](https://github.com/Moderation-of-unLinkable-Endorsements/ihat-rs) —
//! the reference implementation published in the MoLE org by a draft author — rather
//! than the draft's prose. It settles the group, the DSTs, the encodings and both
//! Fiat–Shamir transcripts that the draft leaves open, and `interop/` cross-verifies
//! in both directions. It departs from the draft in five places, each an open issue.
//!
//! Longfellow (Section 4.2) similarly requires the proving system of
//! `draft-google-cfrg-libzk` plus an out-of-band circuit, and ACT (Section 5.1)
//! requires `draft-schlesinger-cfrg-act`.
//!
//! So the honest surface for this crate is: implement everything the drafts pin
//! down, and express the rest as the trait boundary a future `[CRYPTO]`
//! implementation plugs into. Nothing here fabricates a scheme.

use alloc::vec::Vec;

use crate::binding::ChallengeDigest;
use crate::endorsement::Point;
use crate::error::Result;

/// What a Moderator learns from a successfully verified endorsement redemption.
///
/// Verification "exposes `nf` and `endorsement_context`" and nothing else — in
/// particular, not which Anchor in the accepted set issued the Endorsement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEndorsement {
    /// The nullifier. Checked for freshness against the epoch's store.
    pub nullifier: Vec<u8>,
    /// Names the epoch the Endorsement was granted in.
    pub endorsement_context: Vec<u8>,
}

/// A source of random bytes.
///
/// Greasing and nullifier selection need randomness, but this crate takes no
/// dependency on an RNG so that callers can supply their platform's. Tests use a
/// deterministic implementation.
pub trait RandomSource {
    /// Fills `buf` with random bytes.
    fn fill_bytes(&mut self, buf: &mut [u8]);
}

/// The Anchor half of the IHAT grant (Section 4.1.2).
///
/// The grant takes two exchanges. The Anchor holds state between them; the draft
/// flags that this correlation is not yet specified ("Either \[CRYPTO\] adds a
/// session identifier to its messages or this document mandates connection
/// reuse").
pub trait IhatAnchor {
    /// Per-session state the Anchor keeps between the two exchanges.
    type State;

    /// `Sign(skA, body)` — first exchange. Returns the response body and the
    /// state needed for the second exchange.
    fn sign(&self, request_body: &[u8]) -> Result<(Vec<u8>, Self::State)>;

    /// `Prove(state, body)` — second exchange.
    fn prove(&self, state: Self::State, request_body: &[u8]) -> Result<Vec<u8>>;

    /// The Anchor's public key `pkA`, as published in its configuration.
    fn public_key(&self) -> Point;
}

/// The Client half of IHAT: grant, then redemption (Sections 4.1.2 and 4.1.3).
pub trait IhatClient {
    /// Client-side state carried across the grant exchanges.
    type State;
    /// A finalized Endorsement, holding at least a nullifier and the
    /// `endorsement_context` it was granted under.
    type Endorsement;

    /// `Prepare(pkA, endorsement_context)` — begins the grant.
    fn prepare(
        &mut self,
        anchor_public_key: &Point,
        endorsement_context: &[u8],
    ) -> Result<(Vec<u8>, Self::State)>;

    /// `RequestProof(state, body)` — second exchange request.
    fn request_proof(
        &mut self,
        state: Self::State,
        response_body: &[u8],
    ) -> Result<(Vec<u8>, Self::State)>;

    /// `Finalize(state, body)` — verifies the Anchor's commitment opening and
    /// produces an Endorsement.
    ///
    /// "If finalization fails, the Client MUST discard the session. It MUST NOT
    /// retry with the same state." Taking `state` by value enforces that at the
    /// type level.
    fn finalize(&mut self, state: Self::State, response_body: &[u8]) -> Result<Self::Endorsement>;

    /// `Present(endorsement, keys, challenge_digest)` — produces the redemption.
    ///
    /// "`Present` MUST bind `challenge_digest` into the proof transcript."
    ///
    /// `keys` is ordered, and the order is normative: OR-proof branches are
    /// matched to keys by position.
    fn present(
        &mut self,
        endorsement: &Self::Endorsement,
        keys: &[Point],
        challenge_digest: &ChallengeDigest,
    ) -> Result<Vec<u8>>;
}

/// The Moderator's IHAT verifier (Section 4.1.3).
pub trait IhatVerifier {
    /// `Verify(presentation, keys, challenge_digest)`.
    ///
    /// "`Verify` MUST fail when given any other `challenge_digest`."
    ///
    /// Verification alone does not complete redemption: the Moderator must also
    /// check that `endorsement_context` names the current epoch and that the
    /// nullifier is fresh. [`crate::moderator::Moderator::redeem`] does both.
    fn verify(
        &self,
        presentation: &[u8],
        keys: &[Point],
        challenge_digest: &ChallengeDigest,
    ) -> Result<VerifiedEndorsement>;
}

/// The Moderator's Longfellow verifier (Section 4.2.2).
///
/// "The public inputs to the proof are the accepted issuer set, the epoch, the
/// nullifier, and `challenge_digest`."
pub trait LongfellowVerifier {
    /// Verifies a proof against its exact public inputs.
    fn verify(
        &self,
        presentation: &crate::endorsement::longfellow::Presentation,
        accepted_issuers: &[Vec<u8>],
        epoch: &[u8],
        challenge_digest: &ChallengeDigest,
    ) -> Result<VerifiedEndorsement>;
}

#[cfg(feature = "exp-ihat")]
pub mod exp_ihat;
#[cfg(feature = "insecure-mock")]
pub mod insecure_mock;
