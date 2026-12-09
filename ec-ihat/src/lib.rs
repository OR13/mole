//! Experimental MOLE Protocols -01 EC-IHAT grant and redemption adapter.
//!
//! Delegates cryptography to the pinned upstream implementation. This is not
//! an HTTP service, a credential issuer, or persistent replay protection. See
//! the package README for the trust and session storage boundaries.

use std::collections::BTreeSet;
use std::fmt;

use ec_ihat::{AnchorState, Backend, ClientState, DefaultBackend, Endorsement, Redemption};
use mole::binding::ChallengeDigest;
use mole::ec_ihat_draft01::{
    GrantChallenges, GrantCommitments, GrantRequest, GrantResponses, SessionId,
};
use mole::http_draft01::Challenge;

/// Public Anchor key in the pinned P256-SHA256 ciphersuite.
pub type AnchorPublicKey = ec_ihat::PublicKey<DefaultBackend>;
/// Secret Anchor key in the pinned P256-SHA256 ciphersuite.
pub type AnchorSecretKey = ec_ihat::SecretKey<DefaultBackend>;

/// Fixed MOLE redemption context for EC-IHAT (Protocols -01 §4.4.1).
pub const REDEMPTION_CONTEXT: &[u8] = b"MOLE-EC-IHAT-ctx_red-v1";

/// A wire or primitive failure, or a mismatch with the active exchange.
#[derive(Debug)]
pub enum Error {
    /// Invalid MOLE framing.
    Wire(mole::Error),
    /// Upstream EC-IHAT rejected the operation.
    Primitive(ec_ihat::Error),
    /// Randomness for the grant session was unavailable.
    Entropy,
    /// The batch count is inconsistent with the request or previous message.
    BatchSize,
    /// The second POST carries a different session identifier.
    Session,
    /// Wrong HTTP challenge operation, type, or decoded length.
    WrongChallenge,
    /// The supplied Anchor Set is empty, duplicated, or lacks the issuing key.
    AnchorSet,
    /// The accepted Anchor Set is for a different issuance epoch.
    IssuanceContext,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(error) => write!(f, "invalid grant wire body: {error}"),
            Self::Primitive(error) => write!(f, "EC-IHAT operation rejected: {error}"),
            Self::Entropy => f.write_str("grant session randomness unavailable"),
            Self::BatchSize => f.write_str("incorrect grant batch size"),
            Self::Session => f.write_str("wrong grant session"),
            Self::WrongChallenge => f.write_str("not a 32-byte EC-IHAT redemption challenge"),
            Self::AnchorSet => f.write_str("invalid or mismatched Anchor Set"),
            Self::IssuanceContext => f.write_str("wrong issuance context"),
        }
    }
}

impl std::error::Error for Error {}

impl From<mole::Error> for Error {
    fn from(error: mole::Error) -> Self {
        Self::Wire(error)
    }
}

impl From<ec_ihat::Error> for Error {
    fn from(error: ec_ihat::Error) -> Self {
        Self::Primitive(error)
    }
}

/// Result of an operation in this adapter.
pub type Result<T> = std::result::Result<T, Error>;

/// One single-use Anchor batch. Do not serialize or clone its state.
///
/// A real server must reserve each identifier uniquely, allow only one atomic
/// claim, and keep its tombstone through session expiry. This in-process value
/// prevents reuse of the same Rust state, not duplicate processing by servers.
pub struct AnchorGrant<'a> {
    key: &'a AnchorSecretKey,
    session_id: SessionId,
    states: Vec<AnchorState>,
}

impl<'a> AnchorGrant<'a> {
    /// Produces the first response after caller policy has approved
    /// `approved_count` sessions. Never grants more than the requested count.
    pub fn begin(
        key: &'a AnchorSecretKey,
        ctx_iss: &[u8],
        request: GrantRequest,
        approved_count: u16,
    ) -> Result<(GrantCommitments, Self)> {
        if approved_count == 0 || approved_count > request.count() {
            return Err(Error::BatchSize);
        }
        let seed = DefaultBackend::generate_seed().map_err(|_| Error::Entropy)?;
        let mut session_id = [0; 32];
        session_id.copy_from_slice(&seed[..32]);
        let mut messages = Vec::with_capacity(usize::from(approved_count));
        let mut states = Vec::with_capacity(usize::from(approved_count));
        for _ in 0..approved_count {
            let (state, commitment) = ec_ihat::commit::<DefaultBackend>(ctx_iss)?;
            states.push(state);
            messages.push(commitment.to_bytes());
        }
        Ok((
            GrantCommitments {
                session_id,
                messages,
            },
            Self {
                key,
                session_id,
                states,
            },
        ))
    }

    /// Extracts only the session ID prefix for an atomic lookup and claim.
    /// This is not a validation of the rest of the challenge message.
    pub fn session_for(body: &[u8]) -> Result<SessionId> {
        Ok(mole::codec::Reader::new(body).array()?)
    }

    /// Consumes the claimed batch even if decoding or any response fails.
    /// No partial response is returned. Claim before invoking this method.
    pub fn respond(self, request_body: &[u8]) -> Result<GrantResponses> {
        let request = GrantChallenges::from_wire(request_body)?;
        if request.session_id != self.session_id {
            return Err(Error::Session);
        }
        if request.messages.len() != self.states.len() {
            return Err(Error::BatchSize);
        }
        let messages = self
            .states
            .into_iter()
            .zip(&request.messages)
            .map(|(state, message)| {
                let challenge = ec_ihat::ChallengeMessage::from_bytes(message)?;
                Ok(ec_ihat::respond(self.key, state, &challenge)?.to_bytes())
            })
            .collect::<Result<_>>()?;
        Ok(GrantResponses { messages })
    }
}

/// The Client's intended grant before receiving the first response.
pub struct ClientGrant {
    key: AnchorPublicKey,
    ctx_iss: Vec<u8>,
    request: GrantRequest,
}

impl ClientGrant {
    /// Creates an exchange using one configured Anchor key and issuance epoch.
    #[must_use]
    pub fn new(key: AnchorPublicKey, ctx_iss: &[u8], request: GrantRequest) -> Self {
        Self {
            key,
            ctx_iss: ctx_iss.to_vec(),
            request,
        }
    }

    /// Processes the first grant response and returns the second request.
    /// A partial or invalid batch never produces any usable pending state.
    pub fn challenge(self, response_body: &[u8]) -> Result<(GrantChallenges, PendingGrant)> {
        let response = GrantCommitments::from_wire(response_body)?;
        if response.messages.len() > usize::from(self.request.count()) {
            return Err(Error::BatchSize);
        }
        let mut messages = Vec::with_capacity(response.messages.len());
        let mut states = Vec::with_capacity(response.messages.len());
        for bytes in &response.messages {
            let commitment = ec_ihat::CommitMessage::from_bytes(bytes)?;
            let (state, challenge) =
                ec_ihat::challenge(&self.key, &self.ctx_iss, REDEMPTION_CONTEXT, &commitment)?;
            states.push(state);
            messages.push(challenge.to_bytes());
        }
        let pending = PendingGrant {
            key: self.key,
            ctx_iss: self.ctx_iss,
            states,
        };
        Ok((
            GrantChallenges {
                session_id: response.session_id,
                messages,
            },
            pending,
        ))
    }
}

/// Single-use Client state for the second response to the same HTTP exchange.
pub struct PendingGrant {
    key: AnchorPublicKey,
    ctx_iss: Vec<u8>,
    states: Vec<ClientState>,
}

impl PendingGrant {
    /// Consumes every Client state. On any failure all Endorsements are
    /// discarded, including any finalized earlier in the same batch.
    pub fn finish(self, response_body: &[u8]) -> Result<Vec<IssuedEndorsement>> {
        let response = GrantResponses::from_wire(response_body)?;
        if response.messages.len() != self.states.len() {
            return Err(Error::BatchSize);
        }
        let anchor_key = self.key.to_bytes();
        self.states
            .into_iter()
            .zip(response.messages)
            .map(|(state, message)| {
                let response = ec_ihat::ResponseMessage::from_bytes(&message)?;
                let endorsement = ec_ihat::finalize(&self.key, state, &response)?;
                Ok(IssuedEndorsement {
                    anchor_key,
                    ctx_iss: self.ctx_iss.clone(),
                    endorsement,
                })
            })
            .collect()
    }
}

/// One issued Endorsement with its Anchor key and issuance context.
pub struct IssuedEndorsement {
    anchor_key: [u8; 33],
    ctx_iss: Vec<u8>,
    endorsement: Endorsement,
}

/// The ordered set of keys a Moderator accepts under a single issuance epoch.
pub struct AcceptedSet<'a> {
    /// Opaque issuance context agreed for these keys.
    pub ctx_iss: &'a [u8],
    /// Ordered keys from the same accepted set.
    pub keys: &'a [AnchorPublicKey],
}

impl AcceptedSet<'_> {
    fn validate(&self) -> Result<()> {
        let mut seen = BTreeSet::new();
        if self.keys.is_empty() || !self.keys.iter().all(|key| seen.insert(key.to_bytes())) {
            return Err(Error::AnchorSet);
        }
        Ok(())
    }
}

/// The exact decoded bytes of a Moderator's EC-IHAT redemption challenge.
pub struct RedemptionChallenge([u8; 32]);

impl RedemptionChallenge {
    /// Constructs the value a Moderator issued and still accepts under its policy.
    /// This does not check ownership, freshness, or origin.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Checks the HTTP operation, endorsement type, and exact decoded size.
    pub fn from_http(field: &Challenge) -> Result<Self> {
        let Challenge::Redeem(payload) = field else {
            return Err(Error::WrongChallenge);
        };
        if payload.type_id.get() != 2 {
            return Err(Error::WrongChallenge);
        }
        Ok(Self(
            payload
                .bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::WrongChallenge)?,
        ))
    }

    fn digest(&self) -> ChallengeDigest {
        ChallengeDigest::new(&self.0)
    }
}

impl IssuedEndorsement {
    /// Consumes the Endorsement and encodes an upstream redemption for a
    /// matching issuance epoch, accepted Anchor Set and decoded challenge.
    pub fn redeem(
        self,
        accepted: &AcceptedSet<'_>,
        challenge: &RedemptionChallenge,
    ) -> Result<Vec<u8>> {
        if self.ctx_iss != accepted.ctx_iss {
            return Err(Error::IssuanceContext);
        }
        accepted.validate()?;
        let index = accepted
            .keys
            .iter()
            .position(|key| key.to_bytes() == self.anchor_key)
            .ok_or(Error::AnchorSet)?;
        Ok(ec_ihat::redeem(
            accepted.keys,
            index,
            self.endorsement,
            accepted.ctx_iss,
            REDEMPTION_CONTEXT,
            challenge.digest().as_bytes(),
        )?
        .to_bytes())
    }
}

/// A verified nullifier in the matching issuance epoch.
///
/// This value is *not* a permission to issue a Credential: the caller must
/// atomically check and record it in the correct Moderator replay scope first.
#[derive(Debug, PartialEq, Eq)]
pub struct ScopedNullifier<'a> {
    /// Issuance context from the verified Anchor Set.
    pub ctx_iss: &'a [u8],
    /// Upstream verified nullifier.
    pub bytes: [u8; 32],
}

/// Verifies against one accepted Anchor Set and one already validated
/// Moderator challenge. No state is consumed here. Do not use a challenge
/// echoed by the Client as the Moderator's source of truth.
pub fn verify_redemption<'a>(
    wire: &[u8],
    accepted: &AcceptedSet<'a>,
    challenge: &RedemptionChallenge,
) -> Result<ScopedNullifier<'a>> {
    accepted.validate()?;
    let redemption = Redemption::from_bytes(wire, accepted.keys.len())?;
    let bytes = ec_ihat::verify_redemption(
        accepted.keys,
        &redemption,
        accepted.ctx_iss,
        REDEMPTION_CONTEXT,
        challenge.digest().as_bytes(),
    )?;
    Ok(ScopedNullifier {
        ctx_iss: accepted.ctx_iss,
        bytes,
    })
}
