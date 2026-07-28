//! Drives the complete exchange of Appendix A of `draft-jms-mole-protocols-00`:
//! a Client requests a resource protected by a Moderator that uses credential
//! type `0x0002` (Privacy Pass Reverse Flow) and accepts endorsement type
//! `0x0002` (IHAT).
//!
//! ```text
//! +--------+         +--------+      +-----------+
//! | Client |         | Anchor |      | Moderator |
//! +---+----+         +---+----+      +-----+-----+
//!     |                  |                 |
//!     +------------------|---- request --->|
//!     |<-----------------|--- challenge ---+
//!     +--- exchange 1 -->|                 |
//!     |<-- response 1 ---+                 |
//!     +--- exchange 2 -->|                 |
//!     |<-- response 2 ---+                 |
//! Finalize               |                 |
//!     +------------------|---- redeem ---->|
//!     |<-----------------|---- credential -+
//! Finalize               |                 |
//!     +------------------|---- present --->|
//!     |<-----------------|-- ok + update --+
//! ```
//!
//! Cryptography comes from `crypto::insecure_mock`, which is not IHAT and has no
//! security properties. What this test actually exercises is the wire format, the
//! header carriage, challenge binding, and the Moderator's replay state.

#![cfg(feature = "insecure-mock")]

use mole::binding::ChallengeDigest;
use mole::client::DeterministicRng;
use mole::codec::Message;
use mole::credential::{reverse_flow, CredentialRequest, CredentialResponse};
use mole::crypto::insecure_mock::{InsecureAnchor, InsecureClient, InsecureVerifier};
use mole::crypto::RandomSource;
use mole::endorsement::{ihat, EndorsementRequest, EndorsementResponse};
use mole::error::Error;
use mole::http::{parse_www_authenticate, Authorization, MoleChallenge, MoleCredential};
use mole::moderator::{ChallengeMode, Disposition, Moderator, NonceStore};
use mole::registry::{CredentialType, EndorsementType};
use mole::transport::{
    CredentialPresentation, CredentialUpdate, ModeratorChallenge, OptionalCredentialUpdate,
};

const EPOCH: &[u8] = b"2026-07-28T00:00:00Z/PT24H";

/// A stand-in for an RFC 9577 `Token`, just structured enough that the
/// Moderator's nonce check and the constant-digest requirement are real.
///
/// A real deployment carries an actual Privacy Pass token here; RFC 9578 issuance
/// is out of scope for this crate.
fn mock_token(nonce: &[u8; 32], digest: &ChallengeDigest) -> Vec<u8> {
    let mut t = Vec::with_capacity(64);
    t.extend_from_slice(nonce);
    t.extend_from_slice(digest.as_bytes());
    t
}

fn mock_token_parts(token: &[u8]) -> Option<([u8; 32], ChallengeDigest)> {
    if token.len() != 64 {
        return None;
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&token[..32]);
    let mut d = [0u8; 32];
    d.copy_from_slice(&token[32..]);
    Some((nonce, ChallengeDigest(d)))
}

struct Deployment {
    anchor: InsecureAnchor,
    verifier: InsecureVerifier,
    moderator: Moderator,
    nonces: NonceStore,
}

impl Deployment {
    fn new() -> Self {
        // Three Anchors in the accepted set; the Client uses the second. The order
        // is normative (Section 4.1.3), so it is fixed here and reused verbatim.
        let secrets = vec![[0xA1u8; 32], [0xA2u8; 32], [0xA3u8; 32]];
        Self {
            anchor: InsecureAnchor::new(secrets[1]),
            verifier: InsecureVerifier::new(secrets),
            moderator: Moderator::new(
                vec![CredentialType::PRIVACY_PASS_REVERSE_FLOW],
                EPOCH.to_vec(),
            ),
            nonces: NonceStore::new(),
        }
    }

    /// The Moderator's `WWW-Authenticate` header for Redeem & Issue.
    fn issuance_challenge_header(&self) -> String {
        let inner = ihat::Challenge {
            keys: self.verifier.accepted_keys(),
        }
        .to_wire()
        .unwrap();
        let outer = ModeratorChallenge {
            endorsement_type: EndorsementType::IHAT,
            challenge: inner,
        }
        .to_wire()
        .unwrap();
        MoleChallenge::new(&outer, Some("moderator")).to_header_value()
    }
}

#[test]
#[allow(clippy::too_many_lines)] // It walks the whole of Appendix A on purpose.
fn complete_exchange_from_challenge_to_update() {
    let mut dep = Deployment::new();
    let mut rng = DeterministicRng::new(0x00C0_FFEE);

    // ---- Moderator -> Client: 401 with a challenge -------------------------
    let header = dep.issuance_challenge_header();
    assert_eq!(ChallengeMode::Required.status(), 401);

    let challenges = parse_www_authenticate(&header);
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].realm(), Some("moderator"));

    // The Client binds to the DECODED octets (Section 3.3).
    let challenge_octets = challenges[0].challenge_octets().unwrap();
    let digest = ChallengeDigest::new(&challenge_octets);

    let moderator_challenge = ModeratorChallenge::from_wire(&challenge_octets).unwrap();
    assert_eq!(moderator_challenge.endorsement_type, EndorsementType::IHAT);
    let ihat_challenge = ihat::Challenge::from_wire(&moderator_challenge.challenge).unwrap();
    assert_eq!(ihat_challenge.keys.len(), 3);

    // ---- Client <-> Anchor: two grant exchanges ---------------------------
    // Carried as POST bodies with the endorsement media types.
    let mut client = InsecureClient::new(DeterministicRng::new(1));
    let presentation_bytes = {
        // The wrapper messages that would ride on the two HTTP POSTs. The mock's
        // convenience method runs the crypto; here we assert the envelopes encode.
        let req1 = EndorsementRequest {
            endorsement_type: EndorsementType::IHAT,
            body: EPOCH.to_vec(),
        };
        assert_eq!(
            EndorsementRequest::from_wire(&req1.to_wire().unwrap()).unwrap(),
            req1
        );
        let resp1 = EndorsementResponse {
            endorsement_type: EndorsementType::IHAT,
            body: vec![0u8; 32],
        };
        assert_eq!(
            EndorsementResponse::from_wire(&resp1.to_wire().unwrap()).unwrap(),
            resp1
        );

        client
            .grant_and_present(&dep.anchor, EPOCH, &ihat_challenge.keys, &digest)
            .unwrap()
    };

    let endorsement_presentation = ihat::Presentation {
        bytes: presentation_bytes,
    }
    .to_wire()
    .unwrap();

    // ---- Client -> Moderator: Redeem & Issue ------------------------------
    let credential_request = CredentialRequest {
        endorsement_type: EndorsementType::IHAT,
        endorsement_presentation: endorsement_presentation.clone(),
        credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
        // A real Client sends a TokenRequest here.
        issuance_request: vec![0x01, 0x02],
    };
    let auth = Authorization::CredentialRequest(credential_request.to_wire().unwrap());
    let auth_header = auth.to_header_value();

    // ---- Moderator verifies the redemption -------------------------------
    let Authorization::CredentialRequest(body) = Authorization::parse(&auth_header).unwrap() else {
        panic!("expected a credential-request");
    };
    let received = CredentialRequest::from_wire(&body).unwrap();
    assert_eq!(received, credential_request);

    let inner = ihat::Presentation::from_wire(&received.endorsement_presentation).unwrap();
    let verified = dep
        .moderator
        .redeem(&dep.verifier, &inner.bytes, &ihat_challenge.keys, &digest)
        .expect("redemption should verify");
    assert_eq!(verified.endorsement_context, EPOCH.to_vec());
    assert_eq!(dep.moderator.nullifiers().len(), 1);

    // ---- Moderator -> Client: CredentialResponse -------------------------
    let issued_nonce = {
        let mut n = [0u8; 32];
        rng.fill_bytes(&mut n);
        n
    };
    // "The presented and reissued token MUST use the same token type and the same
    // Moderator public key." The token's digest is the Moderator's CONSTANT
    // challenge digest for this configuration (Section 5.2.2).
    let constant_digest = ChallengeDigest::new(&reverse_flow::Challenge.to_wire().unwrap());
    let issued_token = mock_token(&issued_nonce, &constant_digest);

    // For this credential type the draft says "IssuanceRequest is a TokenRequest
    // and IssuanceResponse is a TokenResponse" — raw Privacy Pass structures, not
    // MoLE-defined ones, so they go into the field verbatim. The mock stands in
    // for a TokenResponse the Client would finalize into a token.
    let credential_response = CredentialResponse {
        credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
        issuance_response: issued_token.clone(),
    };
    let cred_header = MoleCredential::Response(credential_response.to_wire().unwrap());
    let MoleCredential::Response(resp_bytes) =
        MoleCredential::parse(&cred_header.to_header_value()).unwrap()
    else {
        panic!("expected a response");
    };
    assert_eq!(
        CredentialResponse::from_wire(&resp_bytes).unwrap(),
        credential_response
    );

    // ---- Client -> Moderator: presentation -------------------------------
    let pau = reverse_flow::PresentationAndUpdate {
        token: issued_token.clone(),
        token_request: vec![0x03],
    };
    let presentation = CredentialPresentation {
        credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
        presentation_and_update: pau.to_wire().unwrap(),
    };
    let pres_header =
        Authorization::Presentation(presentation.to_wire().unwrap()).to_header_value();

    // ---- Moderator verifies the presentation -----------------------------
    let Authorization::Presentation(pbytes) = Authorization::parse(&pres_header).unwrap() else {
        panic!("expected a presentation");
    };
    let received = CredentialPresentation::from_wire(&pbytes).unwrap();
    assert_eq!(
        dep.moderator.dispatch(received.credential_type),
        Disposition::Handled(CredentialType::PRIVACY_PASS_REVERSE_FLOW)
    );

    let pau =
        reverse_flow::PresentationAndUpdate::from_wire(&received.presentation_and_update).unwrap();
    let (nonce, token_digest) = mock_token_parts(&pau.token).expect("well-formed token");
    // Anti-replay comes from the token being single-use, NOT challenge binding.
    assert_eq!(token_digest, constant_digest);
    dep.nonces.admit(&nonce).expect("first use");

    // ---- Moderator -> Client: update -------------------------------------
    let refreshed_nonce = [0x77u8; 32];
    let update = OptionalCredentialUpdate::present(CredentialUpdate {
        credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
        update_response: reverse_flow::Update {
            token_response: mock_token(&refreshed_nonce, &constant_digest),
        }
        .to_wire()
        .unwrap(),
    });
    let update_header = MoleCredential::Update(update.to_wire().unwrap()).to_header_value();
    let MoleCredential::Update(ubytes) = MoleCredential::parse(&update_header).unwrap() else {
        panic!("expected an update");
    };
    let parsed_update = OptionalCredentialUpdate::from_wire(&ubytes).unwrap();
    assert!(!parsed_update.is_absent(), "credential remains usable");
    assert_eq!(parsed_update, update);
}

#[test]
fn an_endorsement_cannot_be_redeemed_twice() {
    let mut dep = Deployment::new();
    let keys = dep.verifier.accepted_keys();
    let digest = ChallengeDigest::new(b"a challenge");

    let mut client = InsecureClient::new(DeterministicRng::new(2));
    let presentation = client
        .grant_and_present(&dep.anchor, EPOCH, &keys, &digest)
        .unwrap();

    assert!(dep
        .moderator
        .redeem(&dep.verifier, &presentation, &keys, &digest)
        .is_ok());
    // "The Endorsement is spent: redeeming it again MUST fail check 2."
    assert_eq!(
        dep.moderator
            .redeem(&dep.verifier, &presentation, &keys, &digest)
            .err(),
        Some(Error::NullifierAlreadySpent)
    );
}

#[test]
fn a_redemption_bound_to_another_challenge_is_rejected() {
    let mut dep = Deployment::new();
    let keys = dep.verifier.accepted_keys();

    let mut client = InsecureClient::new(DeterministicRng::new(3));
    let presentation = client
        .grant_and_present(
            &dep.anchor,
            EPOCH,
            &keys,
            &ChallengeDigest::new(b"challenge A"),
        )
        .unwrap();

    // "A verifier MUST reject a redemption or presentation bound to a different
    // challenge."
    assert_eq!(
        dep.moderator
            .redeem(
                &dep.verifier,
                &presentation,
                &keys,
                &ChallengeDigest::new(b"challenge B")
            )
            .err(),
        Some(Error::ChallengeMismatch)
    );
    // And the failed attempt must not have consumed the nullifier.
    assert_eq!(dep.moderator.nullifiers().len(), 0);
}

#[test]
fn an_endorsement_from_a_previous_epoch_is_rejected() {
    let mut dep = Deployment::new();
    let keys = dep.verifier.accepted_keys();
    let digest = ChallengeDigest::new(b"c");

    let mut client = InsecureClient::new(DeterministicRng::new(4));
    let stale = client
        .grant_and_present(&dep.anchor, b"an-older-epoch", &keys, &digest)
        .unwrap();

    assert_eq!(
        dep.moderator
            .redeem(&dep.verifier, &stale, &keys, &digest)
            .err(),
        Some(Error::WrongEpoch)
    );
}

#[test]
fn a_replayed_token_is_rejected() {
    let mut nonces = NonceStore::new();
    let digest = ChallengeDigest::new(&[]);
    let token = mock_token(&[0x5Au8; 32], &digest);
    let (nonce, _) = mock_token_parts(&token).unwrap();

    assert!(nonces.admit(&nonce).is_ok());
    // "The Moderator MUST reject a token whose nonce it has already seen."
    assert_eq!(
        nonces.admit(&nonce).err(),
        Some(Error::NullifierAlreadySpent)
    );
}

#[test]
fn an_absent_update_signals_the_credential_was_consumed() {
    let absent = OptionalCredentialUpdate::absent();
    let header = MoleCredential::Update(absent.to_wire().unwrap()).to_header_value();
    let MoleCredential::Update(bytes) = MoleCredential::parse(&header).unwrap() else {
        panic!("expected an update");
    };
    assert!(OptionalCredentialUpdate::from_wire(&bytes)
        .unwrap()
        .is_absent());
}

#[test]
fn a_greased_presentation_gets_the_same_treatment_as_any_unknown_type() {
    let dep = Deployment::new();
    let mut rng = DeterministicRng::new(5);

    // Greased presentations are well-formed CredentialPresentations that the
    // Moderator must ignore without special-casing them.
    for _ in 0..32 {
        let greased = mole::client::grease_presentation(&mut rng, 48);
        let wire = greased.to_wire().unwrap();
        let decoded = CredentialPresentation::from_wire(&wire).unwrap();
        assert_eq!(
            dep.moderator.dispatch(decoded.credential_type),
            Disposition::Ignored
        );
    }
    // An unassigned, non-greased type takes the identical path.
    assert_eq!(
        dep.moderator.dispatch(CredentialType(0x4242)),
        Disposition::Ignored
    );
}
