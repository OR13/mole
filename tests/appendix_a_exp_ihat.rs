//! Appendix A of `draft-jms-mole-protocols-00`, driven on **real cryptography**.
//!
//! This is the same exchange as `appendix_a_flow.rs`, but the endorsement half runs
//! on `crypto::exp_ihat` — IHAT over P-256, cross-verified against the `ihat-rs`
//! reference implementation — instead of `crypto::insecure_mock`. The two grant
//! exchanges carry the profile's actual wire messages inside the actual
//! `EndorsementRequest`/`EndorsementResponse` envelopes, and the Moderator's
//! redemption runs a real OR proof against a real accepted set.
//!
//! ```text
//! +--------+         +--------+      +-----------+
//! | Client |         | Anchor |      | Moderator |
//! +---+----+         +---+----+      +-----+-----+
//!     |                  |                 |
//!     +------------------|---- request --->|
//!     |<-----------------|--- challenge ---+
//!     +--- exchange 1 -->|                 |   real: Y' = vY, context
//!     |<-- response 1 ---+                 |   real: Z', C', T1', T2'
//!     +--- exchange 2 -->|                 |   real: e'
//!     |<-- response 2 ---+                 |   real: r', a', b'
//! Finalize               |                 |
//!     +------------------|---- redeem ---->|   real: endorsement + OR proof
//!     |<-----------------|---- credential -+
//! Finalize               |                 |
//!     +------------------|---- present --->|
//!     |<-----------------|-- ok + update --+
//! ```
//!
//! # What is still a stand-in
//!
//! The **credential** half. Credential type `0x0002` carries raw RFC 9578
//! `TokenRequest`/`TokenResponse` structures, and this crate does not implement
//! Privacy Pass issuance, so `mock_token` stands in for the token. That is now the
//! only remaining piece of fake cryptography in the whole reachable protocol
//! surface — everything upstream of it here is real.

#![cfg(feature = "exp-ihat")]

use mole::binding::ChallengeDigest;
use mole::client::DeterministicRng;
use mole::codec::Message;
use mole::credential::{reverse_flow, CredentialRequest, CredentialResponse};
use mole::crypto::exp_ihat::{ExpAnchor, ExpClient, ExpVerifier};
use mole::crypto::{IhatAnchor, IhatClient, RandomSource};
use mole::endorsement::{ihat, EndorsementRequest, EndorsementResponse, Point};
use mole::error::Error;
use mole::http::{parse_www_authenticate, Authorization, MoleChallenge, MoleCredential};
use mole::moderator::{ChallengeMode, Disposition, Moderator, NonceStore};
use mole::registry::{CredentialType, EndorsementType};
use mole::transport::{
    CredentialPresentation, CredentialUpdate, ModeratorChallenge, OptionalCredentialUpdate,
};

const EPOCH: &[u8] = b"2026-07-28T00:00:00Z/PT24H";
/// Which Anchor in the accepted set actually issues. The Moderator must not be
/// able to tell.
const ISSUER: usize = 1;

/// A stand-in for an RFC 9577 `Token`. See the module docs: the credential half is
/// the remaining gap.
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
    let (nonce, digest) = token.split_at(32);
    Some((
        nonce.try_into().ok()?,
        ChallengeDigest(digest.try_into().ok()?),
    ))
}

struct Deployment {
    anchors: Vec<ExpAnchor<DeterministicRng>>,
    /// The accepted set. Order is normative (Section 4.1.3) — OR-proof branches
    /// match keys by position — so it is fixed here and reused verbatim.
    keys: Vec<Point>,
    verifier: ExpVerifier,
    moderator: Moderator,
    nonces: NonceStore,
}

impl Deployment {
    fn new() -> Self {
        let anchors: Vec<ExpAnchor<DeterministicRng>> = [0xA1u8, 0xA2, 0xA3]
            .into_iter()
            .enumerate()
            .map(|(i, seed)| {
                ExpAnchor::new([seed; 32], DeterministicRng::new(9000 + i as u64)).unwrap()
            })
            .collect();
        let keys = anchors.iter().map(ExpAnchor::public_key).collect();
        Self {
            anchors,
            keys,
            verifier: ExpVerifier::new(),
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
            keys: self.keys.clone(),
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

    /// Runs the two grant exchanges against `anchors[issuer]`, carrying every body
    /// through the `EndorsementRequest`/`EndorsementResponse` envelopes the HTTP
    /// transport draft specifies, and returns the redemption bytes.
    fn grant_over_the_transport(
        &self,
        client: &mut ExpClient<DeterministicRng>,
        issuer: usize,
        endorsement_context: &[u8],
        digest: &ChallengeDigest,
    ) -> Vec<u8> {
        let anchor = &self.anchors[issuer];

        // ---- Exchange 1 ----------------------------------------------------
        let (body1, state) = client
            .prepare(&anchor.public_key(), endorsement_context)
            .unwrap();
        let req1 = EndorsementRequest {
            endorsement_type: EndorsementType::IHAT,
            body: body1,
        };
        // The envelope round-trips carrying the profile's real Y' and context.
        let req1 = EndorsementRequest::from_wire(&req1.to_wire().unwrap()).unwrap();
        let (body2, anchor_state) = anchor.sign(&req1.body).unwrap();
        let resp1 = EndorsementResponse {
            endorsement_type: EndorsementType::IHAT,
            body: body2,
        };
        let resp1 = EndorsementResponse::from_wire(&resp1.to_wire().unwrap()).unwrap();

        // ---- Exchange 2 ----------------------------------------------------
        let (body3, state) = client.request_proof(state, &resp1.body).unwrap();
        let req2 = EndorsementRequest {
            endorsement_type: EndorsementType::IHAT,
            body: body3,
        };
        let req2 = EndorsementRequest::from_wire(&req2.to_wire().unwrap()).unwrap();
        let body4 = anchor.prove(anchor_state, &req2.body).unwrap();
        let resp2 = EndorsementResponse {
            endorsement_type: EndorsementType::IHAT,
            body: body4,
        };
        let resp2 = EndorsementResponse::from_wire(&resp2.to_wire().unwrap()).unwrap();

        let endorsement = client.finalize(state, &resp2.body).unwrap();
        client.present(&endorsement, &self.keys, digest).unwrap()
    }
}

#[test]
#[allow(clippy::too_many_lines)] // It walks the whole of Appendix A on purpose.
fn complete_exchange_on_real_cryptography() {
    let mut dep = Deployment::new();
    let mut rng = DeterministicRng::new(0x00C0_FFEE);
    let mut client = ExpClient::new(DeterministicRng::new(1));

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
    // The keys that survived the wire are real SEC1 compressed P-256 points.
    for key in &ihat_challenge.keys {
        assert!(key.0[0] == 0x02 || key.0[0] == 0x03);
    }
    assert_eq!(ihat_challenge.keys, dep.keys);

    // ---- Client <-> Anchor: two real grant exchanges -----------------------
    let presentation_bytes = dep.grant_over_the_transport(&mut client, ISSUER, EPOCH, &digest);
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
        // A real Client sends a TokenRequest here — see the module docs.
        issuance_request: vec![0x01, 0x02],
    };
    let auth_header =
        Authorization::CredentialRequest(credential_request.to_wire().unwrap()).to_header_value();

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
        .expect("a real endorsement should verify");

    // The Moderator learns exactly two things, and neither identifies the Anchor.
    assert_eq!(verified.endorsement_context, EPOCH.to_vec());
    assert_eq!(verified.nullifier.len(), 32);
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
    let pres_header = Authorization::Presentation(
        CredentialPresentation {
            credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
            presentation_and_update: pau.to_wire().unwrap(),
        }
        .to_wire()
        .unwrap(),
    )
    .to_header_value();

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
    let update = OptionalCredentialUpdate::present(CredentialUpdate {
        credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
        update_response: reverse_flow::Update {
            token_response: mock_token(&[0x77u8; 32], &constant_digest),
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

/// Issuer hiding, at the protocol level: every Anchor in the accepted set can issue
/// an endorsement the Moderator accepts, and what the Moderator ends up holding is
/// indistinguishable across them.
#[test]
fn the_moderator_cannot_tell_which_anchor_issued() {
    let digest = ChallengeDigest::new(b"issuer-hiding");
    let mut redemptions = Vec::new();

    for issuer in 0..3 {
        let mut dep = Deployment::new();
        let mut client = ExpClient::new(DeterministicRng::new(200 + issuer as u64));
        let bytes = dep.grant_over_the_transport(&mut client, issuer, EPOCH, &digest);
        let verified = dep
            .moderator
            .redeem(&dep.verifier, &bytes, &dep.keys, &digest)
            .expect("every Anchor in the accepted set can issue");
        redemptions.push((bytes.len(), verified));
    }

    // Same wire size regardless of which branch is real, so length leaks nothing.
    let sizes: Vec<usize> = redemptions.iter().map(|(n, _)| *n).collect();
    assert!(
        sizes.windows(2).all(|w| w[0] == w[1]),
        "presentation size varies by issuing Anchor: {sizes:?}"
    );

    // The Moderator's view is the same shape from every Anchor: an epoch it already
    // knew, and a nullifier that carries no issuer information. `VerifiedEndorsement`
    // has no other field — the type is the guarantee.
    for (_, verified) in &redemptions {
        assert_eq!(verified.endorsement_context, EPOCH.to_vec());
        assert_eq!(verified.nullifier.len(), 32);
    }
    // Distinct Anchors still produce distinct nullifiers, so they remain spendable
    // independently.
    let mut nullifiers: Vec<&Vec<u8>> = redemptions.iter().map(|(_, v)| &v.nullifier).collect();
    nullifiers.sort();
    nullifiers.dedup();
    assert_eq!(nullifiers.len(), 3);
}

/// "The Endorsement is spent: redeeming it again MUST fail check 2."
#[test]
fn an_endorsement_cannot_be_redeemed_twice() {
    let mut dep = Deployment::new();
    let digest = ChallengeDigest::new(b"a challenge");
    let mut client = ExpClient::new(DeterministicRng::new(2));
    let presentation = dep.grant_over_the_transport(&mut client, ISSUER, EPOCH, &digest);

    assert!(dep
        .moderator
        .redeem(&dep.verifier, &presentation, &dep.keys, &digest)
        .is_ok());
    assert_eq!(
        dep.moderator
            .redeem(&dep.verifier, &presentation, &dep.keys, &digest)
            .err(),
        Some(Error::NullifierAlreadySpent)
    );
}

/// "A verifier MUST reject a redemption or presentation bound to a different
/// challenge."
///
/// Note the error differs from the mock's `ChallengeMismatch`. With real
/// cryptography the Moderator cannot distinguish "bound to another challenge" from
/// "the proof is simply invalid" — the OR proof just fails to verify. That is the
/// better outcome: Section 8 warns that `redeem`'s distinct error variants must not
/// be surfaced to Clients, and here there is nothing to surface.
#[test]
fn a_redemption_bound_to_another_challenge_is_rejected() {
    let mut dep = Deployment::new();
    let mut client = ExpClient::new(DeterministicRng::new(3));
    let presentation = dep.grant_over_the_transport(
        &mut client,
        ISSUER,
        EPOCH,
        &ChallengeDigest::new(b"challenge A"),
    );

    assert_eq!(
        dep.moderator
            .redeem(
                &dep.verifier,
                &presentation,
                &dep.keys,
                &ChallengeDigest::new(b"challenge B")
            )
            .err(),
        Some(Error::VerificationFailed)
    );
    // And the failed attempt must not have consumed the nullifier.
    assert_eq!(dep.moderator.nullifiers().len(), 0);
}

/// An endorsement granted under a different epoch verifies cryptographically but is
/// refused by the Moderator's epoch check — so the two checks are independent, and
/// in the order Section 4.1.3 requires.
#[test]
fn an_endorsement_from_a_previous_epoch_is_rejected() {
    let mut dep = Deployment::new();
    let digest = ChallengeDigest::new(b"c");
    let mut client = ExpClient::new(DeterministicRng::new(4));
    let stale = dep.grant_over_the_transport(&mut client, ISSUER, b"an-older-epoch", &digest);

    // The proof itself is valid — the endorsement is real, just for the wrong epoch.
    assert!(mole::crypto::IhatVerifier::verify(&dep.verifier, &stale, &dep.keys, &digest).is_ok());

    assert_eq!(
        dep.moderator
            .redeem(&dep.verifier, &stale, &dep.keys, &digest)
            .err(),
        Some(Error::WrongEpoch)
    );
    assert_eq!(dep.moderator.nullifiers().len(), 0);
}

/// An Anchor the Moderator does not accept cannot get a redemption through, even
/// though it can complete the grant perfectly well.
#[test]
fn an_endorsement_from_an_unaccepted_anchor_is_rejected() {
    let dep = Deployment::new();
    // 0x7F.. is a canonical P-256 scalar; 0xFF.. would exceed the group order and
    // be refused outright, which is a different (and separately tested) failure.
    let rogue = ExpAnchor::new([0x7Fu8; 32], DeterministicRng::new(31)).unwrap();
    let digest = ChallengeDigest::new(b"rogue");
    let mut client = ExpClient::new(DeterministicRng::new(5));

    // The grant succeeds: the rogue Anchor is a real Anchor with a real key.
    let (body1, state) = client.prepare(&rogue.public_key(), EPOCH).unwrap();
    let (body2, astate) = rogue.sign(&body1).unwrap();
    let (body3, state) = client.request_proof(state, &body2).unwrap();
    let body4 = rogue.prove(astate, &body3).unwrap();
    let endorsement = client.finalize(state, &body4).unwrap();

    // Presentation is what fails: there is no branch for it in the accepted set.
    assert_eq!(
        client.present(&endorsement, &dep.keys, &digest).err(),
        Some(Error::UnknownAnchorKey)
    );
}

/// The accepted set's order is normative, and the OR proof depends on it: a
/// presentation built over one ordering must not verify against a permutation.
#[test]
fn the_accepted_set_order_is_load_bearing() {
    let mut dep = Deployment::new();
    let digest = ChallengeDigest::new(b"ordering");
    let mut client = ExpClient::new(DeterministicRng::new(6));
    let presentation = dep.grant_over_the_transport(&mut client, ISSUER, EPOCH, &digest);

    let mut permuted = dep.keys.clone();
    permuted.swap(0, 2);
    assert!(dep
        .moderator
        .redeem(&dep.verifier, &presentation, &permuted, &digest)
        .is_err());

    // The original ordering still works, and only now is the nullifier consumed.
    assert!(dep
        .moderator
        .redeem(&dep.verifier, &presentation, &dep.keys, &digest)
        .is_ok());
}
