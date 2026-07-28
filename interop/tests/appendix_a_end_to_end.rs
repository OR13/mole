//! Appendix A of `draft-jms-mole-protocols-00` with **both halves real**.
//!
//! The endorsement half uses `mole::crypto::exp_ihat` — IHAT over P-256,
//! cross-verified against `ihat-rs`. The credential half uses `privacypass`, an
//! RFC 9578 implementation, for genuine Privacy Pass issuance, presentation and
//! reissue. Nothing in this file is mocked.
//!
//! This is the closing of the loop: `mole` carries `TokenRequest` and
//! `TokenResponse` opaquely, exactly as Section 5.2.1 specifies, and
//! `credential::reverse_flow::Token` parses the one structure the Moderator must
//! actually read. Everything else is real cryptography from two independent
//! implementations.
//!
//! # A contradiction in Section 5.2.2 that only surfaces here
//!
//! The draft says the token's `challenge_digest` field
//!
//! > MUST equal the Moderator's constant `challenge_digest` ({{challenge-binding}})
//!
//! and that cross-reference is Section 3.3, MoLE's `SHA-256(challenge octets)`. For
//! this credential type `Challenge` is empty, so MoLE's constant digest is
//! `SHA-256("")`.
//!
//! **That is unsatisfiable with a conformant RFC 9578 implementation.** The token's
//! `challenge_digest` is computed by the issuance protocol as
//! `SHA-256(TokenChallenge)`, and an RFC 9577 `TokenChallenge` always carries at
//! least a `token_type` and an `issuer_name` — so its serialization is never empty
//! and its digest can never equal `SHA-256("")`. No amount of configuration closes
//! that gap; it would need a SHA-256 preimage.
//!
//! The workable reading, and the one used here, is the *intent* of the surrounding
//! sentence: "This binds the token to the Moderator, not to the exchange that
//! presents it." So the Moderator fixes one `TokenChallenge` in its configuration
//! and every token it issues carries that digest. It is constant per Moderator,
//! which is the property Section 5.2.2 actually needs — the literal cross-reference
//! to Section 3.3 appears to be an error. Tracked at
//! <https://github.com/OR13/mole/issues/16>.

use mole::binding::ChallengeDigest;
use mole::client::DeterministicRng;
use mole::codec::Message;
use mole::credential::{reverse_flow, CredentialRequest, CredentialResponse};
use mole::crypto::exp_ihat::{ExpAnchor, ExpClient, ExpVerifier};
use mole::crypto::{IhatAnchor, IhatClient};
use mole::endorsement::{ihat, EndorsementRequest, EndorsementResponse, Point};
use mole::http::{parse_www_authenticate, Authorization, MoleChallenge, MoleCredential};
use mole::moderator::{ChallengeMode, Disposition, Moderator, NonceStore};
use mole::registry::{CredentialType, EndorsementType};
use mole::transport::{
    CredentialPresentation, CredentialUpdate, ModeratorChallenge, OptionalCredentialUpdate,
};

use p384::NistP384;
use privacypass::auth::authenticate::TokenChallenge;
use privacypass::private_tokens::{server::Server, TokenRequest};
use privacypass::test_utils::nonce_store::MemoryNonceStore;
use privacypass::test_utils::private_memory_store::MemoryKeyStoreVoprf;
use privacypass::{Deserialize, Serialize, TokenType};

const EPOCH: &[u8] = b"2026-07-28T00:00:00Z/PT24H";
const ISSUER: usize = 1;
/// The Moderator's identity in its fixed `TokenChallenge`.
const MODERATOR_NAME: &str = "moderator.example";

/// The Moderator: an IHAT verifier, a MoLE state machine, and a Privacy Pass
/// issuer all at once — which is what "the Moderator acting as both initial and
/// reverse issuer" means in Section 5.2.
struct ModeratorSide {
    verifier: ExpVerifier,
    state: Moderator,
    /// MoLE's nullifier/nonce store, for the token's single-use requirement.
    mole_nonces: NonceStore,
    /// Privacy Pass issuance state.
    pp: Server<NistP384>,
    keys: MemoryKeyStoreVoprf<NistP384>,
    pp_nonces: MemoryNonceStore,
    public_key: p384::ProjectivePoint,
    /// The one fixed `TokenChallenge` this Moderator issues under. Its digest is
    /// the constant every token must carry.
    token_challenge: TokenChallenge,
}

impl ModeratorSide {
    async fn new() -> Self {
        let pp = Server::<NistP384>::new();
        let keys = MemoryKeyStoreVoprf::default();
        let public_key = pp.create_keypair(&keys).await.expect("keypair");
        Self {
            verifier: ExpVerifier::new(),
            state: Moderator::new(
                vec![CredentialType::PRIVACY_PASS_REVERSE_FLOW],
                EPOCH.to_vec(),
            ),
            mole_nonces: NonceStore::new(),
            pp,
            keys,
            pp_nonces: MemoryNonceStore::default(),
            public_key,
            token_challenge: TokenChallenge::new(
                TokenType::PrivateP384,
                MODERATOR_NAME,
                None,
                &[MODERATOR_NAME.to_string()],
            ),
        }
    }

    /// The constant digest every token this Moderator issues must carry. See the
    /// module docs for why this is the `TokenChallenge`'s digest and not
    /// `SHA-256("")`.
    fn constant_digest(&self) -> ChallengeDigest {
        ChallengeDigest(self.token_challenge.digest().expect("digest"))
    }
}

/// Runs the two IHAT grant exchanges, carrying every body through the real
/// `EndorsementRequest`/`EndorsementResponse` envelopes.
fn grant_endorsement(
    client: &mut ExpClient<DeterministicRng>,
    anchor: &ExpAnchor<DeterministicRng>,
    keys: &[Point],
    endorsement_context: &[u8],
    digest: &ChallengeDigest,
) -> Vec<u8> {
    let (body1, state) = client
        .prepare(&anchor.public_key(), endorsement_context)
        .unwrap();
    let req1 = EndorsementRequest::from_wire(
        &EndorsementRequest {
            endorsement_type: EndorsementType::IHAT,
            body: body1,
        }
        .to_wire()
        .unwrap(),
    )
    .unwrap();

    let (body2, anchor_state) = anchor.sign(&req1.body).unwrap();
    let resp1 = EndorsementResponse::from_wire(
        &EndorsementResponse {
            endorsement_type: EndorsementType::IHAT,
            body: body2,
        }
        .to_wire()
        .unwrap(),
    )
    .unwrap();

    let (body3, state) = client.request_proof(state, &resp1.body).unwrap();
    let req2 = EndorsementRequest::from_wire(
        &EndorsementRequest {
            endorsement_type: EndorsementType::IHAT,
            body: body3,
        }
        .to_wire()
        .unwrap(),
    )
    .unwrap();

    let body4 = anchor.prove(anchor_state, &req2.body).unwrap();
    let resp2 = EndorsementResponse::from_wire(
        &EndorsementResponse {
            endorsement_type: EndorsementType::IHAT,
            body: body4,
        }
        .to_wire()
        .unwrap(),
    )
    .unwrap();

    let endorsement = client.finalize(state, &resp2.body).unwrap();
    client.present(&endorsement, keys, digest).unwrap()
}

/// `privacypass` types serialize through `tls_codec`, not an inherent `to_bytes`.
fn ser<T: Serialize>(value: &T) -> Vec<u8> {
    value.tls_serialize_detached().expect("tls serialize")
}

fn de<T: Deserialize>(bytes: &[u8]) -> Result<T, tls_codec::Error> {
    T::tls_deserialize(&mut &bytes[..])
}

/// Deserializes an RFC 9578 `Token` with a type-1 (48-byte) authenticator.
///
/// `privacypass` parameterises `Token` over its authenticator length, so the width
/// has to be named at the call site.
fn pp_token_from_bytes(
    bytes: &[u8],
) -> Result<privacypass::auth::authorize::Token<typenum::U48>, tls_codec::Error> {
    privacypass::auth::authorize::Token::<typenum::U48>::tls_deserialize(&mut &bytes[..])
}

fn anchors() -> (Vec<ExpAnchor<DeterministicRng>>, Vec<Point>) {
    let anchors: Vec<ExpAnchor<DeterministicRng>> = [0xA1u8, 0xA2, 0xA3]
        .into_iter()
        .enumerate()
        .map(|(i, seed)| ExpAnchor::new([seed; 32], DeterministicRng::new(9000 + i as u64)).unwrap())
        .collect();
    let keys = anchors.iter().map(ExpAnchor::public_key).collect();
    (anchors, keys)
}

/// The whole of Appendix A, with real IHAT endorsements and real RFC 9578
/// Privacy Pass credentials.
#[tokio::test]
async fn appendix_a_with_no_mocks() {
    let mut moderator = ModeratorSide::new().await;
    let (anchor_set, keys) = anchors();
    let mut client = ExpClient::new(DeterministicRng::new(1));

    // ---- Moderator -> Client: 401 with an IHAT challenge -------------------
    let www_authenticate = {
        let inner = ihat::Challenge { keys: keys.clone() }.to_wire().unwrap();
        let outer = ModeratorChallenge {
            endorsement_type: EndorsementType::IHAT,
            challenge: inner,
        }
        .to_wire()
        .unwrap();
        MoleChallenge::new(&outer, Some("moderator")).to_header_value()
    };
    assert_eq!(ChallengeMode::Required.status(), 401);

    let parsed = parse_www_authenticate(&www_authenticate);
    let challenge_octets = parsed[0].challenge_octets().unwrap();
    // MoLE's challenge binding, over the DECODED octets (Section 3.3).
    let mole_digest = ChallengeDigest::new(&challenge_octets);
    let ihat_challenge = ihat::Challenge::from_wire(
        &ModeratorChallenge::from_wire(&challenge_octets)
            .unwrap()
            .challenge,
    )
    .unwrap();
    assert_eq!(ihat_challenge.keys, keys);

    // ---- Client <-> Anchor: real IHAT grant --------------------------------
    let presentation_bytes = grant_endorsement(
        &mut client,
        &anchor_set[ISSUER],
        &ihat_challenge.keys,
        EPOCH,
        &mole_digest,
    );

    // ---- Client -> Moderator: Redeem & Issue -------------------------------
    // The IssuanceRequest is a real RFC 9578 TokenRequest, bound to the
    // Moderator's fixed TokenChallenge.
    let (token_request, token_state) =
        TokenRequest::<NistP384>::new(moderator.public_key, &moderator.token_challenge)
            .expect("token request");
    let credential_request = CredentialRequest {
        endorsement_type: EndorsementType::IHAT,
        endorsement_presentation: ihat::Presentation {
            bytes: presentation_bytes,
        }
        .to_wire()
        .unwrap(),
        credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
        issuance_request: ser(&token_request),
    };
    let auth_header =
        Authorization::CredentialRequest(credential_request.to_wire().unwrap()).to_header_value();

    // ---- Moderator: verify the endorsement, then issue the credential ------
    let Authorization::CredentialRequest(body) = Authorization::parse(&auth_header).unwrap() else {
        panic!("expected a credential-request");
    };
    let received = CredentialRequest::from_wire(&body).unwrap();

    let verified = moderator
        .state
        .redeem(
            &moderator.verifier,
            &ihat::Presentation::from_wire(&received.endorsement_presentation)
                .unwrap()
                .bytes,
            &ihat_challenge.keys,
            &mole_digest,
        )
        .expect("a real IHAT endorsement verifies");
    assert_eq!(verified.endorsement_context, EPOCH.to_vec());
    assert_eq!(moderator.state.nullifiers().len(), 1);

    // The TokenRequest came through MoLE's carriage byte-for-byte.
    let parsed_request =
        de::<TokenRequest<NistP384>>(&received.issuance_request).expect("round trip");
    let token_response = moderator
        .pp
        .issue_token_response(&moderator.keys, parsed_request)
        .await
        .expect("issue");

    let credential_response = CredentialResponse {
        credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
        issuance_response: ser(&token_response),
    };
    let MoleCredential::Response(resp_bytes) = MoleCredential::parse(
        &MoleCredential::Response(credential_response.to_wire().unwrap()).to_header_value(),
    )
    .unwrap()
    else {
        panic!("expected a response");
    };

    // ---- Client: finalize the credential ----------------------------------
    let issuance_response = CredentialResponse::from_wire(&resp_bytes)
        .unwrap()
        .issuance_response;
    let token = de::<privacypass::private_tokens::TokenResponse<NistP384>>(&issuance_response)
        .expect("parse TokenResponse")
        .issue_token(&token_state)
        .expect("finalize into a token");
    let token_bytes = ser(&token);

    // The Client's finished credential carries the Moderator's constant digest,
    // which is what Section 5.2.2 requires of it.
    let parsed = reverse_flow::Token::parse(&token_bytes).expect("mole parses the RFC 9578 token");
    assert_eq!(parsed.challenge_digest, moderator.constant_digest());
    assert_eq!(parsed.token_type, TokenType::PrivateP384 as u16);
    assert_eq!(parsed.authenticator.len(), 48);

    // ---- Client -> Moderator: present, and request the next token ---------
    let (next_request, next_state) =
        TokenRequest::<NistP384>::new(moderator.public_key, &moderator.token_challenge)
            .expect("next token request");
    let pau = reverse_flow::PresentationAndUpdate {
        token: token_bytes.clone(),
        token_request: ser(&next_request),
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

    // ---- Moderator: verify the presentation ------------------------------
    let Authorization::Presentation(pbytes) = Authorization::parse(&pres_header).unwrap() else {
        panic!("expected a presentation");
    };
    let received = CredentialPresentation::from_wire(&pbytes).unwrap();
    assert_eq!(
        moderator.state.dispatch(received.credential_type),
        Disposition::Handled(CredentialType::PRIVACY_PASS_REVERSE_FLOW)
    );
    let pau =
        reverse_flow::PresentationAndUpdate::from_wire(&received.presentation_and_update).unwrap();

    // MoLE's two checks, both of which need the token's fields parsed.
    let presented = reverse_flow::Token::parse(&pau.token).expect("well-formed token");
    assert_eq!(
        presented.challenge_digest,
        moderator.constant_digest(),
        "the token must carry the Moderator's constant digest"
    );
    moderator
        .mole_nonces
        .admit(&presented.nonce)
        .expect("first use");

    // Then the cryptographic check, which MoLE leaves to RFC 9578.
    let pp_token = pp_token_from_bytes(&pau.token).expect("privacypass parses it back");
    moderator
        .pp
        .redeem_token(&moderator.keys, &moderator.pp_nonces, pp_token)
        .await
        .expect("a real token verifies");

    // ---- Moderator -> Client: the update, a freshly issued token ---------
    let next_response = moderator
        .pp
        .issue_token_response(
            &moderator.keys,
            de::<TokenRequest<NistP384>>(&pau.token_request).expect("round trip"),
        )
        .await
        .expect("reissue");
    let update = OptionalCredentialUpdate::present(CredentialUpdate {
        credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
        update_response: reverse_flow::Update {
            token_response: ser(&next_response),
        }
        .to_wire()
        .unwrap(),
    });
    let MoleCredential::Update(ubytes) =
        MoleCredential::parse(&MoleCredential::Update(update.to_wire().unwrap()).to_header_value())
            .unwrap()
    else {
        panic!("expected an update");
    };
    let parsed_update = OptionalCredentialUpdate::from_wire(&ubytes).unwrap();
    assert!(!parsed_update.is_absent(), "credential remains usable");

    // ---- Client: finalize the update into the next credential -------------
    let inner = parsed_update.0.as_ref().expect("update is present");
    let next_token = de::<privacypass::private_tokens::TokenResponse<NistP384>>(
        &reverse_flow::Update::from_wire(&inner.update_response)
            .unwrap()
            .token_response,
    )
    .expect("parse")
    .issue_token(&next_state)
    .expect("finalize the reissued token");

    // The reissued credential is usable, distinct, and carries the same constant
    // digest — "the presented and reissued token MUST use the same token type and
    // the same Moderator public key."
    let next_bytes = ser(&next_token);
    let next_parsed = reverse_flow::Token::parse(&next_bytes).unwrap();
    assert_eq!(next_parsed.token_type, presented.token_type);
    assert_eq!(next_parsed.token_key_id, presented.token_key_id);
    assert_eq!(next_parsed.challenge_digest, moderator.constant_digest());
    assert_ne!(next_parsed.nonce, presented.nonce, "a fresh token");
}

/// A presented token cannot be replayed. Both stores refuse it: MoLE's, on the
/// nonce it parsed, and Privacy Pass's, on its own bookkeeping.
#[tokio::test]
async fn a_real_token_cannot_be_spent_twice() {
    let mut moderator = ModeratorSide::new().await;
    let (token_request, token_state) =
        TokenRequest::<NistP384>::new(moderator.public_key, &moderator.token_challenge).unwrap();
    let token = moderator
        .pp
        .issue_token_response(&moderator.keys, token_request)
        .await
        .unwrap()
        .issue_token(&token_state)
        .unwrap();
    let bytes = ser(&token);

    let parsed = reverse_flow::Token::parse(&bytes).unwrap();
    assert!(moderator.mole_nonces.admit(&parsed.nonce).is_ok());
    // "The Moderator MUST reject a token whose nonce it has already seen."
    assert_eq!(
        moderator.mole_nonces.admit(&parsed.nonce).err(),
        Some(mole::error::Error::NullifierAlreadySpent)
    );

    // And the RFC 9578 layer refuses the second redemption independently.
    let pp_token = pp_token_from_bytes(&bytes).unwrap();
    assert!(moderator
        .pp
        .redeem_token(&moderator.keys, &moderator.pp_nonces, pp_token)
        .await
        .is_ok());
    let pp_token = pp_token_from_bytes(&bytes).unwrap();
    assert!(moderator
        .pp
        .redeem_token(&moderator.keys, &moderator.pp_nonces, pp_token)
        .await
        .is_err());
}

/// `mole`'s parser and `privacypass`'s serializer agree on the RFC 9578 `Token`
/// layout — which is the only part of Privacy Pass `mole` reads itself.
#[tokio::test]
async fn mole_and_privacypass_agree_on_the_token_layout() {
    let moderator = ModeratorSide::new().await;

    for _ in 0..8 {
        let (request, state) =
            TokenRequest::<NistP384>::new(moderator.public_key, &moderator.token_challenge)
                .unwrap();
        let token = moderator
            .pp
            .issue_token_response(&moderator.keys, request)
            .await
            .unwrap()
            .issue_token(&state)
            .unwrap();
        let bytes = ser(&token);

        // Type 1 tokens are 2 + 32 + 32 + 32 + 48 = 146 bytes.
        assert_eq!(bytes.len(), reverse_flow::Token::PREFIX_LEN + 48);
        let parsed = reverse_flow::Token::parse(&bytes).unwrap();
        // Re-serializing from mole's parse is byte-identical.
        assert_eq!(parsed.to_bytes(), bytes);
        assert_eq!(
            reverse_flow::authenticator_len(parsed.token_type),
            Some(parsed.authenticator.len())
        );
    }
}
