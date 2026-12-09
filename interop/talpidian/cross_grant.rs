//! Install only in the test target of a pinned, disposable Talpidian checkout.
use std::sync::Arc;

use http::StatusCode;
use http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use mole::{
    ec_ihat_draft01::GrantRequest,
    http_draft01::{
        Authorization, CredentialField, GrantContentType, GrantKind, TypeId, TypedPayload,
    },
};
use mole_ec_ihat::{
    AcceptedSet, AnchorGrant, AnchorPublicKey, AnchorSecretKey, ClientGrant, RedemptionChallenge,
    verify_redemption,
};
use prototalpid_anchor::{
    ANCHOR_GRANT_PATH, AnchorRuntimeConfig, AnchorStore, ChallengeMode, spawn_anchor_server,
};
use prototalpid_http::{
    challenge::{AnchorChallengeOffer, AnchorChallengeSubmission, solve_pow},
    schemes::{CredentialType, EC_IHAT_CTX_RED, EndorsementType},
    tls::LocalCa,
    transport::{MoleAuthorization, WANT_ENDORSEMENT_HEADER},
    wire::{
        EcActIssuanceRequest, EcActIssuanceResponse, GrantChallenges, GrantCommitments,
        GrantRequest as PeerRequest, GrantResponses, RedemptionChallenge as PeerChallenge,
    },
};
use prototalpid_moderator_proxy::{ModerationPolicy, ModeratorStore, TrustedAnchorSet};

const EPOCH: &[u8] = b"local-interop-fixture";
const COUNT: u16 = 2;
const TYPE: u16 = 2;
const ORIGIN: &str = "https://moderator.example";

fn media(kind: GrantKind) -> GrantContentType {
    GrantContentType::new(kind, TypeId::new(TYPE).unwrap()).unwrap()
}

#[tokio::test]
async fn mole_client_uses_talpidian_anchor_over_https_and_redeems_at_peer() {
    let ca = LocalCa::generate("MoLE interop test CA").unwrap();
    let client = ca.http_client().unwrap();
    let config = AnchorRuntimeConfig {
        challenge_mode: ChallengeMode::Both,
        pow_bits: 8,
        quota_per_challenge: COUNT.into(),
        max_quota_per_session: COUNT.into(),
        max_batch_size: COUNT,
        ..AnchorRuntimeConfig::default()
    };
    let server = spawn_anchor_server(
        "127.0.0.1:0".parse().unwrap(),
        ca.issue_server_cert(&[]).unwrap().server_config,
        Arc::new(AnchorStore::open(None, EPOCH).unwrap()),
        config,
        None,
    )
    .await
    .unwrap();
    let challenge_url = format!("{}/challenge", server.origin);
    let offer: AnchorChallengeOffer = client
        .get(&challenge_url)
        .header(WANT_ENDORSEMENT_HEADER, "Mole")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let pow = offer.pow.unwrap();
    let sub = AnchorChallengeSubmission {
        pow_nonce: Some(solve_pow(&offer.challenge_id, &pow.prefix, pow.bits).unwrap()),
        challenge_id: offer.challenge_id,
        prompt_answer: None,
    };
    let auth = client
        .post(&challenge_url)
        .json(&sub)
        .header(WANT_ENDORSEMENT_HEADER, "Mole")
        .send()
        .await
        .unwrap();
    assert_eq!(auth.status(), StatusCode::OK);
    let cookie =
        cookie::Cookie::parse(auth.headers().get(SET_COOKIE).unwrap().to_str().unwrap()).unwrap();
    let cookie = format!("{}={}", cookie.name(), cookie.value());
    let post = |body: Vec<u8>| {
        client
            .post(format!("{}{ANCHOR_GRANT_PATH}", server.origin))
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, media(GrantKind::Request).to_header_value())
            .body(body)
            .send()
    };
    let read_body = |r: reqwest::Response| async move {
        assert_eq!(r.status(), StatusCode::OK);
        let ct = r.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap();
        assert_eq!(GrantContentType::parse(ct), Ok(media(GrantKind::Response)));
        r.bytes().await.unwrap()
    };

    let request = GrantRequest::new(COUNT).unwrap();
    let statements = ClientGrant::new(
        AnchorPublicKey::from_bytes(&server.public_key.to_bytes()).unwrap(),
        EPOCH,
        request,
    );
    let commitments = read_body(post(request.to_wire().to_vec()).await.unwrap()).await;
    let (challenges, pending) = statements.challenge(&commitments).unwrap();
    let responses = read_body(post(challenges.to_wire().unwrap()).await.unwrap()).await;
    let mut endorsements = pending.finish(&responses).unwrap();
    assert_eq!(endorsements.len(), usize::from(COUNT));

    let secondary = ec_ihat::SecretKey::from_seed(&[42; ec_ihat::SEED_LENGTH])
        .unwrap()
        .public_key();
    let peer_keys = vec![secondary, server.public_key.clone()];
    let local_keys: Vec<_> = peer_keys
        .iter()
        .map(|key| AnchorPublicKey::from_bytes(&key.to_bytes()).unwrap())
        .collect();
    let store = ModeratorStore::open(
        None,
        8,
        b"interop-credential",
        60,
        vec![TrustedAnchorSet {
            issuance_epoch: EPOCH.to_vec(),
            public_keys: peer_keys,
        }],
    )
    .unwrap();
    let policy = ModerationPolicy::default();
    let challenge = store.issue_redemption_challenge(ORIGIN, &policy);
    let raw = challenge.to_bytes();
    let accepted = AcceptedSet {
        ctx_iss: EPOCH,
        keys: &local_keys,
    };
    let proof = endorsements
        .pop()
        .unwrap()
        .redeem(&accepted, &RedemptionChallenge::from_bytes(raw))
        .unwrap();
    assert!(verify_redemption(&proof, &accepted, &RedemptionChallenge::from_bytes(raw)).is_ok());

    // Independent Moderator accepts the proof and issues an EC-ACT credential.
    // Talpidian owns EC-ACT; this is not an EC-ACT implementation in MoLE.
    let configuration = store
        .build_configuration(format!("{ORIGIN}/issue"), false)
        .unwrap();
    let (_, _, keys) = configuration.parse_supported().unwrap();
    let key = &keys[0];
    let params = ec_act::Params::new(key.config.balance_width).unwrap();
    let (state, request) = ec_act::issue_request(&params).unwrap();
    let issuance = EcActIssuanceRequest {
        truncated_key_id: key.truncated_key_id,
        credential_context: key.config.credential_context.clone(),
        request,
    };
    let h = Authorization::RedeemIssue {
        redemption: TypedPayload {
            type_id: TypeId::new(TYPE).unwrap(),
            bytes: proof,
        },
        credential_request: TypedPayload {
            type_id: TypeId::new(1).unwrap(),
            bytes: issuance.to_bytes().unwrap(),
        },
    }
    .to_header_value()
    .unwrap();
    let MoleAuthorization::RedeemAndIssue {
        endorsement_type,
        redemption,
        credential_type,
        credential_request,
    } = MoleAuthorization::parse_header_str(&h).unwrap().unwrap()
    else {
        panic!("wrong authorization operation");
    };
    assert_eq!(endorsement_type, EndorsementType::EC_IHAT);
    assert_eq!(credential_type, CredentialType::EC_ACT);
    let response = store
        .redeem_and_issue(
            ORIGIN,
            &policy,
            endorsement_type,
            &redemption,
            credential_type,
            &credential_request,
        )
        .unwrap();
    let vec = response.to_header_value().unwrap();
    let Some(CredentialField::Issuance(payload)) =
        CredentialField::parse(&[&vec], TypeId::new(1).unwrap()).unwrap()
    else {
        panic!("missing issuance response");
    };
    let out = EcActIssuanceResponse::from_bytes(&params, &payload.bytes).unwrap();
    let issued = ec_act::finalize_issue(
        &params,
        &key.public_key,
        &key.ctx_cred,
        state,
        &out.response,
    )
    .unwrap();
    assert_eq!(issued.balance(), policy.initial_credits);
}

#[test]
fn talpidian_wire_client_uses_mole_anchor_and_mole_redemption_verifier() {
    let local = AnchorSecretKey::from_seed(&[7; ec_ihat::SEED_LENGTH]).unwrap();
    let key =
        ec_ihat::PublicKey::<ec_ihat::DefaultBackend>::from_bytes(&local.public_key().to_bytes())
            .unwrap();
    let request = PeerRequest { count: COUNT }.to_bytes().unwrap();
    let (commitments, pending) = AnchorGrant::begin(
        &local,
        EPOCH,
        GrantRequest::from_wire(&request).unwrap(),
        COUNT,
    )
    .unwrap();
    let peer = GrantCommitments::from_bytes(&commitments.to_wire().unwrap()).unwrap();
    let (state, challenges): (Vec<_>, Vec<_>) = peer
        .commitments
        .iter()
        .map(|commitment| ec_ihat::challenge(&key, EPOCH, EC_IHAT_CTX_RED, commitment).unwrap())
        .unzip();
    let continuation = GrantChallenges {
        session_id: peer.session_id,
        challenges,
    }
    .to_bytes()
    .unwrap();
    let replies =
        GrantResponses::from_bytes(&pending.respond(&continuation).unwrap().to_wire().unwrap())
            .unwrap();
    assert_eq!(replies.responses.len(), usize::from(COUNT));

    let peer_keys = vec![
        key.clone(),
        ec_ihat::SecretKey::from_seed(&[8; ec_ihat::SEED_LENGTH])
            .unwrap()
            .public_key(),
    ];
    let local_keys: Vec<_> = peer_keys
        .iter()
        .map(|k| AnchorPublicKey::from_bytes(&k.to_bytes()).unwrap())
        .collect();
    let accepted = AcceptedSet {
        ctx_iss: EPOCH,
        keys: &local_keys,
    };
    let peer_challenge = PeerChallenge::from_bytes(&[0x9a; 32]).unwrap();
    let local_challenge = RedemptionChallenge::from_bytes(peer_challenge.to_bytes());
    let mut seen = std::collections::BTreeSet::new();
    for (state, step) in state.into_iter().zip(replies.responses) {
        let endorsement = ec_ihat::finalize(&key, state, &step).unwrap();
        let proof = ec_ihat::redeem(
            &peer_keys,
            0,
            endorsement,
            EPOCH,
            EC_IHAT_CTX_RED,
            &peer_challenge.digest(),
        )
        .unwrap();
        let nf = verify_redemption(&proof.to_bytes(), &accepted, &local_challenge).unwrap();
        assert!(seen.insert(nf.bytes));
    }
}
