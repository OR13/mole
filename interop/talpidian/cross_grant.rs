//! Install only in the test target of a pinned, disposable Talpidian checkout.
use axum::{Router, extract::State};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::net::TcpListener;

use http::StatusCode;
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, SET_COOKIE, WWW_AUTHENTICATE};
use mole::{
    ec_ihat_draft01::GrantRequest,
    http_draft01::{
        Authorization, Challenge, CredentialField, GrantContentType, GrantKind, TypeId,
        TypedPayload,
    },
};
use mole_ec_ihat::{AcceptedSet, AnchorPublicKey, ClientGrant, RedemptionChallenge};
use mole_ec_ihat::{AnchorGrant, AnchorSecretKey, verify_redemption};
use prototalpid_anchor::{
    ANCHOR_GRANT_PATH, AnchorRuntimeConfig, AnchorStore, ChallengeMode, spawn_anchor_server,
};
use prototalpid_http::wire::{
    GrantChallenges, GrantCommitments, GrantRequest as PeerRequest, GrantResponses,
    RedemptionChallenge as PeerChallenge,
};
use prototalpid_http::{
    challenge::{AnchorChallengeOffer, AnchorChallengeSubmission, solve_pow},
    config::{ModeratorConfiguration, SupportedModeratorEndorsement, WELL_KNOWN_MOLE_MODERATOR},
    schemes::EC_IHAT_CTX_RED,
    tls::LocalCa,
    transport::{MOLE_CREDENTIAL_HEADER, WANT_ENDORSEMENT_HEADER},
    wire::{
        EcActChallenge, EcActIssuanceRequest, EcActIssuanceResponse, EcActPresentationAndUpdate,
        EcActUpdate,
    },
};
use prototalpid_moderator_proxy::{
    ModerationPolicy, ModeratorProxyConfig, ModeratorStore, TrustedAnchorSet, spawn_moderator_proxy,
};

const EPOCH: &[u8] = b"local-interop-fixture";
const COUNT: u16 = 2;
const TYPE: u16 = 2;

fn media(kind: GrantKind) -> GrantContentType {
    GrantContentType::new(kind, TypeId::new(TYPE).unwrap()).unwrap()
}

#[tokio::test]
async fn mole_client_completes_talpidian_https_lifecycle() {
    let ca = LocalCa::generate("MoLE interop test CA").unwrap();
    let mut client = ca.http_client().unwrap();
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

    let hits = Arc::new(AtomicUsize::new(0));
    let origin_server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", origin_server.local_addr().unwrap());
    let app = Router::new()
        .fallback(|State(hits): State<Arc<AtomicUsize>>| async move {
            hits.fetch_add(1, Ordering::SeqCst);
            "protected fixture"
        })
        .with_state(Arc::clone(&hits));
    let origin_task = tokio::spawn(async move { axum::serve(origin_server, app).await.unwrap() });

    let secondary = ec_ihat::SecretKey::from_seed(&[42; ec_ihat::SEED_LENGTH])
        .unwrap()
        .public_key();
    let db_dir = tempfile::tempdir().unwrap();
    let db_path = db_dir.path().join("moderator.sqlite");
    let open_store = || {
        Arc::new(
            ModeratorStore::open(
                Some(&db_path),
                8,
                b"interop-credential",
                60,
                vec![TrustedAnchorSet {
                    issuance_epoch: EPOCH.to_vec(),
                    public_keys: vec![secondary.clone(), server.public_key.clone()],
                }],
            )
            .unwrap(),
        )
    };
    let policy = ModerationPolicy {
        hold_duration_secs: 0,
        ..ModerationPolicy::default()
    };
    let tls = ca.issue_server_cert(&[]).unwrap().server_config;
    let config = ModeratorProxyConfig {
        public_origin: String::new(),
        upstream_origin: upstream.parse().unwrap(),
        policy: policy.clone(),
        maintenance_interval: Duration::from_millis(200),
    };
    let mut moderator = spawn_moderator_proxy(
        "127.0.0.1:0".parse().unwrap(),
        tls.clone(),
        open_store(),
        config.clone(),
        None,
    )
    .await
    .unwrap();
    let resource = format!("{}/resource", moderator.origin);
    let challenges = |response: &reqwest::Response| {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        response
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .flat_map(|h| Challenge::parse_list(h.to_str().unwrap()))
            .collect::<Vec<_>>()
    };
    let advert = client.get(&resource).send().await.unwrap();
    let advertised = challenges(&advert);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let raw: [u8; 32] = advertised
        .iter()
        .find_map(|challenge| match challenge {
            Challenge::Redeem(p) if p.type_id.get() == TYPE => {
                Some(p.bytes.as_slice().try_into().unwrap())
            }
            _ => None,
        })
        .unwrap();
    let cfg: ModeratorConfiguration = client
        .get(format!("{}{WELL_KNOWN_MOLE_MODERATOR}", moderator.origin))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let (issue, schemes, keys) = cfg.parse_supported().unwrap();
    assert_eq!(issue.origin().ascii_serialization(), moderator.origin);
    let SupportedModeratorEndorsement::EcIhat(scheme) = &schemes[0] else {
        panic!("missing EC-IHAT")
    };
    assert_eq!(scheme.issuance_epoch, EPOCH);
    let local_keys: Vec<_> = scheme
        .decode_anchor_set()
        .unwrap()
        .iter()
        .map(|key| AnchorPublicKey::from_bytes(&key.to_bytes()).unwrap())
        .collect();
    let pred = AcceptedSet {
        ctx_iss: &scheme.issuance_epoch,
        keys: &local_keys,
    };
    let proof = endorsements
        .pop()
        .unwrap()
        .redeem(&pred, &RedemptionChallenge::from_bytes(raw))
        .unwrap();

    let key = &keys[0];
    let params = ec_act::Params::new(key.config.balance_width).unwrap();
    let act = TypeId::new(1).unwrap();
    let (issue_state, request) = ec_act::issue_request(&params).unwrap();
    let auth = Authorization::RedeemIssue {
        redemption: TypedPayload {
            type_id: TypeId::new(TYPE).unwrap(),
            bytes: proof,
        },
        credential_request: TypedPayload {
            type_id: act,
            bytes: EcActIssuanceRequest {
                truncated_key_id: key.truncated_key_id,
                credential_context: key.config.credential_context.clone(),
                request,
            }
            .to_bytes()
            .unwrap(),
        },
    }
    .to_header_value()
    .unwrap();
    let issue_response = client
        .post(issue.clone())
        .header(AUTHORIZATION, auth)
        .send()
        .await
        .unwrap();
    assert_eq!(issue_response.status(), StatusCode::OK);
    let credential_field = |response: &reqwest::Response| {
        let values: Vec<_> = response
            .headers()
            .get_all(MOLE_CREDENTIAL_HEADER)
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        CredentialField::parse(&values, act).unwrap().unwrap()
    };
    let CredentialField::Issuance(issued) = credential_field(&issue_response) else {
        panic!("missing issuance")
    };
    let issued = EcActIssuanceResponse::from_bytes(&params, &issued.bytes).unwrap();
    let mut credential = ec_act::finalize_issue(
        &params,
        &key.public_key,
        &key.ctx_cred,
        issue_state,
        &issued.response,
    )
    .unwrap();
    assert_eq!(credential.balance(), policy.initial_credits);

    for turn in 0..3 {
        let advert = client.get(&resource).send().await.unwrap();
        let spend_challenge = challenges(&advert)
            .into_iter()
            .find_map(|challenge| match challenge {
                Challenge::Credential(p) if p.type_id == act => {
                    Some(EcActChallenge::from_bytes(&p.bytes).unwrap())
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(
            spend_challenge.credential_context,
            key.config.credential_context
        );
        let (pending, spend) = ec_act::prove_spend(
            &params,
            credential,
            &key.ctx_cred,
            spend_challenge.spend_amount,
            spend_challenge.max_top_up,
            &spend_challenge.ctx_spend().unwrap(),
        )
        .unwrap();
        let presentation = EcActPresentationAndUpdate {
            key_id: key.key_id,
            spend,
        };
        let auth = Authorization::Presentation(TypedPayload {
            type_id: act,
            bytes: presentation.to_bytes(),
        })
        .to_header_value()
        .unwrap();
        let result = client
            .get(&resource)
            .header(AUTHORIZATION, auth)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        let update = if turn == 1 {
            // Omit delivery of the update to the wallet; recover the recorded result by handle.
            drop(result);
            let addr = moderator.local_addr;
            let origin = moderator.origin.clone();
            moderator.shutdown().await;
            moderator = spawn_moderator_proxy(
                addr,
                tls.clone(),
                open_store(),
                config.clone(),
                Some(origin),
            )
            .await
            .unwrap();
            client = ca.http_client().unwrap();
            let auth = Authorization::Recovery(TypedPayload {
                type_id: act,
                bytes: presentation.recovery_handle().to_bytes().to_vec(),
            })
            .to_header_value()
            .unwrap();
            let recovered = client
                .post(issue.clone())
                .header(AUTHORIZATION, auth)
                .send()
                .await
                .unwrap();
            assert_eq!(recovered.status(), StatusCode::OK);
            credential_field(&recovered)
        } else {
            let field = credential_field(&result);
            assert_eq!(result.text().await.unwrap(), "protected fixture");
            field
        };
        let CredentialField::Update {
            replacement: Some(replacement),
            ..
        } = update
        else {
            panic!("missing credential replacement");
        };
        let refund = EcActUpdate::from_bytes(&params, &replacement).unwrap();
        credential = ec_act::finalize_refund(
            &params,
            &key.public_key,
            &key.ctx_cred,
            pending,
            &refund.refund,
        )
        .unwrap();
        assert_eq!(credential.balance(), policy.initial_credits);
        assert_eq!(hits.load(Ordering::SeqCst), turn + 1);
    }
    moderator.shutdown().await;
    origin_task.abort();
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
