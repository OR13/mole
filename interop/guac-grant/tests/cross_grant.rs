//! Wire exchange between separate API implementations using local fixture keys.
//! The grant protocol was implemented separately; both peers use revisions
//! of the same underlying EC-IHAT cryptography.
use std::num::NonZeroU16;

use guac::{
    Anchor, AnchorConfig, AnchorSet, Client, EndorsementPolicy, GrantStep, IssuanceInput,
    Moderator, http as peer_http,
    protocol::{EndorsementRequest, EndorsementResponse},
    storage::MemoryStore,
};
use mole::{
    ec_ihat_draft01::GrantRequest,
    http_draft01::{Authorization, Challenge, GrantContentType, GrantKind, TypeId, TypedPayload},
};
use mole_ec_ihat::{
    AcceptedSet, AnchorGrant, AnchorPublicKey, AnchorSecretKey, ClientGrant, RedemptionChallenge,
    verify_redemption,
};
use sha2::{Digest, Sha256};

const EPOCH: &[u8] = b"local-cross-grant-fixture";
const CTX_RED: &[u8] = b"MOLE-EC-IHAT-ctx_red-v1";
const TYPE: u16 = 2;
const COUNT: NonZeroU16 = NonZeroU16::new(2).unwrap();

fn media_types() {
    for (kind, peer) in [
        (GrantKind::Request, peer_http::ENDORSEMENT_REQUEST),
        (GrantKind::Response, peer_http::ENDORSEMENT_RESPONSE),
    ] {
        let media = GrantContentType::new(kind, TypeId::new(TYPE).unwrap()).unwrap();
        assert_eq!(GrantContentType::parse(peer), Ok(media));
        peer_http::check_content_type(&media.to_header_value(), peer).unwrap();
    }
}

fn peer_moderator(anchors: &[AnchorConfig]) -> Moderator {
    Moderator::generate(
        "https://moderator.example/",
        4,
        b"local-cross-grant-test".to_vec(),
        EndorsementPolicy::Required(AnchorSet::new(anchors).unwrap()),
        60,
    )
    .unwrap()
}

fn local_keys(anchors: &[AnchorConfig]) -> Vec<AnchorPublicKey> {
    anchors
        .iter()
        .map(|a| AnchorPublicKey::from_bytes(&a.public_key()).unwrap())
        .collect()
}

fn native_peer_grant(anchor: &Anchor, store: &MemoryStore) -> Vec<guac::Endorsement> {
    let (req, pending) = Client.start_grant(anchor.configuration(), COUNT);
    let first = anchor.grant(store, &req, 0, 30, COUNT).unwrap();
    let GrantStep::Continue { request, pending } = pending.advance(&first).unwrap() else {
        panic!("expected second request");
    };
    let final_response = anchor.grant(store, &request, 0, 30, COUNT).unwrap();
    let GrantStep::Complete(endorsed) = pending.advance(&final_response).unwrap() else {
        panic!("expected endorsements");
    };
    assert_eq!(endorsed.len(), usize::from(COUNT.get()));
    endorsed
}

fn peer_verify(wire: &[u8], anchors: &[AnchorConfig], digest: &[u8; 32]) -> bool {
    let keys: Vec<_> = anchors
        .iter()
        .map(|a| {
            guac::ec_ihat::PublicKey::<guac::ec_ihat::DefaultBackend>::from_bytes(&a.public_key())
                .unwrap()
        })
        .collect();
    let redemption = guac::ec_ihat::Redemption::from_bytes(wire, keys.len()).unwrap();
    guac::ec_ihat::verify_redemption(&keys, &redemption, EPOCH, CTX_RED, digest).is_ok()
}

fn digests(raw: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    // Published -01 binds the decoded payload. Stock Guac adds the type and
    // a variable-length length prefix (32 encodes to the single byte 0x20).
    let bare = Sha256::digest(raw).into();
    let wrapped = Sha256::digest([&[0, 2, 0x20], raw.as_slice()].concat()).into();
    assert_ne!(bare, wrapped);
    (bare, wrapped)
}

fn raw_trial() -> bool {
    // Only enabled in the separate scratch experiment where Guac's digest
    // line was changed. Tests default to the unmodified upstream pin.
    std::env::var_os("MOLE_GUAC_RAW_DIGEST_TRIAL").is_some()
}

#[test]
fn guac_client_grants_with_mole_anchor() {
    media_types();
    let secret = AnchorSecretKey::from_seed(&[3; guac::ec_ihat::SEED_LENGTH]).unwrap();
    let config = AnchorConfig::new(&secret.public_key().to_bytes(), EPOCH.to_vec()).unwrap();
    let (request, pending) = Client.start_grant(&config, COUNT);
    let (commitments, continuation) = AnchorGrant::begin(
        &secret,
        EPOCH,
        GrantRequest::from_wire(&request.to_bytes()).unwrap(),
        COUNT.get(),
    )
    .unwrap();
    let first = EndorsementResponse::from_bytes(&commitments.to_wire().unwrap()).unwrap();
    let GrantStep::Continue { request, pending } = pending.advance(&first).unwrap() else {
        panic!("expected second request");
    };
    let last = continuation
        .respond(&request.to_bytes())
        .unwrap()
        .to_wire()
        .unwrap();
    let GrantStep::Complete(mut endorsements) = pending
        .advance(&EndorsementResponse::from_bytes(&last).unwrap())
        .unwrap()
    else {
        panic!("expected endorsements");
    };
    assert_eq!(endorsements.len(), usize::from(COUNT.get()));

    let other = Anchor::generate(EPOCH.to_vec()).unwrap();
    let anchors = [config, other.configuration().clone()];
    let moderator = peer_moderator(&anchors);
    let challenge = moderator.redemption_challenge(0).unwrap();
    let (request, pending) = Client
        .request_credential(
            IssuanceInput::Endorsement(endorsements.pop().unwrap()),
            moderator.configuration(),
            &challenge,
        )
        .unwrap();
    let header = peer_http::Authorization::Issue(request.clone()).to_string();
    let Authorization::RedeemIssue {
        redemption,
        credential_request,
    } = Authorization::parse(&header).unwrap()
    else {
        panic!("expected issuance header");
    };
    assert_eq!(redemption.bytes, request.redemption());
    assert_eq!(credential_request.bytes, request.issuance());
    let accepted_keys = local_keys(&anchors);
    let accepted = AcceptedSet {
        ctx_iss: EPOCH,
        keys: &accepted_keys,
    };
    let raw = *challenge.payload();
    let (bare, wrapped) = digests(&raw);
    assert_eq!(peer_verify(&redemption.bytes, &anchors, &bare), raw_trial());
    assert_eq!(
        peer_verify(&redemption.bytes, &anchors, &wrapped),
        !raw_trial()
    );
    assert_eq!(
        verify_redemption(
            &redemption.bytes,
            &accepted,
            &RedemptionChallenge::from_bytes(raw)
        )
        .is_ok(),
        raw_trial()
    );

    // The same proof produced after the crossed grant works at Guac's own
    // Moderator. This checks that the endorsement was usable, not just decoded.
    println!(
        "MoLE verifier accepted Guac redemption: {} (scratch raw-digest trial: {}).",
        raw_trial(),
        raw_trial()
    );
    let response = moderator
        .issue(&MemoryStore::default(), &request, 8, 0)
        .unwrap();
    assert_eq!(pending.finish(&response).unwrap().balance(), 8);
}

#[test]
fn mole_client_grants_with_guac_anchor() {
    media_types();
    let anchor = Anchor::generate(EPOCH.to_vec()).unwrap();
    let store = MemoryStore::default();
    let request = GrantRequest::new(COUNT.get()).unwrap();
    let client = ClientGrant::new(
        AnchorPublicKey::from_bytes(&anchor.configuration().public_key()).unwrap(),
        EPOCH,
        request,
    );
    let first = anchor
        .grant(
            &store,
            &EndorsementRequest::from_bytes(&request.to_wire()).unwrap(),
            0,
            30,
            COUNT,
        )
        .unwrap();
    let (second, pending) = client.challenge(&first.to_bytes()).unwrap();
    let last = anchor
        .grant(
            &store,
            &EndorsementRequest::from_bytes(&second.to_wire().unwrap()).unwrap(),
            0,
            30,
            COUNT,
        )
        .unwrap();
    let mut endorsements = pending.finish(&last.to_bytes()).unwrap();
    assert_eq!(endorsements.len(), usize::from(COUNT.get()));

    let other = Anchor::generate(EPOCH.to_vec()).unwrap();
    let anchors = [
        anchor.configuration().clone(),
        other.configuration().clone(),
    ];
    let moderator = peer_moderator(&anchors);
    let challenge = moderator.redemption_challenge(0).unwrap();
    let local_header = peer_http::Challenge::Redeem(challenge.clone()).to_string();
    let local_challenges = Challenge::parse_list(&local_header);
    let local_challenge = RedemptionChallenge::from_http(&local_challenges[0]).unwrap();
    let keys = local_keys(&anchors);
    let accepted = AcceptedSet {
        ctx_iss: EPOCH,
        keys: &keys,
    };
    let proof = endorsements
        .pop()
        .unwrap()
        .redeem(&accepted, &local_challenge)
        .unwrap();
    assert!(verify_redemption(&proof, &accepted, &local_challenge).is_ok());
    let (bare, wrapped) = digests(challenge.payload());
    assert!(peer_verify(&proof, &anchors, &bare));
    assert!(!peer_verify(&proof, &anchors, &wrapped));

    let mut control = native_peer_grant(&anchor, &store);
    let (stock_request, stock_pending) = Client
        .request_credential(
            IssuanceInput::Endorsement(control.pop().unwrap()),
            moderator.configuration(),
            &challenge,
        )
        .unwrap();
    // Keep an actual Guac-created issuance request, changing only which valid
    // endorsement redemption the Moderator is asked to accept.
    let h = Authorization::RedeemIssue {
        redemption: TypedPayload {
            type_id: TypeId::new(TYPE).unwrap(),
            bytes: proof,
        },
        credential_request: TypedPayload {
            type_id: TypeId::new(1).unwrap(),
            bytes: stock_request.issuance().to_vec(),
        },
    }
    .to_header_value()
    .unwrap();
    let peer_http::Authorization::Issue(crossed): peer_http::Authorization =
        peer_http::Authorization::parse(&h).unwrap().unwrap()
    else {
        panic!("wrong authorization type")
    };
    // Independent replay stores let the exact same issuance request be tested
    // with separate valid Endorsements in this local experiment.
    let native = moderator
        .issue(&MemoryStore::default(), &stock_request, 8, 0)
        .unwrap();
    let result = moderator.issue(&MemoryStore::default(), &crossed, 8, 0);
    if raw_trial() {
        println!("Trial: Guac accepts MoLE redemption with the draft-01 digest.");
        assert_eq!(stock_pending.finish(&result.unwrap()).unwrap().balance(), 8);
    } else {
        println!("Stock: Guac rejects MoLE redemption; native control accepted.");
        assert!(
            matches!(result, Err(guac::Error::Endorsement(_))),
            "{result:?}"
        );
        assert_eq!(stock_pending.finish(&native).unwrap().balance(), 8);
    }
}
