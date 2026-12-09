//! An adapter role and a direct upstream role exchange bytes locally.
//! The direct peer constructs its frame bytes without the library's codecs.
//! Both sides use the pinned upstream primitives: not independent crypto.

use std::collections::{BTreeMap, BTreeSet};

use ec_ihat::backend::rustcrypto::RustCrypto as PeerBackend;

use mole::ec_ihat_draft01::{GrantRequest, GrantResponses};
use mole::http_draft01::{
    Authorization, Challenge, GrantContentType, GrantKind, TypeId, TypedPayload,
};
use mole_ec_ihat::{
    AcceptedSet, AnchorGrant, AnchorPublicKey, AnchorSecretKey, ClientGrant, Error,
    RedemptionChallenge, verify_redemption,
};

const EPOCH: &[u8] = b"test-issuance-epoch";
const FIXED_CONTEXT: &[u8] = b"MOLE-EC-IHAT-ctx_red-v1";
const RAW_CHALLENGE: [u8; 32] = [9; 32];
// SHA-256 of 32 decoded 0x09 octets, computed independently of the codec.
const UPSTREAM_DIGEST: [u8; 32] = [
    0x8c, 0x0c, 0xc1, 0x7a, 0x04, 0x94, 0x2c, 0xc4, 0xf8, 0xe0, 0xfe, 0x0b, 0x30, 0x26, 0x06, 0xd3,
    0x10, 0x88, 0x60, 0xc1, 0x26, 0x42, 0x8b, 0xa2, 0xce, 0xeb, 0x5f, 0x9e, 0xd4, 0x1c, 0x2b, 0x05,
];

fn key(n: u8) -> AnchorSecretKey {
    AnchorSecretKey::from_seed(&[n; ec_ihat::SEED_LENGTH]).unwrap()
}

fn peer_key(n: u8) -> ec_ihat::SecretKey<PeerBackend> {
    ec_ihat::SecretKey::from_seed(&[n; ec_ihat::SEED_LENGTH]).unwrap()
}

fn as_peer(key: &AnchorPublicKey) -> ec_ihat::PublicKey<PeerBackend> {
    ec_ihat::PublicKey::from_bytes(&key.to_bytes()).unwrap()
}

fn as_local(key: &ec_ihat::PublicKey<PeerBackend>) -> AnchorPublicKey {
    AnchorPublicKey::from_bytes(&key.to_bytes()).unwrap()
}

#[cfg(feature = "test-boringssl")]
#[test]
fn cross_backend_test_does_not_use_the_same_backend_twice() {
    assert_ne!(
        std::any::TypeId::of::<ec_ihat::DefaultBackend>(),
        std::any::TypeId::of::<PeerBackend>(),
    );
}

fn offer() -> (Challenge, RedemptionChallenge) {
    let offer = Challenge::Redeem(TypedPayload {
        type_id: TypeId::new(2).unwrap(),
        bytes: RAW_CHALLENGE.to_vec(),
    });
    let lines = Challenge::parse_list(&offer.to_header_value());
    let decoded = RedemptionChallenge::from_http(&lines[0]).unwrap();
    (offer, decoded)
}

fn grant_media(kind: GrantKind) {
    let media = GrantContentType::new(kind, TypeId::new(2).unwrap()).unwrap();
    let expected = match kind {
        GrantKind::Request => "application/mole-endorsement-request; type=0002",
        GrantKind::Response => "application/mole-endorsement-response; type=0002",
    };
    assert_eq!(media.to_header_value(), expected);
    assert_eq!(GrantContentType::parse(expected), Ok(media));
}

fn redemption_http(bytes: Vec<u8>) -> Vec<u8> {
    // Test only: an opaque issuance payload demonstrates header carriage. It is
    // not an implemented credential protocol or a credential issuance claim.
    let header = Authorization::RedeemIssue {
        redemption: TypedPayload {
            type_id: TypeId::new(2).unwrap(),
            bytes,
        },
        credential_request: TypedPayload {
            type_id: TypeId::new(1).unwrap(),
            bytes: vec![0xAB],
        },
    }
    .to_header_value()
    .unwrap();
    let Authorization::RedeemIssue {
        redemption,
        credential_request,
    } = Authorization::parse(&header).unwrap()
    else {
        panic!("wrong authorization operation")
    };
    assert_eq!(redemption.type_id.get(), 2);
    assert_eq!(credential_request.bytes, [0xAB]);
    redemption.bytes
}

#[test]
fn local_client_grants_with_upstream_anchor_and_redeems_at_upstream_verifier() {
    let anchor = peer_key(3);
    let pk = as_local(&anchor.public_key());
    let peer_keys = [
        peer_key(2).public_key(),
        anchor.public_key(),
        peer_key(4).public_key(),
    ];
    let keys: Vec<_> = peer_keys.iter().map(as_local).collect();
    let count = GrantRequest::new(2).unwrap();
    grant_media(GrantKind::Request);
    assert_eq!(count.to_wire(), [0, 2]);

    // Reference side: call upstream directly, then independently construct
    // draft-01 wire bytes with literal byte-count prefixes for two messages.
    let mut commitments = [7; 32].to_vec();
    commitments.extend([0x40, 0x84]); // 132 encoded bytes, not a count of 2.
    let states: Vec<_> = (0..2)
        .map(|_| {
            let (state, commit) = ec_ihat::commit::<PeerBackend>(EPOCH).unwrap();
            commitments.extend(commit.to_bytes());
            state
        })
        .collect();

    grant_media(GrantKind::Response);
    let (challenges, pending) = ClientGrant::new(pk, EPOCH, count)
        .challenge(&commitments)
        .unwrap();
    let next = challenges.to_wire().unwrap();
    assert_eq!(&next[..32], &[7; 32]);
    assert_eq!(&next[32..34], &[0x40, 0x40]);
    assert_eq!(next.len(), 34 + 64);
    let mut responses = vec![0x40, 0xc0]; // 192 encoded bytes.
    for (state, raw) in states.into_iter().zip(next[34..].chunks_exact(32)) {
        let challenge = ec_ihat::ChallengeMessage::from_bytes(raw).unwrap();
        responses.extend(
            ec_ihat::respond(&anchor, state, &challenge)
                .unwrap()
                .to_bytes(),
        );
    }
    let grants = pending.finish(&responses).unwrap();
    assert_eq!(grants.len(), 2);

    let (_, decoded) = offer();
    let accepted = AcceptedSet {
        ctx_iss: EPOCH,
        keys: &keys,
    };
    let mut seen = BTreeSet::new();
    let mut wrong_digest = UPSTREAM_DIGEST;
    wrong_digest[0] ^= 1;
    for issued in grants {
        let bytes = redemption_http(issued.redeem(&accepted, &decoded).unwrap());
        let redemption = ec_ihat::Redemption::from_bytes(&bytes, keys.len()).unwrap();
        let nf = ec_ihat::verify_redemption(
            &peer_keys,
            &redemption,
            EPOCH,
            FIXED_CONTEXT,
            &UPSTREAM_DIGEST,
        )
        .unwrap();
        assert!(seen.insert(nf));
        assert!(
            ec_ihat::verify_redemption(
                &peer_keys,
                &redemption,
                EPOCH,
                FIXED_CONTEXT,
                &wrong_digest,
            )
            .is_err()
        );
    }
}

#[test]
fn upstream_client_grants_with_local_anchor_and_redeems_at_local_verifier() {
    let anchor = key(5);
    let pk = as_peer(&anchor.public_key());
    let keys = vec![
        anchor.public_key(),
        key(6).public_key(),
        key(7).public_key(),
    ];
    grant_media(GrantKind::Request);
    let request = GrantRequest::from_wire(&[0, 1]).unwrap();
    let (body, session) = AnchorGrant::begin(&anchor, EPOCH, request, 1).unwrap();
    let (other, _) = AnchorGrant::begin(&anchor, EPOCH, request, 1).unwrap();
    assert_ne!(body.session_id, other.session_id);
    grant_media(GrantKind::Response);
    let body = body.to_wire().unwrap();
    assert_eq!(&body[32..34], &[0x40, 0x42]);
    assert_eq!(body.len(), 34 + 66);
    let commitment = ec_ihat::CommitMessage::from_bytes(&body[34..]).unwrap();
    let (client, challenge) = ec_ihat::challenge(&pk, EPOCH, FIXED_CONTEXT, &commitment).unwrap();

    let mut posted = body[..32].to_vec();
    posted.push(32);
    posted.extend(challenge.to_bytes());
    let session_id = AnchorGrant::session_for(&posted).unwrap();
    // Test the ownership boundary: a caller must take state before using it.
    let mut open = BTreeMap::from([(session_id, session)]);
    let response = open
        .remove(&session_id)
        .unwrap()
        .respond(&posted)
        .unwrap()
        .to_wire()
        .unwrap();
    assert!(open.remove(&session_id).is_none());
    assert_eq!(&response[..2], &[0x40, 0x60]);
    assert_eq!(response.len(), 98);
    let response = ec_ihat::ResponseMessage::from_bytes(&response[2..]).unwrap();
    let issued = ec_ihat::finalize(&pk, client, &response).unwrap();
    let expected_nf = *issued.nullifier();
    let bytes = redemption_http(
        ec_ihat::redeem(
            &keys.iter().map(as_peer).collect::<Vec<_>>(),
            0,
            issued,
            EPOCH,
            FIXED_CONTEXT,
            &UPSTREAM_DIGEST,
        )
        .unwrap()
        .to_bytes(),
    );

    let (_, challenge) = offer();
    let accepted = AcceptedSet {
        ctx_iss: EPOCH,
        keys: &keys,
    };
    let verified = verify_redemption(&bytes, &accepted, &challenge).unwrap();
    assert_eq!(verified.ctx_iss, EPOCH);
    assert_eq!(verified.bytes, expected_nf);
    assert!(
        verify_redemption(
            &bytes,
            &accepted,
            &RedemptionChallenge::from_bytes([10; 32])
        )
        .is_err()
    );
    let wrong_epoch = AcceptedSet {
        ctx_iss: b"other epoch",
        keys: &keys,
    };
    assert!(verify_redemption(&bytes, &wrong_epoch, &challenge).is_err());
    let swapped = vec![keys[1].clone(), keys[0].clone(), keys[2].clone()];
    let wrong_order = AcceptedSet {
        ctx_iss: EPOCH,
        keys: &swapped,
    };
    assert!(verify_redemption(&bytes, &wrong_order, &challenge).is_err());
}

#[test]
fn invalid_batch_transitions_fail_without_returning_partial_state() {
    let anchor = key(7);
    let request = GrantRequest::new(2).unwrap();
    assert!(matches!(
        AnchorGrant::begin(&anchor, EPOCH, request, 0),
        Err(Error::BatchSize)
    ));
    assert!(matches!(
        AnchorGrant::begin(&anchor, EPOCH, request, 3),
        Err(Error::BatchSize)
    ));

    let (commits, state) = AnchorGrant::begin(&anchor, EPOCH, request, 2).unwrap();
    let bytes = commits.to_wire().unwrap();
    let strict = ClientGrant::new(anchor.public_key(), EPOCH, GrantRequest::new(1).unwrap());
    assert!(matches!(strict.challenge(&bytes), Err(Error::BatchSize)));

    let (mut challenges, _) = ClientGrant::new(anchor.public_key(), EPOCH, request)
        .challenge(&bytes)
        .unwrap();
    challenges.messages.pop();
    assert!(matches!(
        state.respond(&challenges.to_wire().unwrap()),
        Err(Error::BatchSize)
    ));

    let (commits, state) = AnchorGrant::begin(&anchor, EPOCH, request, 2).unwrap();
    let (mut challenges, _) = ClientGrant::new(anchor.public_key(), EPOCH, request)
        .challenge(&commits.to_wire().unwrap())
        .unwrap();
    challenges.session_id[0] ^= 1;
    assert!(matches!(
        state.respond(&challenges.to_wire().unwrap()),
        Err(Error::Session)
    ));

    let (commits, state) = AnchorGrant::begin(&anchor, EPOCH, request, 2).unwrap();
    let (challenges, pending) = ClientGrant::new(anchor.public_key(), EPOCH, request)
        .challenge(&commits.to_wire().unwrap())
        .unwrap();
    let mut replies = state.respond(&challenges.to_wire().unwrap()).unwrap();
    replies.messages.pop();
    assert!(matches!(
        pending.finish(&replies.to_wire().unwrap()),
        Err(Error::BatchSize)
    ));

    let (commits, state) = AnchorGrant::begin(&anchor, EPOCH, request, 2).unwrap();
    let (challenges, pending) = ClientGrant::new(anchor.public_key(), EPOCH, request)
        .challenge(&commits.to_wire().unwrap())
        .unwrap();
    let mut replies: GrantResponses = state.respond(&challenges.to_wire().unwrap()).unwrap();
    // One structurally valid first response and a bad second response: no
    // partially finalized Endorsements are returned.
    replies.messages[1] = [0xff; 96];
    assert!(pending.finish(&replies.to_wire().unwrap()).is_err());
}

#[test]
fn enforces_redemption_challenge_shape_and_session_prefix() {
    for field in [
        Challenge::Credential(TypedPayload {
            type_id: TypeId::new(2).unwrap(),
            bytes: vec![0; 32],
        }),
        Challenge::Redeem(TypedPayload {
            type_id: TypeId::new(1).unwrap(),
            bytes: vec![0; 32],
        }),
        Challenge::Redeem(TypedPayload {
            type_id: TypeId::new(2).unwrap(),
            bytes: vec![0; 31],
        }),
        Challenge::Redeem(TypedPayload {
            type_id: TypeId::new(2).unwrap(),
            bytes: vec![0; 33],
        }),
    ] {
        assert!(RedemptionChallenge::from_http(&field).is_err());
    }
    assert!(AnchorGrant::session_for(&[0; 31]).is_err());
}
