//! Byte-exact wire vectors.
//!
//! These pin the encoding down so that a change in output is a deliberate choice
//! rather than an accident, and so another implementation can check itself
//! against something concrete. They are this crate's vectors, not the drafts' —
//! `draft-jms-mole-protocols-00` publishes none.
//!
//! Every vector is written as hex alongside the structure that produces it.

use mole::binding::ChallengeDigest;
use mole::codec::{encode_varint, Message, Reader};
use mole::credential::{act, budget, reverse_flow, CredentialRequest, CredentialResponse};
use mole::endorsement::{ihat, longfellow, EndorsementRequest, Point};
use mole::error::Error;
use mole::http::{b64url_encode, MoleChallenge};
use mole::registry::{CredentialType, EndorsementType};
use mole::transport::{
    CredentialChallenge, CredentialPresentation, CredentialUpdate, EndorsementChallenge,
    ModeratorChallenge, MoleCredentialChallenge, MolePresentationContext, OptionalCredentialUpdate,
};

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Asserts a message encodes to `expected_hex` and decodes back to itself.
fn check<T: Message + PartialEq + core::fmt::Debug>(msg: &T, expected_hex: &str) {
    let wire = msg.to_wire().expect("encodes");
    assert_eq!(hex(&wire), expected_hex, "encoding mismatch");
    let back = T::from_wire(&unhex(expected_hex)).expect("decodes");
    assert_eq!(&back, msg, "round trip mismatch");
}

// ---------------------------------------------------------------------------
// Variable-length integers (Section 3.2 of the HTTP transport draft)
// ---------------------------------------------------------------------------

#[test]
fn varint_vectors() {
    // value, minimum-size encoding
    let cases: &[(u64, &str)] = &[
        (0, "00"),
        (1, "01"),
        (63, "3f"),
        (64, "4040"),
        (16_383, "7fff"),
        (16_384, "80004000"),
        (1_073_741_823, "bfffffff"),
        (1_073_741_824, "c000000040000000"),
        ((1 << 62) - 1, "ffffffffffffffff"),
    ];
    for (value, expected) in cases {
        let mut out = Vec::new();
        encode_varint(*value, &mut out).unwrap();
        assert_eq!(hex(&out), *expected, "encoding {value}");
        assert_eq!(Reader::new(&out).varint().unwrap(), *value);
    }
}

#[test]
fn non_minimal_varints_are_malformed() {
    // Each of these decodes to a value that fits in a shorter encoding.
    for bad in ["4000", "80000000", "c000000000000000", "4001", "800003ff"] {
        let bytes = unhex(bad);
        assert!(
            matches!(
                Reader::new(&bytes).varint(),
                Err(Error::NonMinimalVarint { .. })
            ),
            "{bad} should be rejected"
        );
    }
}

// ---------------------------------------------------------------------------
// Endorsement flow
// ---------------------------------------------------------------------------

#[test]
fn endorsement_request_vector() {
    check(
        &EndorsementRequest {
            endorsement_type: EndorsementType::IHAT,
            body: vec![0xde, 0xad, 0xbe, 0xef],
        },
        // 0002 = IHAT, 04 = varint length, then the body
        "000204deadbeef",
    );
}

#[test]
fn endorsement_challenge_vector() {
    check(
        &EndorsementChallenge {
            endorsement_type: EndorsementType::IHAT,
            anchor_context: b"epoch-1".to_vec(),
        },
        // 0002, 07, "epoch-1"
        "00020765706f63682d31",
    );
}

#[test]
fn ihat_challenge_vector_two_keys() {
    let keys = vec![Point([0x02; 33]), Point([0x03; 33])];
    let expected = format!("4042{}{}", "02".repeat(33), "03".repeat(33));
    check(&ihat::Challenge { keys }, &expected);
}

#[test]
fn ihat_challenge_empty_key_set() {
    // A zero-length accepted set is well-formed at the codec level, though a
    // Moderator publishing one accepts nothing.
    check(&ihat::Challenge { keys: vec![] }, "00");
}

#[test]
fn longfellow_presentation_vector() {
    check(
        &longfellow::Presentation {
            circuit_id: [0x11; 32],
            nullifier: vec![0xaa, 0xbb],
            proof: vec![0xcc],
        },
        &format!("{}02aabb01cc", "11".repeat(32)),
    );
}

// ---------------------------------------------------------------------------
// Credential flow
// ---------------------------------------------------------------------------

#[test]
fn credential_request_vector() {
    check(
        &CredentialRequest {
            endorsement_type: EndorsementType::IHAT,
            endorsement_presentation: vec![0x01, 0x02, 0x03],
            credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
            issuance_request: vec![0x04],
        },
        // 0002 | 03 010203 | 0002 | 01 04
        "00020301020300020104",
    );
}

#[test]
fn credential_request_with_moderator_trust_establishment() {
    // Endorsement type 0x0001 carries an empty presentation.
    check(
        &CredentialRequest {
            endorsement_type: EndorsementType::MODERATOR_TRUST_ESTABLISHMENT,
            endorsement_presentation: vec![],
            credential_type: CredentialType::ACT,
            issuance_request: vec![0xff],
        },
        "000100000101ff",
    );
}

#[test]
fn credential_response_vector() {
    check(
        &CredentialResponse {
            credential_type: CredentialType::ACT,
            issuance_response: vec![0x2a],
        },
        "0001012a",
    );
}

#[test]
fn budget_challenge_vector() {
    check(&budget::Challenge { amount: 1 }, "0000000000000001");
    check(&budget::Challenge { amount: u64::MAX }, "ffffffffffffffff");
}

#[test]
fn reverse_flow_challenge_is_zero_octets() {
    check(&reverse_flow::Challenge, "");
    // And therefore its digest is the SHA-256 of the empty string, the "constant
    // challenge_digest" of Section 5.2.2.
    assert_eq!(
        hex(ChallengeDigest::new(&[]).as_bytes()),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn act_presentation_and_update_vector() {
    let digest = ChallengeDigest([0x01; 32]);
    check(
        &act::PresentationAndUpdate {
            challenge_digest: digest,
            key_id: [0x02; 32],
            spend_proof: vec![0x03, 0x04],
        },
        &format!("{}{}020304", "01".repeat(32), "02".repeat(32)),
    );
}

// ---------------------------------------------------------------------------
// Transport structures
// ---------------------------------------------------------------------------

#[test]
fn moderator_challenge_vector() {
    let inner = ihat::Challenge { keys: vec![] }.to_wire().unwrap();
    check(
        &ModeratorChallenge {
            endorsement_type: EndorsementType::IHAT,
            challenge: inner,
        },
        // 0002 | 01 | 00  (a one-byte inner challenge: the empty key vector)
        "00020100",
    );
}

#[test]
fn credential_challenge_vector() {
    let inner = budget::Challenge { amount: 5 }.to_wire().unwrap();
    check(
        &CredentialChallenge {
            credential_type: CredentialType::BUDGET_PRIVACY_PASS,
            challenge: inner,
        },
        "0003080000000000000005",
    );
}

#[test]
fn mole_credential_challenge_vector() {
    check(
        &MoleCredentialChallenge {
            moderator_uri: b"https://m.example".to_vec(),
            presentation_context: vec![0x09],
        },
        // 0011 (17, two-byte header) | "https://m.example" | 01 09
        "001168747470733a2f2f6d2e6578616d706c650109",
    );
}

#[test]
fn mole_presentation_context_vector() {
    check(
        &MolePresentationContext {
            policy_context: b"policy-a".to_vec(),
            request_context: vec![],
        },
        "08706f6c6963792d6100",
    );
}

#[test]
fn credential_presentation_vector() {
    check(
        &CredentialPresentation {
            credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
            presentation_and_update: vec![0xab, 0xcd],
        },
        "000202abcd",
    );
}

#[test]
fn optional_credential_update_vectors() {
    // Absent: one zero octet. This is the Moderator intentionally consuming the
    // Credential, and is distinct from omitting the header.
    check(&OptionalCredentialUpdate::absent(), "00");

    // Present.
    check(
        &OptionalCredentialUpdate::present(CredentialUpdate {
            credential_type: CredentialType::PRIVACY_PASS_REVERSE_FLOW,
            update_response: vec![0x01],
        }),
        "0100020101",
    );
}

// ---------------------------------------------------------------------------
// Header carriage
// ---------------------------------------------------------------------------

#[test]
fn header_vectors() {
    let challenge = ModeratorChallenge {
        endorsement_type: EndorsementType::IHAT,
        challenge: ihat::Challenge { keys: vec![] }.to_wire().unwrap(),
    }
    .to_wire()
    .unwrap();

    assert_eq!(hex(&challenge), "00020100");
    assert_eq!(b64url_encode(&challenge), "AAIBAA");
    assert_eq!(
        MoleChallenge::new(&challenge, Some("moderator")).to_header_value(),
        r#"Mole challenge="AAIBAA", realm="moderator""#
    );
}

#[test]
fn base64url_has_no_padding_at_any_length() {
    for n in 0..8usize {
        let bytes = vec![0xABu8; n];
        let encoded = b64url_encode(&bytes);
        assert!(!encoded.contains('='), "{n} bytes encoded as {encoded}");
        assert!(!encoded.contains('+') && !encoded.contains('/'));
    }
}
