//! Synthetic HTTP framing fixtures for draft-jms-mole-http-transport-01.
//! The decoded fixture bytes stand in for real type-specific messages.

use mole::http_draft01::{
    Authorization, Challenge, CredentialField, GrantContentType, GrantKind, TypeId, TypedPayload,
};
use mole::Error;

fn ty(n: u16) -> TypeId {
    TypeId::new(n).unwrap()
}

fn payload(n: u16, bytes: &[u8]) -> TypedPayload {
    TypedPayload {
        type_id: ty(n),
        bytes: bytes.to_vec(),
    }
}

#[test]
fn challenge_examples_round_trip_with_lowercase_type() {
    for (wire, challenge) in [
        (
            r#"Mole endorse-0002="""#,
            Challenge::Endorse(payload(2, b"")),
        ),
        (
            r#"Mole redeem-0002="YQ""#,
            Challenge::Redeem(payload(2, b"a")),
        ),
        (
            r#"Mole challenge-00af="Yg""#,
            Challenge::Credential(payload(0xaf, b"b")),
        ),
    ] {
        assert_eq!(challenge.to_header_value(), wire);
        assert_eq!(Challenge::parse_list(wire), [challenge]);
    }
    assert_eq!(
        Challenge::parse_list("mOLE CHALLENGE-00AF = Yg"),
        [Challenge::Credential(payload(0xaf, b"b"))]
    );
}

#[test]
fn challenge_list_skips_malformed_candidates_without_splitting_quotes() {
    let wire = r#"Basic realm="x,y", Mole challenge-0000="YQ", Mole bad="has \"quote\", Mole redeem-0002=YQ", challenge-0001=Yg, Mole challenge-zzz=Yg, Mole challenge-0001=Yg, extension=one, EXTENSION=two, Bearer abc==, Mole endorse-0002="""#;
    assert_eq!(
        Challenge::parse_list(wire),
        [
            Challenge::Credential(payload(1, b"b")),
            Challenge::Endorse(payload(2, b""))
        ]
    );
    assert_eq!(
        Challenge::parse_list(
            r#"Mole challenge-0001=Yg, Mole realm="unfinished, Mole challenge-0002=YQ"#
        ),
        [Challenge::Credential(payload(1, b"b"))]
    );
}

#[test]
fn malformed_tab_delimiter_does_not_discard_other_challenges() {
    let wire = "Mole challenge-0001=Yg, Mole\tredeem-0002=YQ, Mole \tchallenge-0002=Yw, Mole challenge-0003=ZA";
    assert_eq!(
        Challenge::parse_list(wire),
        [
            Challenge::Credential(payload(1, b"b")),
            Challenge::Credential(payload(3, b"d"))
        ]
    );
}

#[test]
fn challenge_defensive_validation() {
    for invalid in [
        "Mole",
        "Mole challenge-000=Yg",
        "Mole challenge-00001=Yg",
        "Mole challenge-0001=Yg, challenge-0002=YQ",
        "Mole challenge-0001=Yg, presentation-0002=YQ",
        "Mole challenge-0001=Yg, CHALLENGE-0001=YQ",
        "Mole challenge-0001=Yg, extension=",
        "Mole challenge-0001=Yg, realm=\"unterminated",
        "Mole challenge-0001=\"Yg==\"",
        "Mole challenge-0001=Yh",
        "Mole challenge-0001=Yg\r\nX: injection",
        "Mole challenge=Yg",
    ] {
        assert!(Challenge::parse_list(invalid).is_empty(), "{invalid}");
    }
}

#[test]
fn authorization_round_trips_all_three_operations() {
    for (wire, expected) in [
        (
            r#"Mole redeem-0001="", credential-request-0002="YQ""#,
            Authorization::RedeemIssue {
                redemption: payload(1, b""),
                credential_request: payload(2, b"a"),
            },
        ),
        (
            r#"Mole presentation-0002="Yg""#,
            Authorization::Presentation(payload(2, b"b")),
        ),
        (
            r#"Mole recovery-0002="Yw""#,
            Authorization::Recovery(payload(2, b"c")),
        ),
    ] {
        assert_eq!(Authorization::parse(wire).unwrap(), expected);
        assert_eq!(expected.to_header_value().unwrap(), wire);
    }
    let reversed = r#"mole CREDENTIAL-REQUEST-00AF="Y\Q", realm="local,fixture", REDEEM-0002=Yg"#;
    assert_eq!(
        Authorization::parse(reversed).unwrap(),
        Authorization::RedeemIssue {
            redemption: payload(2, b"b"),
            credential_request: payload(0xaf, b"a"),
        }
    );
    // Framing does not reinterpret an unknown type as a legacy or known type.
    let opaque = Authorization::parse("Mole presentation-fafa=YQ").unwrap();
    assert_eq!(opaque, Authorization::Presentation(payload(0xfafa, b"a")));
}

#[test]
fn authorization_rejects_ambiguous_or_invalid_parameters() {
    for invalid in [
        "Other presentation-0001=Yg",
        "Mole\tpresentation-0001=Yg",
        "Mole \tpresentation-0001=Yg",
        "Mole presentation-0000=Yg",
        "Mole presentation-0001=Yh",
        "Mole presentation-0001=\"Yg==\"",
        "Mole presentation-0001=\"Y g\"",
        "Mole presentation-0001=Yg, Presentation-0001=YQ",
        "Mole presentation-0001=Yg, extension=hi, EXTENSION=lo",
        "Mole presentation-0001=Yg, presentation-ff01=YQ",
        "Mole presentation-0001=Yg, recovery-ff01=YQ",
        "Mole presentation-0001=Yg, recovery-0=YQ",
        "Mole presentation-0001=Yg, recovery=YQ",
        "Mole redeem-0002=YQ",
        "Mole credential-request-0001=YQ",
        "Mole redeem-0001=YQ, credential-request-0002=Yg",
        "Mole redeem-0002=YQ, credential-request-0001=Yg, credential-request-0002=Yg",
        "Mole endorse-0002=YQ",
        "Mole presentation=YQ",
        "Mole presentation-0001=YQ, unknown=\"ok\"junk",
        "Mole presentation-0001=YQ, unknown=\"ok\" \"extra\"",
        "Mole presentation-0001=YQ\u{7f}",
    ] {
        assert!(Authorization::parse(invalid).is_err(), "{invalid}");
    }
    assert_eq!(TypeId::new(0), Err(Error::ReservedTypeOnWire));
    assert!(Authorization::RedeemIssue {
        redemption: payload(1, b"not the distinguished empty value"),
        credential_request: payload(2, b"opaque"),
    }
    .to_header_value()
    .is_err());
}

#[test]
fn credential_result_distinguishes_absence_consumption_and_replacement() {
    let code = ty(2);
    assert_eq!(CredentialField::parse(&[], code).unwrap(), None);
    for (wire, expected) in [
        (
            r#"response-0002="YQ""#,
            CredentialField::Issuance(payload(2, b"a")),
        ),
        (
            r#"update-0002="""#,
            CredentialField::Update {
                type_id: code,
                replacement: None,
            },
        ),
        (
            r#"update-0002="AA""#,
            CredentialField::Update {
                type_id: code,
                replacement: Some(vec![0]),
            },
        ),
    ] {
        assert_eq!(
            CredentialField::parse(&[wire], code).unwrap(),
            Some(expected.clone())
        );
        assert_eq!(expected.to_header_value().unwrap(), wire);
    }

    assert!(CredentialField::Update {
        type_id: code,
        replacement: Some(Vec::new())
    }
    .to_header_value()
    .is_err());
    assert_eq!(
        CredentialField::parse(&["UPDATE-00AF = YQ"], ty(0xaf)).unwrap(),
        Some(CredentialField::Update {
            type_id: ty(0xaf),
            replacement: Some(b"a".to_vec())
        })
    );
}

#[test]
fn credential_field_is_unique_and_tied_to_the_pending_type() {
    let code = ty(2);
    let cases: &[&[&str]] = &[
        &[""],
        &["response-0001=YQ"],
        &["update-0000=YQ"],
        &["update-0002=Yh"],
        &["update-0002="],
        &["update-0002=YQ", "update-0002=YQ"],
        &["update-0002=YQ, response-0002=YQ"],
        &["update-0002=YQ, extension=yes"],
        &["presentation-0002=YQ"],
    ];
    for values in cases {
        assert!(CredentialField::parse(values, code).is_err(), "{values:?}");
    }
}

#[test]
fn grant_content_type_keeps_request_and_response_separate() {
    for (kind, wire) in [
        (
            GrantKind::Request,
            "application/mole-endorsement-request; type=0002",
        ),
        (
            GrantKind::Response,
            "application/mole-endorsement-response; type=0002",
        ),
    ] {
        let content_type = GrantContentType::parse(wire).unwrap();
        assert_eq!(content_type.kind(), kind);
        assert_eq!(content_type.type_id(), ty(2));
        assert_eq!(content_type.to_header_value(), wire);
    }
    assert_eq!(
        GrantContentType::parse(
            r#"Application/Mole-Endorsement-Response; label="one;two"; TYPE="00AF""#
        )
        .unwrap(),
        GrantContentType::new(GrantKind::Response, ty(0xaf)).unwrap()
    );
    for invalid in [
        "application/mole-endorsement-response",
        "application/mole-endorsement-response; type=2",
        "application/mole-endorsement-response; type=0001",
        "application/mole-endorsement-response; type=0000",
        "application/mole-endorsement-response; type=0002; TYPE=0002",
        "application/mole-endorsement-response; type=0002, application/mole-endorsement-request",
        "application/octet-stream; type=0002",
    ] {
        assert!(GrantContentType::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn draft00_and_draft01_are_explicitly_separate() {
    use mole::http as legacy;
    let old = legacy::Authorization::Presentation(b"b".to_vec()).to_header_value();
    assert!(legacy::Authorization::parse(&old).is_ok());
    assert!(Authorization::parse(&old).is_err());
    let new = Authorization::Presentation(payload(2, b"b"))
        .to_header_value()
        .unwrap();
    assert!(legacy::Authorization::parse(&new).is_err());
    assert!(Authorization::parse(&new).is_ok());
}
