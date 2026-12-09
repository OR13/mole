//! Synthetic draft-01 grant wire fixtures; payloads are opaque to the codec.

use mole::ec_ihat_draft01::{GrantChallenges, GrantCommitments, GrantRequest, GrantResponses};
use mole::Error;

#[test]
fn request_count_is_nonzero_and_exactly_two_bytes() {
    let request = GrantRequest::new(258).unwrap();
    assert_eq!(request.to_wire(), [1, 2]);
    assert_eq!(GrantRequest::from_wire(&[1, 2]).unwrap(), request);
    assert_eq!(
        GrantRequest::from_wire(&[0, 0]),
        Err(Error::EmptyField("grant count"))
    );
    assert!(GrantRequest::from_wire(&[1]).is_err());
    assert!(GrantRequest::from_wire(&[0, 1, 2]).is_err());
}

#[test]
fn grant_vectors_use_byte_counts_not_element_counts() {
    let id = [9; 32];
    let commitments = GrantCommitments {
        session_id: id,
        messages: vec![[1; 66], [2; 66]],
    };
    let expected = [id.as_slice(), &[0x40, 0x84], &[1; 66], &[2; 66]].concat();
    assert_eq!(commitments.to_wire().unwrap(), expected);
    assert_eq!(GrantCommitments::from_wire(&expected).unwrap(), commitments);

    let challenges = GrantChallenges {
        session_id: id,
        messages: vec![[3; 32], [4; 32]],
    };
    let expected = [id.as_slice(), &[0x40, 0x40], &[3; 32], &[4; 32]].concat();
    assert_eq!(challenges.to_wire().unwrap(), expected);
    assert_eq!(GrantChallenges::from_wire(&expected).unwrap(), challenges);

    let responses = GrantResponses {
        messages: vec![[5; 96], [6; 96]],
    };
    let expected = [&[0x40, 0xc0][..], &[5; 96], &[6; 96]].concat();
    assert_eq!(responses.to_wire().unwrap(), expected);
    assert_eq!(GrantResponses::from_wire(&expected).unwrap(), responses);
}

#[test]
fn rejects_empty_ragged_nonminimal_and_trailing_vectors() {
    let id = [7; 32];
    assert!(GrantChallenges::from_wire(&[id.as_slice(), &[0]].concat()).is_err());
    assert!(GrantChallenges::from_wire(&[id.as_slice(), &[1, 0]].concat()).is_err());
    assert!(
        GrantChallenges::from_wire(&[id.as_slice(), &[0x40, 0x20], &[0; 32]].concat()).is_err()
    );
    assert!(GrantChallenges::from_wire(&[id.as_slice(), &[32], &[0; 31]].concat()).is_err());
    assert!(GrantChallenges::from_wire(&[id.as_slice(), &[32], &[0; 33]].concat()).is_err());
    assert!(GrantCommitments {
        session_id: id,
        messages: Vec::new()
    }
    .to_wire()
    .is_err());
    assert!(GrantResponses {
        messages: Vec::new()
    }
    .to_wire()
    .is_err());
}
