//! Tests for the experimental IHAT profile (`crypto::exp_ihat`).
//!
//! These assert the properties the construction is *supposed* to have, which is
//! the only validation available: the crypto draft publishes no test vectors, so
//! there is nothing to check byte-exact agreement against. Passing these tests
//! says the algebra closes and the profile is self-consistent. It says nothing
//! about whether the profile agrees with the eventual specification.

#![cfg(feature = "exp-ihat")]

use mole::binding::ChallengeDigest;
use mole::client::DeterministicRng;
use mole::crypto::exp_ihat::{ExpAnchor, ExpClient, ExpVerifier};
use mole::crypto::{IhatAnchor, IhatClient, IhatVerifier};
use mole::endorsement::Point;
use mole::error::Error;

const EPOCH: &[u8] = b"2026-07-28T00:00:00Z/PT24H";

fn anchor(seed: u8, rng_seed: u64) -> ExpAnchor<DeterministicRng> {
    ExpAnchor::new([seed; 32], DeterministicRng::new(rng_seed)).unwrap()
}

fn digest(label: &[u8]) -> ChallengeDigest {
    ChallengeDigest::new(label)
}

/// The whole flow: two grant exchanges, then a presentation a verifier accepts
/// holding nothing but public keys.
#[test]
fn grant_then_present_then_verify() {
    let a = anchor(1, 42);
    let mut client = ExpClient::new(DeterministicRng::new(7));
    let keys = vec![a.public_key()];
    let cd = digest(b"challenge-one");

    let presentation = client.grant_and_present(&a, EPOCH, &keys, &cd).unwrap();
    let verified = ExpVerifier.verify(&presentation, &keys, &cd).unwrap();

    assert_eq!(verified.endorsement_context, EPOCH);
    assert_eq!(verified.nullifier.len(), 32);
}

/// Issuer hiding: the verifier accepts against the whole accepted set, and the
/// presentation is identical in size and structure regardless of which Anchor in
/// the set actually issued.
#[test]
fn issuer_hiding_across_an_accepted_set() {
    let a0 = anchor(1, 42);
    let a1 = anchor(2, 43);
    let a2 = anchor(3, 44);
    let keys = vec![a0.public_key(), a1.public_key(), a2.public_key()];
    let cd = digest(b"challenge-set");

    let mut sizes = Vec::new();
    for (i, a) in [&a0, &a1, &a2].into_iter().enumerate() {
        let mut client = ExpClient::new(DeterministicRng::new(100 + i as u64));
        let p = client.grant_and_present(a, EPOCH, &keys, &cd).unwrap();
        // Every branch verifies against the same public set.
        ExpVerifier.verify(&p, &keys, &cd).unwrap();
        sizes.push(p.len());
    }
    // A presentation's length must not leak the issuing branch.
    assert!(
        sizes.windows(2).all(|w| w[0] == w[1]),
        "presentation size varies by issuing Anchor: {sizes:?}"
    );
}

/// The Anchor never sees the nullifier. This is the property
/// `crypto::insecure_mock` cannot provide, so it is worth asserting directly on
/// the bytes that cross the wire.
#[test]
fn anchor_never_receives_the_nullifier() {
    let a = anchor(1, 42);
    let mut client = ExpClient::new(DeterministicRng::new(7));
    let keys = vec![a.public_key()];
    let cd = digest(b"blindness");

    let (req1, state) = client.prepare(&a.public_key(), EPOCH).unwrap();
    let (resp1, astate) = a.sign(&req1).unwrap();
    let (req2, state) = client.request_proof(state, &resp1).unwrap();
    let resp2 = a.prove(astate, &req2).unwrap();
    let endorsement = client.finalize(state, &resp2).unwrap();
    let presentation = client.present(&endorsement, &keys, &cd).unwrap();

    let verified = ExpVerifier.verify(&presentation, &keys, &cd).unwrap();
    let nf = verified.nullifier;
    assert_eq!(nf.len(), 32);

    // Neither request body the Anchor received contains the nullifier, and
    // neither contains the epoch either: the Anchor sees only `Y' = vY` and a
    // blinded scalar.
    for body in [&req1, &req2] {
        assert!(
            !body.windows(nf.len()).any(|w| w == nf.as_slice()),
            "nullifier leaked to the Anchor"
        );
        assert!(
            !body.windows(EPOCH.len()).any(|w| w == EPOCH),
            "endorsement_context leaked to the Anchor"
        );
    }
    // Exchange one is a single Point[33]; exchange two is a single scalar.
    assert_eq!(req1.len(), 33);
    assert_eq!(req2.len(), 32);
}

/// Section 4.1.3: "`Verify` MUST fail when given any other `challenge_digest`."
#[test]
fn verify_fails_against_a_different_challenge_digest() {
    let a = anchor(1, 42);
    let mut client = ExpClient::new(DeterministicRng::new(7));
    let keys = vec![a.public_key()];

    let presentation = client
        .grant_and_present(&a, EPOCH, &keys, &digest(b"bound-to-this"))
        .unwrap();

    assert_eq!(
        ExpVerifier
            .verify(&presentation, &keys, &digest(b"but-not-this"))
            .unwrap_err(),
        Error::VerificationFailed
    );
}

/// Two separate grants produce unlinkable endorsements: no field is shared.
#[test]
fn separate_grants_share_no_field() {
    let a = anchor(1, 42);
    let keys = vec![a.public_key()];
    let cd = digest(b"unlinkability");

    let mut c1 = ExpClient::new(DeterministicRng::new(7));
    let mut c2 = ExpClient::new(DeterministicRng::new(8));
    let p1 = c1.grant_and_present(&a, EPOCH, &keys, &cd).unwrap();
    let p2 = c2.grant_and_present(&a, EPOCH, &keys, &cd).unwrap();

    assert_ne!(p1, p2);
    // Xhat is the randomized Anchor key; distinct gamma means distinct Xhat, so
    // presentations cannot be linked to each other by it.
    assert_ne!(p1[..33], p2[..33]);
    let v1 = ExpVerifier.verify(&p1, &keys, &cd).unwrap();
    let v2 = ExpVerifier.verify(&p2, &keys, &cd).unwrap();
    assert_ne!(v1.nullifier, v2.nullifier);
}

/// An Anchor outside the accepted set cannot produce an acceptable presentation.
#[test]
fn anchor_outside_the_accepted_set_is_rejected() {
    let trusted = anchor(1, 42);
    let rogue = anchor(9, 99);
    let keys = vec![trusted.public_key()];
    let cd = digest(b"rogue");

    let mut client = ExpClient::new(DeterministicRng::new(7));
    // `present` cannot even locate a branch for an untrusted Anchor.
    assert_eq!(
        client
            .grant_and_present(&rogue, EPOCH, &keys, &cd)
            .unwrap_err(),
        Error::UnknownAnchorKey
    );
}

/// A presentation verified against a set the Client did not prove over fails.
#[test]
fn substituting_the_accepted_set_fails() {
    let a0 = anchor(1, 42);
    let a1 = anchor(2, 43);
    let issued_over = vec![a0.public_key(), a1.public_key()];
    let cd = digest(b"set-substitution");

    let mut client = ExpClient::new(DeterministicRng::new(7));
    let p = client
        .grant_and_present(&a0, EPOCH, &issued_over, &cd)
        .unwrap();

    // Same size, different membership: the OR transcript commits to the keys.
    let other = vec![a1.public_key(), anchor(3, 44).public_key()];
    assert!(ExpVerifier.verify(&p, &other, &cd).is_err());

    // Different size: the proof's branch count is checked against the set.
    let shorter = vec![a0.public_key()];
    assert!(ExpVerifier.verify(&p, &shorter, &cd).is_err());
}

/// Flipping any single byte of a presentation makes it unverifiable.
#[test]
fn tampering_is_detected() {
    let a = anchor(1, 42);
    let mut client = ExpClient::new(DeterministicRng::new(7));
    let keys = vec![a.public_key()];
    let cd = digest(b"tamper");
    let good = client.grant_and_present(&a, EPOCH, &keys, &cd).unwrap();

    ExpVerifier.verify(&good, &keys, &cd).unwrap();

    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0x01;
        assert!(
            ExpVerifier.verify(&bad, &keys, &cd).is_err(),
            "byte {i} could be flipped without detection"
        );
    }
}

/// The Client rejects an Anchor that does not apply its real key, which is what
/// the DLEQ proof in exchange one is for.
#[test]
fn client_rejects_a_bad_dleq_proof() {
    let a = anchor(1, 42);
    let mut client = ExpClient::new(DeterministicRng::new(7));

    let (req1, state) = client.prepare(&a.public_key(), EPOCH).unwrap();
    let (mut resp1, _) = a.sign(&req1).unwrap();

    // Corrupt Z' — the DLEQ proof no longer matches it.
    resp1[33 * 4] ^= 0x01;
    assert!(client.request_proof(state, &resp1).is_err());
}

/// Verification needs only public keys. Constructing a verifier takes no secret,
/// which is the public-verifiability requirement of Section 9.1.1.
#[test]
fn verification_requires_no_secret() {
    let a = anchor(1, 42);
    let mut client = ExpClient::new(DeterministicRng::new(7));
    let keys = vec![a.public_key()];
    let cd = digest(b"public");
    let p = client.grant_and_present(&a, EPOCH, &keys, &cd).unwrap();

    // A verifier built from nothing at all, with only the published keys passed
    // in, accepts. Contrast `insecure_mock::InsecureVerifier`, which is
    // constructed from every Anchor's secret.
    let verifier = ExpVerifier;
    assert!(verifier.verify(&p, &keys, &cd).is_ok());
}

/// Garbage input is rejected rather than panicking.
#[test]
fn malformed_presentations_are_rejected() {
    let keys = vec![anchor(1, 42).public_key()];
    let cd = digest(b"garbage");

    for len in 0usize..80 {
        let junk = vec![0xABu8; len];
        assert!(ExpVerifier.verify(&junk, &keys, &cd).is_err());
    }
    // A non-canonical point tag is refused.
    let mut bad_tag = vec![0u8; 200];
    bad_tag[0] = 0xFF;
    assert!(ExpVerifier.verify(&bad_tag, &keys, &cd).is_err());
    // An empty accepted set has no branch to prove.
    assert!(ExpVerifier.verify(&[], &[], &cd).is_err());
}

/// Anchor keys are genuine SEC1 compressed P-256 points, which is exactly the
/// `opaque Point[33]` the protocols draft specifies.
///
/// This is the one place switching from ristretto255 to P-256 *removed* an
/// invention rather than adding one: the profile used to pad a 32-byte ristretto
/// encoding with a tag byte to reach 33. Now the width is the encoding.
#[test]
fn public_keys_are_sec1_compressed_p256_points() {
    for seed in 1u8..12 {
        let pk: Point = anchor(seed, u64::from(seed) + 500).public_key();
        assert_eq!(pk.0.len(), 33);
        // SEC1 compressed: 0x02 for even Y, 0x03 for odd. Never 0x04
        // (uncompressed), never 0x00 (the identity, or our old tag hack).
        assert!(
            pk.0[0] == 0x02 || pk.0[0] == 0x03,
            "seed {seed}: leading byte {:#04x} is not a SEC1 compressed prefix",
            pk.0[0]
        );
    }
}

/// Both SEC1 compressed prefixes actually occur, so the assertion above is not
/// passing by only ever seeing one of them.
#[test]
fn both_sec1_parity_prefixes_occur() {
    let prefixes: Vec<u8> = (1u8..40)
        .map(|seed| anchor(seed, u64::from(seed)).public_key().0[0])
        .collect();
    assert!(prefixes.contains(&0x02), "no even-Y key generated");
    assert!(prefixes.contains(&0x03), "no odd-Y key generated");
}

/// The identity has no 33-byte SEC1 encoding, so it must be refused rather than
/// truncated into something that looks like a point.
#[test]
fn the_identity_is_not_a_valid_point() {
    let keys = vec![Point([0u8; 33])];
    let cd = digest(b"identity");
    // An all-zero Point[33] is the SEC1 identity padded out; it is not decodable
    // as a group element.
    assert_eq!(
        ExpVerifier.verify(&[0u8; 240], &keys, &cd).unwrap_err(),
        Error::InvalidGroupElement
    );
}
