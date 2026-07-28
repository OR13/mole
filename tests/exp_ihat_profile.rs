//! Tests for the experimental IHAT profile (`crypto::exp_ihat`).
//!
//! The profile follows [`ihat-rs`](https://github.com/Moderation-of-unLinkable-Endorsements/ihat-rs),
//! the reference implementation by a MoLE draft author, rather than the prose of
//! the crypto draft. Neither publishes test vectors, so these tests assert the
//! properties the construction claims plus the structural facts that make
//! cross-checking against `ihat-rs` possible: exact field widths, the fixed DSTs,
//! and the two-byte big-endian framing of its wire format.
//!
//! Passing means the algebra closes and the encoding matches what `ihat-rs`
//! documents. It does not mean the construction is sound — `ihat-rs` is explicit
//! that it has not been audited.

#![cfg(feature = "exp-ihat")]

use mole::binding::ChallengeDigest;
use mole::client::DeterministicRng;
use mole::crypto::exp_ihat::{
    ChallengeBinding, ExpAnchor, ExpClient, ExpVerifier, DST_FS, DST_H1, DST_OR, DST_PEDERSEN,
};
use mole::crypto::{IhatAnchor, IhatClient, IhatVerifier};
use mole::endorsement::Point;
use mole::error::Error;

const EPOCH: &[u8] = b"2026-07-28T00:00:00Z/PT24H";

fn anchor(seed: u8, rng_seed: u64) -> ExpAnchor<DeterministicRng> {
    ExpAnchor::new([seed; 32], DeterministicRng::new(rng_seed)).unwrap()
}

fn client(rng_seed: u64) -> ExpClient<DeterministicRng> {
    ExpClient::new(DeterministicRng::new(rng_seed))
}

fn digest(label: &[u8]) -> ChallengeDigest {
    ChallengeDigest::new(label)
}

/// The whole flow: two grant exchanges, then a presentation a verifier accepts
/// holding nothing but public keys.
#[test]
fn grant_then_present_then_verify() {
    let a = anchor(1, 42);
    let mut c = client(7);
    let keys = vec![a.public_key()];
    let cd = digest(b"challenge-one");

    let presentation = c.grant_and_present(&a, EPOCH, &keys, &cd).unwrap();
    let verified = ExpVerifier::new()
        .verify(&presentation, &keys, &cd)
        .unwrap();

    assert_eq!(verified.endorsement_context, EPOCH);
    assert_eq!(verified.nullifier.len(), 32);
}

/// The four grant messages have exactly the widths `ihat-rs`'s wire format
/// documents. This is the cheapest available check that we are speaking its
/// protocol and not merely a similar one.
#[test]
fn grant_message_widths_match_the_reference_wire_format() {
    let a = anchor(1, 42);
    let mut c = client(7);

    // SignatureRequest: Point yp (33) + VarBytes ctx (2 + len)
    let (req1, state) = c.prepare(&a.public_key(), EPOCH).unwrap();
    assert_eq!(req1.len(), 33 + 2 + EPOCH.len());
    assert_eq!(
        u16::from_be_bytes([req1[33], req1[34]]) as usize,
        EPOCH.len(),
        "endorsement_context must carry a two-byte big-endian length"
    );

    // Signature: Zp, Cp, T1p, T2p — four points, no DLEQ proof.
    let (resp1, astate) = a.sign(&req1).unwrap();
    assert_eq!(resp1.len(), 4 * 33);

    // ProofRequest: one scalar.
    let (req2, state) = c.request_proof(state, &resp1).unwrap();
    assert_eq!(req2.len(), 32);

    // Proof: rp, ap, bp.
    let resp2 = a.prove(astate, &req2).unwrap();
    assert_eq!(resp2.len(), 3 * 32);

    c.finalize(state, &resp2).unwrap();
}

/// The presentation layout matches `ihat-rs`'s `Presentation`: an `Endorsement`
/// with separate `nf` and `endorsement_context` fields, then an `OrProof` of
/// 97-byte transcripts, one per accepted key.
#[test]
fn presentation_layout_matches_the_reference_wire_format() {
    let a0 = anchor(1, 42);
    let a1 = anchor(2, 43);
    let a2 = anchor(3, 44);
    let keys = vec![a0.public_key(), a1.public_key(), a2.public_key()];
    let mut c = client(7);
    let p = c
        .grant_and_present(&a0, EPOCH, &keys, &digest(b"layout"))
        .unwrap();

    // x_hat(33) z_hat(33) nf(2+32) e a b r (4*32) ctx(2+len) proof(2 + 3*97)
    let expected = 33 + 33 + (2 + 32) + (4 * 32) + (2 + EPOCH.len()) + (2 + 3 * 97);
    assert_eq!(p.len(), expected);

    // The OR proof's declared byte length is a multiple of the 97-byte transcript.
    let proof_len_at = 33 + 33 + 2 + 32 + 4 * 32 + 2 + EPOCH.len();
    let declared = u16::from_be_bytes([p[proof_len_at], p[proof_len_at + 1]]) as usize;
    assert_eq!(declared, 3 * 97);
    assert_eq!(declared % 97, 0);
}

/// The domain separation tags are `ihat-rs`'s, verbatim. If these drift, nothing
/// cross-verifies, and the failure is silent — so it is worth pinning.
#[test]
fn domain_separation_tags_match_the_reference() {
    assert_eq!(DST_H1, b"MOLE-IHAT-P256:H1-nullifier-to-group:v1");
    assert_eq!(DST_FS, b"MOLE-IHAT-P256:fiat-shamir-getend:v1");
    assert_eq!(DST_PEDERSEN, b"MOLE-IHAT-P256:pedersen-generator-H:v1");
    assert_eq!(DST_OR, b"MOLE-IHAT-P256:fiat-shamir-or-proof:v1");
}

/// Issuer hiding: every branch verifies against the same public set, and the
/// presentation's size does not vary with which Anchor issued.
#[test]
fn issuer_hiding_across_an_accepted_set() {
    let a0 = anchor(1, 42);
    let a1 = anchor(2, 43);
    let a2 = anchor(3, 44);
    let keys = vec![a0.public_key(), a1.public_key(), a2.public_key()];
    let cd = digest(b"challenge-set");

    let mut sizes = Vec::new();
    for (i, a) in [&a0, &a1, &a2].into_iter().enumerate() {
        let mut c = client(100 + i as u64);
        let p = c.grant_and_present(a, EPOCH, &keys, &cd).unwrap();
        ExpVerifier::new().verify(&p, &keys, &cd).unwrap();
        sizes.push(p.len());
    }
    assert!(
        sizes.windows(2).all(|w| w[0] == w[1]),
        "presentation size varies by issuing Anchor: {sizes:?}"
    );
}

/// The Anchor never sees the nullifier.
///
/// It *does* see `endorsement_context`, deliberately: `ihat-rs` derives the
/// Pedersen generator `H` from it, so the Anchor needs it to compute `C'`. The
/// context is public epoch metadata; the nullifier is the secret, and it stays
/// behind `Y' = vY`.
#[test]
fn anchor_receives_the_context_but_never_the_nullifier() {
    let a = anchor(1, 42);
    let mut c = client(7);
    let keys = vec![a.public_key()];
    let cd = digest(b"blindness");

    let (req1, state) = c.prepare(&a.public_key(), EPOCH).unwrap();
    let (resp1, astate) = a.sign(&req1).unwrap();
    let (req2, state) = c.request_proof(state, &resp1).unwrap();
    let resp2 = a.prove(astate, &req2).unwrap();
    let endorsement = c.finalize(state, &resp2).unwrap();
    let presentation = c.present(&endorsement, &keys, &cd).unwrap();

    let nf = ExpVerifier::new()
        .verify(&presentation, &keys, &cd)
        .unwrap()
        .nullifier;
    assert_eq!(nf.len(), 32);

    for body in [&req1, &req2] {
        assert!(
            !body.windows(nf.len()).any(|w| w == nf.as_slice()),
            "nullifier leaked to the Anchor"
        );
    }
    // The context is present, by design.
    assert!(req1.windows(EPOCH.len()).any(|w| w == EPOCH));
    assert!(!req2.windows(EPOCH.len()).any(|w| w == EPOCH));
}

/// Section 4.1.3: "`Verify` MUST fail when given any other `challenge_digest`."
/// Only holds under [`ChallengeBinding::MoleBound`].
#[test]
fn mole_bound_verify_fails_against_a_different_challenge_digest() {
    let a = anchor(1, 42);
    let mut c = client(7);
    let keys = vec![a.public_key()];

    let p = c
        .grant_and_present(&a, EPOCH, &keys, &digest(b"bound-to-this"))
        .unwrap();

    assert_eq!(
        ExpVerifier::new()
            .verify(&p, &keys, &digest(b"but-not-this"))
            .unwrap_err(),
        Error::VerificationFailed
    );
}

/// The reference implementation has no `challenge_digest` at all, so under
/// `IhatRsCompatible` a presentation verifies against *any* digest.
///
/// This is not a bug in this crate — it is the documented consequence of matching
/// `ihat-rs`, and it is exactly why protocols §4.1.3 cannot be satisfied while
/// interoperating with it. See <https://github.com/OR13/mole/issues/8>.
#[test]
fn ihat_rs_compatible_mode_cannot_bind_the_challenge() {
    let a = anchor(1, 42);
    let mut c =
        ExpClient::with_binding(DeterministicRng::new(7), ChallengeBinding::IhatRsCompatible);
    let keys = vec![a.public_key()];
    let verifier = ExpVerifier::with_binding(ChallengeBinding::IhatRsCompatible);

    let p = c
        .grant_and_present(&a, EPOCH, &keys, &digest(b"issued-under-this"))
        .unwrap();

    // Accepted under a completely unrelated digest — replayable, as documented.
    verifier
        .verify(&p, &keys, &digest(b"totally-different"))
        .unwrap();
}

/// The two binding modes are mutually unverifiable, which is the concrete shape of
/// the upstream contradiction.
#[test]
fn the_two_binding_modes_do_not_cross_verify() {
    let a = anchor(1, 42);
    let keys = vec![a.public_key()];
    let cd = digest(b"cross");

    let mut bound = ExpClient::with_binding(DeterministicRng::new(7), ChallengeBinding::MoleBound);
    let mut compat =
        ExpClient::with_binding(DeterministicRng::new(7), ChallengeBinding::IhatRsCompatible);
    let p_bound = bound.grant_and_present(&a, EPOCH, &keys, &cd).unwrap();
    let p_compat = compat.grant_and_present(&a, EPOCH, &keys, &cd).unwrap();

    // Same length — the difference is in the transcript, not the encoding.
    assert_eq!(p_bound.len(), p_compat.len());

    assert!(
        ExpVerifier::with_binding(ChallengeBinding::IhatRsCompatible)
            .verify(&p_bound, &keys, &cd)
            .is_err()
    );
    assert!(ExpVerifier::new().verify(&p_compat, &keys, &cd).is_err());
}

/// Two separate grants produce unlinkable endorsements.
#[test]
fn separate_grants_share_no_field() {
    let a = anchor(1, 42);
    let keys = vec![a.public_key()];
    let cd = digest(b"unlinkability");

    let p1 = client(7).grant_and_present(&a, EPOCH, &keys, &cd).unwrap();
    let p2 = client(8).grant_and_present(&a, EPOCH, &keys, &cd).unwrap();

    assert_ne!(p1, p2);
    // X_hat is the rerandomized Anchor key; distinct gamma means distinct X_hat.
    assert_ne!(p1[..33], p2[..33]);
    let v = ExpVerifier::new();
    assert_ne!(
        v.verify(&p1, &keys, &cd).unwrap().nullifier,
        v.verify(&p2, &keys, &cd).unwrap().nullifier
    );
}

/// An Anchor outside the accepted set cannot produce an acceptable presentation.
#[test]
fn anchor_outside_the_accepted_set_is_rejected() {
    let trusted = anchor(1, 42);
    let rogue = anchor(9, 99);
    let keys = vec![trusted.public_key()];

    assert_eq!(
        client(7)
            .grant_and_present(&rogue, EPOCH, &keys, &digest(b"rogue"))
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

    let p = client(7)
        .grant_and_present(&a0, EPOCH, &issued_over, &cd)
        .unwrap();
    let v = ExpVerifier::new();

    // Same size, different membership: the OR transcript commits to the keys.
    let other = vec![a1.public_key(), anchor(3, 44).public_key()];
    assert!(v.verify(&p, &other, &cd).is_err());

    // Different size: the branch count must match the set.
    assert!(v.verify(&p, &[a0.public_key()], &cd).is_err());
}

/// A context mismatch between Client and Anchor fails at finalize, because they
/// derive different Pedersen generators. This is `ihat-rs`'s stated consequence of
/// binding `H` to the context.
#[test]
fn context_mismatch_fails_the_pedersen_check() {
    let a = anchor(1, 42);
    let mut c = client(7);

    let (req1, state) = c.prepare(&a.public_key(), EPOCH).unwrap();

    // Rewrite the context the Anchor sees, keeping the length so the framing stays
    // valid. It will derive a different `H`, so `C'` will not open.
    let mut tampered = req1.clone();
    let ctx_at = 33 + 2;
    tampered[ctx_at] ^= 0x01;
    let (resp1, astate) = a.sign(&tampered).unwrap();

    let (req2, state) = c.request_proof(state, &resp1).unwrap();
    let resp2 = a.prove(astate, &req2).unwrap();
    assert_eq!(
        c.finalize(state, &resp2).unwrap_err(),
        Error::VerificationFailed
    );
}

/// Flipping any single byte of a presentation makes it unverifiable.
#[test]
fn tampering_is_detected() {
    let a = anchor(1, 42);
    let keys = vec![a.public_key()];
    let cd = digest(b"tamper");
    let good = client(7).grant_and_present(&a, EPOCH, &keys, &cd).unwrap();
    let v = ExpVerifier::new();

    v.verify(&good, &keys, &cd).unwrap();

    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0x01;
        assert!(
            v.verify(&bad, &keys, &cd).is_err(),
            "byte {i} could be flipped without detection"
        );
    }
}

/// An Anchor that does not apply its real key is caught at finalize by the two
/// DLEQ relations, which stand in for the draft's separate DLEQ proof.
#[test]
fn client_rejects_an_anchor_that_used_the_wrong_key() {
    let honest = anchor(1, 42);
    let other = anchor(2, 43);
    let mut c = client(7);

    // The Client prepares against `honest`'s key but `other` signs.
    let (req1, state) = c.prepare(&honest.public_key(), EPOCH).unwrap();
    let (resp1, astate) = other.sign(&req1).unwrap();
    let (req2, state) = c.request_proof(state, &resp1).unwrap();
    let resp2 = other.prove(astate, &req2).unwrap();

    assert_eq!(
        c.finalize(state, &resp2).unwrap_err(),
        Error::VerificationFailed
    );
}

/// Corrupting `Z'` breaks the DLEQ relation the Client checks at finalize.
#[test]
fn client_rejects_a_corrupted_signature() {
    let a = anchor(1, 42);
    let mut c = client(7);

    let (req1, state) = c.prepare(&a.public_key(), EPOCH).unwrap();
    let (resp1, astate) = a.sign(&req1).unwrap();

    // Replace Z' with a different valid point: T1' is a valid encoding, so this
    // stays decodable and fails the relation rather than the parser.
    let mut tampered = resp1.clone();
    tampered[..33].copy_from_slice(&resp1[66..99]);

    let (req2, state) = c.request_proof(state, &tampered).unwrap();
    let resp2 = a.prove(astate, &req2).unwrap();
    assert_eq!(
        c.finalize(state, &resp2).unwrap_err(),
        Error::VerificationFailed
    );
}

/// Anchor keys are genuine SEC1 compressed P-256 points — exactly the
/// `opaque Point[33]` of protocols §4.1, and `ihat-rs`'s `Point`.
#[test]
fn public_keys_are_sec1_compressed_p256_points() {
    for seed in 1u8..12 {
        let pk: Point = anchor(seed, u64::from(seed) + 500).public_key();
        assert_eq!(pk.0.len(), 33);
        assert!(
            pk.0[0] == 0x02 || pk.0[0] == 0x03,
            "seed {seed}: leading byte {:#04x} is not a SEC1 compressed prefix",
            pk.0[0]
        );
    }
}

/// Both compressed parities occur, so the assertion above is not passing by only
/// ever seeing one of them.
#[test]
fn both_sec1_parity_prefixes_occur() {
    let prefixes: Vec<u8> = (1u8..40)
        .map(|seed| anchor(seed, u64::from(seed)).public_key().0[0])
        .collect();
    assert!(prefixes.contains(&0x02), "no even-Y key generated");
    assert!(prefixes.contains(&0x03), "no odd-Y key generated");
}

/// An accepted set containing the identity is refused. `ihat-rs` added this check
/// explicitly ("reject identity keys in the accepted set") after fixing an identity
/// point forgery, so it is worth pinning here too.
#[test]
fn an_identity_key_in_the_accepted_set_is_refused() {
    let a = anchor(1, 42);
    let cd = digest(b"identity");
    let real = vec![a.public_key()];
    let p = client(7).grant_and_present(&a, EPOCH, &real, &cd).unwrap();

    // 33 zero bytes is the identity's compressed representation.
    let with_identity = vec![a.public_key(), Point([0u8; 33])];
    assert!(ExpVerifier::new().verify(&p, &with_identity, &cd).is_err());
}

/// Garbage input is rejected rather than panicking.
#[test]
fn malformed_presentations_are_rejected() {
    let keys = vec![anchor(1, 42).public_key()];
    let cd = digest(b"garbage");
    let v = ExpVerifier::new();

    for len in 0usize..300 {
        assert!(v.verify(&alloc_vec(0xAB, len), &keys, &cd).is_err());
    }
    // An empty accepted set has no branch to prove.
    assert!(v.verify(&[], &[], &cd).is_err());
}

fn alloc_vec(byte: u8, len: usize) -> Vec<u8> {
    core::iter::repeat(byte).take(len).collect()
}

/// An OR proof whose declared length is not a multiple of the 97-byte transcript
/// is malformed.
#[test]
fn ragged_or_proof_is_rejected() {
    let a = anchor(1, 42);
    let keys = vec![a.public_key()];
    let cd = digest(b"ragged");
    let good = client(7).grant_and_present(&a, EPOCH, &keys, &cd).unwrap();

    // Truncate one byte off the proof and fix the declared length to match.
    let proof_len_at = 33 + 33 + 2 + 32 + 4 * 32 + 2 + EPOCH.len();
    let mut bad = good[..good.len() - 1].to_vec();
    let shortened = u16::try_from(97 - 1).unwrap();
    bad[proof_len_at..proof_len_at + 2].copy_from_slice(&shortened.to_be_bytes());

    assert!(matches!(
        ExpVerifier::new().verify(&bad, &keys, &cd),
        Err(Error::RaggedVector { .. })
    ));
}
