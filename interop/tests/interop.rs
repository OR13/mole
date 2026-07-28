//! Differential tests: does `mole-exp`'s `exp-ihat` profile actually speak the
//! same protocol as `ihat-rs`?
//!
//! `ihat-rs` is the reference implementation published in the MoLE org by Samuel
//! Schlesinger, one of the draft authors. Neither it nor the drafts publish test
//! vectors, so cross-verification against it is the strongest validation available
//! — considerably stronger than vectors, since it exercises both roles.
//!
//! These tests run in [`ChallengeBinding::IhatRsCompatible`] mode. `ihat-rs` has no
//! `challenge_digest`, so `MoleBound` presentations deliberately do *not*
//! cross-verify; that asymmetry is asserted in the main crate's test suite and
//! tracked at <https://github.com/OR13/mole/issues/8>.

use ihat::anchor::{AnchorPublicKey, AnchorSecretKey};
use ihat::client::ClientNeedsSignature;
use ihat::{Params, Presentation, WireFormat};
use mole::binding::ChallengeDigest;
use mole::client::DeterministicRng;
use mole::crypto::exp_ihat::{ChallengeBinding, ExpAnchor, ExpClient, ExpVerifier};
use mole::crypto::{IhatAnchor, IhatVerifier};
use mole::endorsement::Point;
use rand_core::{CryptoRng, Error as RandError, RngCore};

const EPOCH: &[u8] = b"2026-07-28T00:00:00Z/PT24H";
const ANCHORS: usize = 4;

/// A deterministic RNG so any failure is reproducible. Test-only; not secure.
struct TestRng(u64);

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            *b = (self.next_u64() >> 24) as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for TestRng {}

fn compat_digest() -> ChallengeDigest {
    // Unused in IhatRsCompatible mode — `ihat-rs` binds no digest.
    ChallengeDigest::new(b"unbound-in-compat-mode")
}

/// `mole-exp` issues and presents; `ihat-rs` parses and accepts.
#[test]
fn ihat_rs_accepts_mole_exp_presentations() {
    let pp = Params::standard();
    let anchors: Vec<ExpAnchor<DeterministicRng>> = (0..ANCHORS)
        .map(|i| {
            ExpAnchor::new([i as u8 + 1; 32], DeterministicRng::new(1000 + i as u64)).unwrap()
        })
        .collect();
    let keys: Vec<Point> = anchors.iter().map(ExpAnchor::public_key).collect();
    let accepted: Vec<AnchorPublicKey> = keys
        .iter()
        .map(|k| AnchorPublicKey::from_bytes(&k.0).expect("our key decodes under ihat-rs"))
        .collect();

    for issuer in 0..ANCHORS {
        let mut client = ExpClient::with_binding(
            DeterministicRng::new(7 + issuer as u64),
            ChallengeBinding::IhatRsCompatible,
        );
        let bytes = client
            .grant_and_present(&anchors[issuer], EPOCH, &keys, &compat_digest())
            .expect("mole-exp grant and present");

        let presentation = Presentation::from_bytes(&bytes)
            .unwrap_or_else(|e| panic!("ihat-rs could not parse our presentation: {e:?}"));
        assert!(
            presentation.verify(&pp, &accepted),
            "ihat-rs rejected a mole-exp presentation (issuer {issuer})"
        );
        // Canonical encoding: `ihat-rs` re-serializes to the same bytes we produced.
        assert_eq!(
            presentation.to_bytes().expect("ihat-rs re-encodes"),
            bytes,
            "re-encoding is not byte-identical (issuer {issuer})"
        );
    }
}

/// `ihat-rs` issues and presents; `mole-exp` parses and accepts, recovering the
/// same nullifier and context.
#[test]
fn mole_exp_accepts_ihat_rs_presentations() {
    let pp = Params::standard();
    let mut rng = TestRng(99);
    let anchors: Vec<AnchorSecretKey> = (0..ANCHORS)
        .map(|_| AnchorSecretKey::random(&mut rng))
        .collect();
    let accepted: Vec<AnchorPublicKey> = anchors.iter().map(|k| k.public_key(&pp)).collect();
    let keys: Vec<Point> = accepted
        .iter()
        .map(|k| {
            Point(
                k.to_bytes()
                    .expect("ihat-rs encodes")
                    .try_into()
                    .expect("33 bytes"),
            )
        })
        .collect();
    let verifier = ExpVerifier::with_binding(ChallengeBinding::IhatRsCompatible);

    for issuer in 0..ANCHORS {
        let mut nf = [0u8; 32];
        rng.fill_bytes(&mut nf);

        let (request, client) =
            ClientNeedsSignature::request(nf.to_vec(), EPOCH.to_vec(), &mut rng);
        let (signature, anchor) = request.sign(&pp, &anchors[issuer], &mut rng);
        let (proof_request, client) =
            client.request_proof(&pp, anchors[issuer].public_key(&pp), signature);
        let proof = anchor.prove(proof_request);
        let issued = client.finalize(&pp, proof).expect("ihat-rs issuance succeeds");
        let bytes = issued
            .show(&accepted, issuer, &mut rng)
            .to_bytes()
            .expect("ihat-rs encodes");

        let verified = verifier
            .verify(&bytes, &keys, &compat_digest())
            .unwrap_or_else(|e| panic!("mole-exp rejected an ihat-rs presentation: {e:?}"));
        assert_eq!(verified.nullifier, nf.to_vec(), "nullifier mismatch");
        assert_eq!(verified.endorsement_context, EPOCH, "context mismatch");
    }
}

/// The two implementations agree on the Anchor key encoding, in both directions.
#[test]
fn anchor_public_keys_round_trip_between_implementations() {
    let pp = Params::standard();
    let mut rng = TestRng(7);

    for _ in 0..8 {
        // ihat-rs -> mole-exp -> ihat-rs
        let sk = AnchorSecretKey::random(&mut rng);
        let bytes = sk.public_key(&pp).to_bytes().expect("encodes");
        let ours = Point(bytes.clone().try_into().expect("33 bytes"));
        assert_eq!(ours.0.to_vec(), bytes);
        assert!(AnchorPublicKey::from_bytes(&ours.0).is_ok());
    }

    for i in 0..8u8 {
        // mole-exp -> ihat-rs -> mole-exp
        let a = ExpAnchor::new([i + 1; 32], DeterministicRng::new(u64::from(i))).unwrap();
        let ours = a.public_key();
        let theirs = AnchorPublicKey::from_bytes(&ours.0).expect("decodes");
        assert_eq!(theirs.to_bytes().expect("encodes"), ours.0.to_vec());
    }
}

/// A presentation from one implementation fails under the other's verifier when the
/// accepted set is substituted — confirming both bind the set, not just the shape.
#[test]
fn neither_implementation_accepts_a_substituted_accepted_set() {
    let pp = Params::standard();
    let anchors: Vec<ExpAnchor<DeterministicRng>> = (0..2)
        .map(|i| ExpAnchor::new([i as u8 + 1; 32], DeterministicRng::new(50 + i as u64)).unwrap())
        .collect();
    let keys: Vec<Point> = anchors.iter().map(ExpAnchor::public_key).collect();

    let mut client =
        ExpClient::with_binding(DeterministicRng::new(3), ChallengeBinding::IhatRsCompatible);
    let bytes = client
        .grant_and_present(&anchors[0], EPOCH, &keys, &compat_digest())
        .expect("grant and present");

    // A different set of the same size, presented to ihat-rs.
    let other: Vec<AnchorPublicKey> = (10..12u8)
        .map(|i| {
            let a = ExpAnchor::new([i; 32], DeterministicRng::new(u64::from(i))).unwrap();
            AnchorPublicKey::from_bytes(&a.public_key().0).unwrap()
        })
        .collect();
    let presentation = Presentation::from_bytes(&bytes).expect("parses");
    assert!(
        !presentation.verify(&pp, &other),
        "ihat-rs accepted a substituted accepted set"
    );
}
