//! **EXPERIMENTAL AND NOT INTEROPERABLE.** The IHAT construction from the
//! upstream `draft-authors-mole-crypto.md`, with every unspecified parameter
//! guessed by this crate.
//!
//! # What this is
//!
//! Unlike [`super::insecure_mock`], this is a real implementation of the real
//! construction. The blinding works, the endorsement is publicly verifiable, the
//! Anchor never learns the nullifier, and issuer hiding is a genuine 1-of-n OR
//! proof. The algebra is the draft's algebra.
//!
//! # Why you still must not deploy it
//!
//! The crypto draft is roughly fifty lines of prose. It names no group, no hash,
//! no domain separation tags, no wire encodings, and publishes no test vectors.
//! Turning it into code required inventing all of that. Every invention below is a
//! place where this implementation will disagree with the eventual specification
//! and with every other implementation:
//!
//! | What the draft leaves open | What this profile does | Issue |
//! |---|---|---|
//! | Group is unnamed; `Point[33]` implies SEC1, ristretto255 encodes to 32 | ristretto255, with a `0x00` tag byte filling the 33rd | [#1] |
//! | No hash-to-curve suite or DST | `expand_message_xmd(SHA-256)`, DSTs below | [#2] |
//! | `H` is only "sufficiently long" | SHA-256, widened to 64 bytes before reduction | [#3] |
//! | Fiat–Shamir transcripts unspecified | canonical fixed-width encodings, ordered as written | [#4] |
//! | Pedersen generator undefined; `C'` used before it is defined | hash-to-group of a fixed label; assumed `a'G + b'H` | [#5] |
//! | OR proof "sigma stacking" unspecified | textbook CDS OR proof, `O(n)`, not compacted | [#6] |
//! | `m` never defined; relation to `nf` unstated | `m = opaque<V>(endorsement_context) \|\| nf[32]` | [#7] |
//! | Where `challenge_digest` binds | into the OR-proof transcript | [#8] |
//!
//! Two further gaps are tracked but not closeable here: there are no test vectors
//! to validate against ([#10]) and the two grant exchanges still have no
//! correlation mechanism ([#11]). [#13] indexes all of it.
//!
//! [#1]: https://github.com/OR13/mole/issues/1
//! [#2]: https://github.com/OR13/mole/issues/2
//! [#3]: https://github.com/OR13/mole/issues/3
//! [#4]: https://github.com/OR13/mole/issues/4
//! [#5]: https://github.com/OR13/mole/issues/5
//! [#6]: https://github.com/OR13/mole/issues/6
//! [#7]: https://github.com/OR13/mole/issues/7
//! [#8]: https://github.com/OR13/mole/issues/8
//! [#9]: https://github.com/OR13/mole/issues/9
//! [#10]: https://github.com/OR13/mole/issues/10
//! [#11]: https://github.com/OR13/mole/issues/11
//! [#13]: https://github.com/OR13/mole/issues/13
//!
//! Beyond the guesses, the construction itself is still moving: upstream PR #38
//! patched a "PQ tagging attack" and PR #39 ("Add more text to try to define
//! proof") is open at the time of writing. It has had no public cryptanalysis and
//! no security proof. `EXP-IHAT-PROFILE.md` records all of this in full.
//!
//! # A security property the draft does not state
//!
//! The Anchor MUST draw `a'`, `b'`, `t'` freshly per session and MUST NOT reuse
//! them. If a Client can induce the Anchor to reuse `t'` and `a'` across two
//! sessions, it obtains `r'_1 = t' + e'_1 a' x` and `r'_2 = t' + e'_2 a' x` for
//! chosen `e'_1 != e'_2`; subtracting yields `a'x`, and `a'` is sent in the clear,
//! so the Anchor's secret key `x` falls out. This rules out deriving the nonces
//! deterministically from the request, which is why [`ExpAnchor`] holds an RNG.
//! The draft says nothing about it — see [#9], which is worth reporting upstream.

// This module's identifiers are the draft's identifiers. `x`, `G`, `k`, `a'`,
// `b'`, `t'`, `T1'`, `T2'` are the names the construction is written in, and the
// whole point of a reference implementation is that a reader can check it against
// the document line by line. Renaming them to satisfy a similarity heuristic
// would cost exactly the property that makes this code auditable.
#![allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::struct_field_names
)]

use core::cell::RefCell;

use alloc::vec::Vec;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use sha2::{Digest, Sha256};

use crate::binding::ChallengeDigest;
use crate::codec::{encode_varint, write_opaque_v, Reader};
use crate::crypto::{IhatAnchor, IhatClient, IhatVerifier, RandomSource, VerifiedEndorsement};
use crate::endorsement::Point;
use crate::error::{Error, Result};

/// The base domain separation string for this profile.
///
/// Chosen by this crate. The drafts specify no DST, and RFC 9380 requires one to
/// be protocol-unique — so this value deliberately names the implementation
/// rather than MoLE, because it is not MoLE's.
pub const DST_BASE: &[u8] = b"OR13_EXP_MOLE";

const DST_H2G_M: &[u8] = b"OR13_EXP_MOLE/h2g/m/v1";
const DST_H2G_PEDERSEN: &[u8] = b"OR13_EXP_MOLE/h2g/pedersen-H/v1";
const DST_CHAL_ENDORSEMENT: &[u8] = b"OR13_EXP_MOLE/chal/endorsement/v1";
const DST_CHAL_DLEQ: &[u8] = b"OR13_EXP_MOLE/chal/dleq/v1";
const DST_CHAL_OR: &[u8] = b"OR13_EXP_MOLE/chal/or/v1";

/// Tag byte prefixed to a 32-byte ristretto encoding to fill `Point[33]`.
const POINT_TAG: u8 = 0x00;

// ---------------------------------------------------------------------------
// Hashing (guesses 3, 4, 5)
// ---------------------------------------------------------------------------

/// `expand_message_xmd` with SHA-256, per Section 5.3.1 of RFC 9380.
///
/// The draft calls for a hash "whose output length is sufficiently long" without
/// naming one. This profile uses SHA-256 and widens it here, so that reduction
/// into the ristretto255 scalar field is unbiased: a bare 32-byte SHA-256 output
/// reduced mod the group order is measurably skewed, and 64 bytes is not.
fn expand_message_xmd_sha256(msg: &[&[u8]], dst: &[u8]) -> [u8; 64] {
    const B_IN_BYTES: usize = 32;
    const S_IN_BYTES: usize = 64;
    const LEN_IN_BYTES: usize = 64;
    // ell = ceil(64 / 32) = 2, comfortably inside the 255 limit, and the DSTs in
    // this module are all far shorter than 255 bytes, so RFC 9380's abort
    // conditions are unreachable here.

    // dst_prime = DST || I2OSP(len(DST), 1)
    let mut dst_prime = Vec::with_capacity(dst.len() + 1);
    dst_prime.extend_from_slice(dst);
    dst_prime.push(u8::try_from(dst.len()).expect("DST shorter than 256 bytes"));

    // b_0 = H(Z_pad || msg || I2OSP(len_in_bytes, 2) || I2OSP(0, 1) || dst_prime)
    let mut h = Sha256::new();
    h.update([0u8; S_IN_BYTES]);
    for part in msg {
        h.update(part);
    }
    h.update(
        u16::try_from(LEN_IN_BYTES)
            .expect("64 fits u16")
            .to_be_bytes(),
    );
    h.update([0u8]);
    h.update(&dst_prime);
    let b_0: [u8; B_IN_BYTES] = h.finalize().into();

    // b_1 = H(b_0 || I2OSP(1, 1) || dst_prime)
    let mut h = Sha256::new();
    h.update(b_0);
    h.update([1u8]);
    h.update(&dst_prime);
    let b_1: [u8; B_IN_BYTES] = h.finalize().into();

    // b_2 = H(strxor(b_0, b_1) || I2OSP(2, 1) || dst_prime)
    let mut xored = [0u8; B_IN_BYTES];
    for (i, byte) in xored.iter_mut().enumerate() {
        *byte = b_0[i] ^ b_1[i];
    }
    let mut h = Sha256::new();
    h.update(xored);
    h.update([2u8]);
    h.update(&dst_prime);
    let b_2: [u8; B_IN_BYTES] = h.finalize().into();

    let mut out = [0u8; LEN_IN_BYTES];
    out[..B_IN_BYTES].copy_from_slice(&b_1);
    out[B_IN_BYTES..].copy_from_slice(&b_2);
    out
}

/// Hashes to the ristretto255 group.
///
/// This is the `hash_to_ristretto255` construction — `expand_message_xmd` to 64
/// bytes, then the one-way map — with SHA-256 substituted for the suite's SHA-512.
fn hash_to_group(msg: &[&[u8]], dst: &[u8]) -> RistrettoPoint {
    RistrettoPoint::from_uniform_bytes(&expand_message_xmd_sha256(msg, dst))
}

/// Hashes to a scalar, reducing 64 wide bytes so the result is unbiased.
fn hash_to_scalar(msg: &[&[u8]], dst: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&expand_message_xmd_sha256(msg, dst))
}

/// The Pedersen commitment's second generator (guess 6).
///
/// The draft writes `C' = a'G + b'H` without saying where `H` comes from. If its
/// discrete log with respect to `G` were known, the commitment would not be
/// binding, so this derives it by hashing a fixed label — nothing up anyone's
/// sleeve.
fn pedersen_h() -> RistrettoPoint {
    hash_to_group(&[b"pedersen-H"], DST_H2G_PEDERSEN)
}

// ---------------------------------------------------------------------------
// Encoding (guess 2)
// ---------------------------------------------------------------------------

fn encode_point(p: &RistrettoPoint) -> Point {
    let mut out = [0u8; 33];
    out[0] = POINT_TAG;
    out[1..].copy_from_slice(&p.compress().to_bytes());
    Point(out)
}

fn decode_point(p: &Point) -> Result<RistrettoPoint> {
    if p.0[0] != POINT_TAG {
        return Err(Error::InvalidGroupElement);
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(&p.0[1..]);
    CompressedRistretto(b)
        .decompress()
        .ok_or(Error::InvalidGroupElement)
}

fn read_point(r: &mut Reader<'_>) -> Result<RistrettoPoint> {
    decode_point(&Point(r.array::<33>()?))
}

fn write_point(p: &RistrettoPoint, out: &mut Vec<u8>) {
    out.extend_from_slice(&encode_point(p).0);
}

fn read_scalar(r: &mut Reader<'_>) -> Result<Scalar> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(r.array::<32>()?))
        .ok_or(Error::InvalidGroupElement)
}

fn write_scalar(s: &Scalar, out: &mut Vec<u8>) {
    out.extend_from_slice(s.as_bytes());
}

fn random_scalar<R: RandomSource>(rng: &mut R) -> Scalar {
    let mut b = [0u8; 64];
    rng.fill_bytes(&mut b);
    Scalar::from_bytes_mod_order_wide(&b)
}

/// Draws a scalar that is invertible. Retries a bounded number of times so a
/// pathological [`RandomSource`] cannot spin forever.
fn random_nonzero_scalar<R: RandomSource>(rng: &mut R) -> Result<Scalar> {
    for _ in 0..8 {
        let s = random_scalar(rng);
        if s != Scalar::ZERO {
            return Ok(s);
        }
    }
    Err(Error::VerificationFailed)
}

// ---------------------------------------------------------------------------
// `m` (guess 9)
// ---------------------------------------------------------------------------

/// Builds `m` so that verification can expose exactly what Section 4.1.3 says it
/// exposes.
///
/// The crypto draft gives the Endorsement an `m` with `Y = Hash2Curve(m)` and
/// never defines it. Section 4.1.3 of the protocols draft says verification
/// "exposes `nf` and `endorsement_context`". Since `m` is revealed at
/// presentation, the least-invention option is to let `m` *be* those two fields,
/// so no separate derivation is needed. The Anchor never sees `m` — it receives
/// only `Y' = vY` — so this does not cost blindness.
fn encode_m(endorsement_context: &[u8], nullifier: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::new();
    write_opaque_v(endorsement_context, &mut m);
    m.extend_from_slice(nullifier);
    m
}

fn decode_m(m: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let mut r = Reader::new(m);
    let context = r.opaque_v_vec()?;
    let nullifier = r.array::<32>()?;
    r.expect_end()?;
    Ok((context, nullifier))
}

// ---------------------------------------------------------------------------
// DLEQ (Section "Issuance Step One")
// ---------------------------------------------------------------------------

/// Proves `log_G(X) == log_Yprime(Zprime)`, as the draft's reference to DLEQ
/// requires of the Anchor in exchange one.
fn dleq_prove<R: RandomSource>(
    rng: &mut R,
    x: &Scalar,
    y_prime: &RistrettoPoint,
    x_pub: &RistrettoPoint,
    z_prime: &RistrettoPoint,
) -> (Scalar, Scalar) {
    let g = RISTRETTO_BASEPOINT_POINT;
    let k = random_scalar(rng);
    let a = k * g;
    let b = k * y_prime;
    let c = dleq_challenge(y_prime, x_pub, z_prime, &a, &b);
    (c, k + c * x)
}

fn dleq_challenge(
    y_prime: &RistrettoPoint,
    x_pub: &RistrettoPoint,
    z_prime: &RistrettoPoint,
    a: &RistrettoPoint,
    b: &RistrettoPoint,
) -> Scalar {
    let g = RISTRETTO_BASEPOINT_POINT;
    // Every element is a canonical fixed-width ristretto encoding, so ordered
    // concatenation is unambiguous without length prefixes (guess 5).
    hash_to_scalar(
        &[
            &g.compress().to_bytes(),
            &y_prime.compress().to_bytes(),
            &x_pub.compress().to_bytes(),
            &z_prime.compress().to_bytes(),
            &a.compress().to_bytes(),
            &b.compress().to_bytes(),
        ],
        DST_CHAL_DLEQ,
    )
}

fn dleq_verify(
    y_prime: &RistrettoPoint,
    x_pub: &RistrettoPoint,
    z_prime: &RistrettoPoint,
    c: &Scalar,
    s: &Scalar,
) -> Result<()> {
    let g = RISTRETTO_BASEPOINT_POINT;
    let a = s * g - c * x_pub;
    let b = s * y_prime - c * z_prime;
    if dleq_challenge(y_prime, x_pub, z_prime, &a, &b) == *c {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}

// ---------------------------------------------------------------------------
// OR proof (guesses 8, 10)
// ---------------------------------------------------------------------------

/// Challenge for the 1-of-n OR proof.
///
/// `challenge_digest` enters here, and only here. The endorsement proof
/// `(e, a, b, r)` is fixed at issuance and so cannot bind a per-presentation
/// value; the OR proof is computed at presentation time, which makes it the only
/// place Section 4.1.3's "`Present` MUST bind `challenge_digest` into the proof
/// transcript" can be satisfied (guess 10).
///
/// `n` is committed as a `uint16` so that proofs over different accepted sets
/// cannot collide.
fn or_challenge(
    x_hat: &RistrettoPoint,
    keys: &[RistrettoPoint],
    commitments: &[RistrettoPoint],
    challenge_digest: &ChallengeDigest,
) -> Result<Scalar> {
    let mut transcript = Vec::new();
    transcript.extend_from_slice(&x_hat.compress().to_bytes());
    transcript.extend_from_slice(
        &u16::try_from(keys.len())
            .map_err(|_| Error::VerificationFailed)?
            .to_be_bytes(),
    );
    for k in keys {
        transcript.extend_from_slice(&k.compress().to_bytes());
    }
    for r in commitments {
        transcript.extend_from_slice(&r.compress().to_bytes());
    }
    transcript.extend_from_slice(challenge_digest.as_bytes());
    Ok(hash_to_scalar(&[&transcript], DST_CHAL_OR))
}

/// A textbook Cramer–Damgård–Schoenmakers OR proof of `∃i, γ: Xhat = γ·X_i`.
///
/// The draft says "This is a standard OR sigma proof, and we can use sigma
/// stacking to compact the proof" and specifies neither. This is the standard
/// construction without the stacking optimisation, so the proof is `O(n)` in the
/// size of the accepted Anchor set rather than compacted.
fn or_prove<R: RandomSource>(
    rng: &mut R,
    gamma: &Scalar,
    x_hat: &RistrettoPoint,
    keys: &[RistrettoPoint],
    real_index: usize,
    challenge_digest: &ChallengeDigest,
) -> Result<Vec<u8>> {
    let n = keys.len();
    let mut challenges = alloc::vec![Scalar::ZERO; n];
    let mut responses = alloc::vec![Scalar::ZERO; n];
    let mut commitments = alloc::vec![RistrettoPoint::identity(); n];

    // Simulate every branch but the real one.
    for i in 0..n {
        if i == real_index {
            continue;
        }
        challenges[i] = random_scalar(rng);
        responses[i] = random_scalar(rng);
        commitments[i] = responses[i] * keys[i] - challenges[i] * x_hat;
    }

    // Commit honestly on the real branch.
    let k = random_scalar(rng);
    commitments[real_index] = k * keys[real_index];

    let c = or_challenge(x_hat, keys, &commitments, challenge_digest)?;
    let simulated_sum: Scalar = challenges
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != real_index)
        .map(|(_, s)| *s)
        .sum();
    challenges[real_index] = c - simulated_sum;
    responses[real_index] = k + challenges[real_index] * gamma;

    let mut out = Vec::new();
    encode_varint(n as u64, &mut out)?;
    for i in 0..n {
        write_scalar(&challenges[i], &mut out);
        write_scalar(&responses[i], &mut out);
    }
    Ok(out)
}

fn or_verify(
    r: &mut Reader<'_>,
    x_hat: &RistrettoPoint,
    keys: &[RistrettoPoint],
    challenge_digest: &ChallengeDigest,
) -> Result<()> {
    let n = usize::try_from(r.varint()?).map_err(|_| Error::VerificationFailed)?;
    if n != keys.len() {
        return Err(Error::VerificationFailed);
    }
    let mut challenges = Vec::with_capacity(n);
    let mut commitments = Vec::with_capacity(n);
    for key in keys {
        let c_i = read_scalar(r)?;
        let s_i = read_scalar(r)?;
        commitments.push(s_i * key - c_i * x_hat);
        challenges.push(c_i);
    }
    let expected = or_challenge(x_hat, keys, &commitments, challenge_digest)?;
    let sum: Scalar = challenges.iter().copied().sum();
    if sum == expected {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}

// ---------------------------------------------------------------------------
// Anchor
// ---------------------------------------------------------------------------

/// An Anchor running this profile.
///
/// Holds an RNG behind a [`RefCell`] because [`IhatAnchor::sign`] takes `&self`
/// while the per-session nonces `a'`, `b'`, `t'` must be fresh — see the module
/// docs for why deriving them deterministically would leak the secret key.
#[derive(Debug)]
pub struct ExpAnchor<R: RandomSource> {
    secret: Scalar,
    rng: RefCell<R>,
}

impl<R: RandomSource> ExpAnchor<R> {
    /// Creates an Anchor from a secret scalar and a source of randomness.
    ///
    /// # Errors
    /// Returns [`Error::InvalidGroupElement`] if `secret` is not a canonical
    /// scalar, and [`Error::VerificationFailed`] if it is zero.
    pub fn new(secret: [u8; 32], rng: R) -> Result<Self> {
        let secret = Option::<Scalar>::from(Scalar::from_canonical_bytes(secret))
            .ok_or(Error::InvalidGroupElement)?;
        if secret == Scalar::ZERO {
            return Err(Error::VerificationFailed);
        }
        Ok(Self {
            secret,
            rng: RefCell::new(rng),
        })
    }
}

/// Anchor state between the two grant exchanges.
///
/// Consumed by value in [`IhatAnchor::prove`], which is what prevents the nonce
/// reuse described in the module docs.
#[derive(Debug, Clone)]
pub struct AnchorState {
    a_prime: Scalar,
    b_prime: Scalar,
    t_prime: Scalar,
}

impl<R: RandomSource> IhatAnchor for ExpAnchor<R> {
    type State = AnchorState;

    fn sign(&self, request_body: &[u8]) -> Result<(Vec<u8>, Self::State)> {
        let g = RISTRETTO_BASEPOINT_POINT;
        let mut r = Reader::new(request_body);
        let y_prime = read_point(&mut r)?;
        r.expect_end()?;
        if y_prime == RistrettoPoint::identity() {
            return Err(Error::InvalidGroupElement);
        }

        let mut rng = self.rng.borrow_mut();
        let z_prime = self.secret * y_prime;
        let a_prime = random_nonzero_scalar(&mut *rng)?;
        let b_prime = random_scalar(&mut *rng);
        let t_prime = random_scalar(&mut *rng);

        let c_prime = a_prime * g + b_prime * pedersen_h();
        let t1_prime = t_prime * y_prime;
        let t2_prime = t_prime * g;

        let x_pub = self.secret * g;
        let (dleq_c, dleq_s) = dleq_prove(&mut *rng, &self.secret, &y_prime, &x_pub, &z_prime);

        let mut body = Vec::new();
        write_point(&z_prime, &mut body);
        write_point(&c_prime, &mut body);
        write_point(&t1_prime, &mut body);
        write_point(&t2_prime, &mut body);
        write_scalar(&dleq_c, &mut body);
        write_scalar(&dleq_s, &mut body);

        Ok((
            body,
            AnchorState {
                a_prime,
                b_prime,
                t_prime,
            },
        ))
    }

    fn prove(&self, state: Self::State, request_body: &[u8]) -> Result<Vec<u8>> {
        let mut r = Reader::new(request_body);
        let e_prime = read_scalar(&mut r)?;
        r.expect_end()?;

        // r' = t' + e' a' x
        let r_prime = state.t_prime + e_prime * state.a_prime * self.secret;

        let mut body = Vec::new();
        write_scalar(&r_prime, &mut body);
        write_scalar(&state.a_prime, &mut body);
        write_scalar(&state.b_prime, &mut body);
        Ok(body)
    }

    fn public_key(&self) -> Point {
        encode_point(&(self.secret * RISTRETTO_BASEPOINT_POINT))
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// A Client running this profile.
#[derive(Debug, Clone)]
pub struct ExpClient<R: RandomSource> {
    rng: R,
}

impl<R: RandomSource> ExpClient<R> {
    /// Creates a Client drawing all blinding factors from `rng`.
    pub const fn new(rng: R) -> Self {
        Self { rng }
    }
}

/// Client state after `Prepare`.
#[derive(Debug, Clone)]
pub struct ClientState {
    anchor_public_key: Point,
    x_pub: RistrettoPoint,
    m: Vec<u8>,
    y: RistrettoPoint,
    y_prime: RistrettoPoint,
    v: Scalar,
    gamma: Scalar,
    /// Present only after `RequestProof`.
    stage_two: Option<StageTwo>,
}

#[derive(Debug, Clone)]
struct StageTwo {
    x_hat: RistrettoPoint,
    z_hat: RistrettoPoint,
    c_prime: RistrettoPoint,
    e: Scalar,
    alpha: Scalar,
    beta: Scalar,
    epsilon: Scalar,
    rho: Scalar,
}

/// A finalized Endorsement under this profile.
///
/// `gamma` and `anchor_public_key` are private Client data and are never sent;
/// the rest is exactly what a presentation reveals.
#[derive(Debug, Clone)]
pub struct ExpEndorsement {
    /// `Xhat = γX`, the randomized Anchor key that issuer hiding rests on.
    pub x_hat: RistrettoPoint,
    /// `Zhat = γxY`.
    pub z_hat: RistrettoPoint,
    /// `m`, carrying `endorsement_context` and the nullifier.
    pub m: Vec<u8>,
    /// Fiat–Shamir challenge.
    pub e: Scalar,
    /// Opened commitment scalar `a`.
    pub a: Scalar,
    /// Opened commitment scalar `b`.
    pub b: Scalar,
    /// Response scalar `r`.
    pub r: Scalar,
    /// The witness for the OR proof. Private.
    gamma: Scalar,
    /// Locates this Anchor's branch in the accepted set. Private.
    anchor_public_key: Point,
}

impl<R: RandomSource> ExpClient<R> {
    /// Runs both grant exchanges against `anchor` and returns a presentation
    /// bound to `challenge_digest`.
    pub fn grant_and_present(
        &mut self,
        anchor: &ExpAnchor<impl RandomSource>,
        endorsement_context: &[u8],
        keys: &[Point],
        challenge_digest: &ChallengeDigest,
    ) -> Result<Vec<u8>> {
        let pk = anchor.public_key();
        let (req1, state) = self.prepare(&pk, endorsement_context)?;
        let (resp1, anchor_state) = anchor.sign(&req1)?;
        let (req2, state) = self.request_proof(state, &resp1)?;
        let resp2 = anchor.prove(anchor_state, &req2)?;
        let endorsement = self.finalize(state, &resp2)?;
        self.present(&endorsement, keys, challenge_digest)
    }
}

impl<R: RandomSource> IhatClient for ExpClient<R> {
    type State = ClientState;
    type Endorsement = ExpEndorsement;

    fn prepare(
        &mut self,
        anchor_public_key: &Point,
        endorsement_context: &[u8],
    ) -> Result<(Vec<u8>, Self::State)> {
        let x_pub = decode_point(anchor_public_key)?;

        let mut nullifier = [0u8; 32];
        self.rng.fill_bytes(&mut nullifier);
        let m = encode_m(endorsement_context, &nullifier);
        let y = hash_to_group(&[&m], DST_H2G_M);
        if y == RistrettoPoint::identity() {
            return Err(Error::InvalidGroupElement);
        }

        let v = random_nonzero_scalar(&mut self.rng)?;
        let gamma = random_nonzero_scalar(&mut self.rng)?;
        let y_prime = v * y;

        let mut body = Vec::new();
        write_point(&y_prime, &mut body);

        Ok((
            body,
            ClientState {
                anchor_public_key: *anchor_public_key,
                x_pub,
                m,
                y,
                y_prime,
                v,
                gamma,
                stage_two: None,
            },
        ))
    }

    fn request_proof(
        &mut self,
        mut state: Self::State,
        response_body: &[u8],
    ) -> Result<(Vec<u8>, Self::State)> {
        let g = RISTRETTO_BASEPOINT_POINT;
        let mut r = Reader::new(response_body);
        let z_prime = read_point(&mut r)?;
        let c_prime = read_point(&mut r)?;
        let t1_prime = read_point(&mut r)?;
        let t2_prime = read_point(&mut r)?;
        let dleq_c = read_scalar(&mut r)?;
        let dleq_s = read_scalar(&mut r)?;
        r.expect_end()?;

        // The Anchor must prove it applied its real key to the blinded point.
        dleq_verify(&state.y_prime, &state.x_pub, &z_prime, &dleq_c, &dleq_s)?;

        let v_inv = state.v.invert();
        let z_hat = state.gamma * v_inv * z_prime;
        let x_hat = state.gamma * state.x_pub;

        let alpha = random_nonzero_scalar(&mut self.rng)?;
        let beta = random_scalar(&mut self.rng);
        let epsilon = random_nonzero_scalar(&mut self.rng)?;
        let rho = random_scalar(&mut self.rng);

        let alpha_inv = alpha.invert();
        let epsilon_inv = epsilon.invert();

        let c = alpha_inv * c_prime - beta * pedersen_h();
        let t1 = epsilon_inv * v_inv * (t1_prime - rho * state.y_prime);
        let t2 = epsilon_inv * (t2_prime - rho * g);

        let e = endorsement_challenge(&state.y, &z_hat, &t1, &t2, &c);
        let e_prime = epsilon * alpha_inv * state.gamma * e;

        let mut body = Vec::new();
        write_scalar(&e_prime, &mut body);

        state.stage_two = Some(StageTwo {
            x_hat,
            z_hat,
            c_prime,
            e,
            alpha,
            beta,
            epsilon,
            rho,
        });
        Ok((body, state))
    }

    fn finalize(&mut self, state: Self::State, response_body: &[u8]) -> Result<Self::Endorsement> {
        let g = RISTRETTO_BASEPOINT_POINT;
        let two = state.stage_two.ok_or(Error::VerificationFailed)?;

        let mut r = Reader::new(response_body);
        let r_prime = read_scalar(&mut r)?;
        let a_prime = read_scalar(&mut r)?;
        let b_prime = read_scalar(&mut r)?;
        r.expect_end()?;

        // "The client then checks Cprime = aprime G + bprime H, that aprime is
        // invertable" — the commitment opening.
        if a_prime == Scalar::ZERO {
            return Err(Error::VerificationFailed);
        }
        if a_prime * g + b_prime * pedersen_h() != two.c_prime {
            return Err(Error::VerificationFailed);
        }

        let alpha_inv = two.alpha.invert();
        let a = alpha_inv * a_prime;
        let b = alpha_inv * b_prime - two.beta;
        let r_final = two.epsilon.invert() * (r_prime - two.rho);

        let endorsement = ExpEndorsement {
            x_hat: two.x_hat,
            z_hat: two.z_hat,
            m: state.m,
            e: two.e,
            a,
            b,
            r: r_final,
            gamma: state.gamma,
            anchor_public_key: state.anchor_public_key,
        };

        // "The client then verifies Xhat, Zhat, m, e, a, b, r are a valid
        // endorsement as in the section below."
        verify_endorsement_proof(&endorsement)?;
        Ok(endorsement)
    }

    fn present(
        &mut self,
        endorsement: &Self::Endorsement,
        keys: &[Point],
        challenge_digest: &ChallengeDigest,
    ) -> Result<Vec<u8>> {
        let real_index = keys
            .iter()
            .position(|k| *k == endorsement.anchor_public_key)
            .ok_or(Error::UnknownAnchorKey)?;
        let decoded: Result<Vec<RistrettoPoint>> = keys.iter().map(decode_point).collect();
        let decoded = decoded?;

        let or_proof = or_prove(
            &mut self.rng,
            &endorsement.gamma,
            &endorsement.x_hat,
            &decoded,
            real_index,
            challenge_digest,
        )?;

        let mut out = Vec::new();
        write_point(&endorsement.x_hat, &mut out);
        write_point(&endorsement.z_hat, &mut out);
        write_opaque_v(&endorsement.m, &mut out);
        write_scalar(&endorsement.e, &mut out);
        write_scalar(&endorsement.a, &mut out);
        write_scalar(&endorsement.b, &mut out);
        write_scalar(&endorsement.r, &mut out);
        out.extend_from_slice(&or_proof);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

fn endorsement_challenge(
    y: &RistrettoPoint,
    z_hat: &RistrettoPoint,
    t1: &RistrettoPoint,
    t2: &RistrettoPoint,
    c: &RistrettoPoint,
) -> Scalar {
    // `e = H(Y, Zhat, T1, T2, C)`, in the draft's order (guess 5).
    hash_to_scalar(
        &[
            &y.compress().to_bytes(),
            &z_hat.compress().to_bytes(),
            &t1.compress().to_bytes(),
            &t2.compress().to_bytes(),
            &c.compress().to_bytes(),
        ],
        DST_CHAL_ENDORSEMENT,
    )
}

/// The draft's "Verifying such an endorsement", without the OR proof.
fn verify_endorsement_proof(e: &ExpEndorsement) -> Result<()> {
    let g = RISTRETTO_BASEPOINT_POINT;
    let y = hash_to_group(&[&e.m], DST_H2G_M);
    // "It checks a is not zero and Y is not the identity".
    if e.a == Scalar::ZERO || y == RistrettoPoint::identity() {
        return Err(Error::VerificationFailed);
    }
    let t1 = e.r * y - e.e * e.a * e.z_hat;
    let t2 = e.r * g - e.e * e.a * e.x_hat;
    let c = e.a * g + e.b * pedersen_h();
    if endorsement_challenge(&y, &e.z_hat, &t1, &t2, &c) == e.e {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}

/// The Moderator's verifier for this profile.
///
/// Publicly verifiable: it needs only the accepted Anchor public keys, never a
/// secret. That is the property [`super::insecure_mock`] cannot provide.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExpVerifier;

impl IhatVerifier for ExpVerifier {
    fn verify(
        &self,
        presentation: &[u8],
        keys: &[Point],
        challenge_digest: &ChallengeDigest,
    ) -> Result<VerifiedEndorsement> {
        if keys.is_empty() {
            return Err(Error::VerificationFailed);
        }
        let mut r = Reader::new(presentation);
        let x_hat = read_point(&mut r)?;
        let z_hat = read_point(&mut r)?;
        let m = r.opaque_v_vec()?;
        let e = read_scalar(&mut r)?;
        let a = read_scalar(&mut r)?;
        let b = read_scalar(&mut r)?;
        let r_scalar = read_scalar(&mut r)?;

        let decoded: Result<Vec<RistrettoPoint>> = keys.iter().map(decode_point).collect();
        let decoded = decoded?;
        or_verify(&mut r, &x_hat, &decoded, challenge_digest)?;
        r.expect_end()?;

        // Reconstruct just enough of the Endorsement to run the proof check. The
        // private fields are unused by verification, which is the point.
        let candidate = ExpEndorsement {
            x_hat,
            z_hat,
            m,
            e,
            a,
            b,
            r: r_scalar,
            gamma: Scalar::ZERO,
            anchor_public_key: Point([0u8; 33]),
        };
        verify_endorsement_proof(&candidate)?;

        let (endorsement_context, nullifier) = decode_m(&candidate.m)?;
        Ok(VerifiedEndorsement {
            nullifier: nullifier.to_vec(),
            endorsement_context,
        })
    }
}
