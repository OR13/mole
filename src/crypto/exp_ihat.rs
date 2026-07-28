//! **EXPERIMENTAL AND NOT INTEROPERABLE.** The IHAT construction from the
//! upstream `draft-authors-mole-crypto.md`, over P-256, with the parameters the
//! draft still leaves open guessed by this crate.
//!
//! # What this is
//!
//! Unlike [`super::insecure_mock`], this is a real implementation of the real
//! construction over a real curve. The blinding works, the endorsement is publicly
//! verifiable, the Anchor never learns the nullifier, and issuer hiding is a
//! genuine 1-of-n OR proof. The algebra is the draft's algebra.
//!
//! # What it aligns with
//!
//! The group is **P-256**, which is what the drafts point at, so the parts of this
//! profile that used to be inventions are now the specification:
//!
//! * A point is SEC1 **compressed**, 33 bytes — exactly the `opaque Point[33]` of
//!   `draft-jms-mole-protocols-00` §4.1. There is no padding or tagging.
//! * Hash-to-curve is RFC 9380 `P256_XMD:SHA-256_SSWU_RO_`, which is what the
//!   crypto draft's "RO based Hash2Curve function" resolves to over P-256 — and it
//!   hashes with SHA-256, so the hash is the suite's, not a choice.
//! * Scalars come from RFC 9380 `hash_to_field`, expanding to 48 bytes for P-256
//!   before reduction, so the draft's `H` "whose output length is sufficiently
//!   long" is satisfied by construction.
//! * The Pedersen second generator is `Hash2Curve("IHAT second generator")`, the
//!   literal definition added by upstream PR #39.
//!
//! # Why you still must not deploy it
//!
//! Six things remain guessed, because the crypto draft still does not supply them:
//!
//! | What the drafts leave open | What this profile does | Issue |
//! |---|---|---|
//! | The two MoLE drafts disagree on point compression: `Point[33]` vs PR #39's `bytes[65]` | compressed, matching the protocols draft the rest of this crate implements | [#1] |
//! | No domain separation tag, though RFC 9380 requires one | `OR13_EXP_MOLE-V01-…-with-P256_XMD:SHA-256_SSWU_RO_` | [#2] |
//! | `e = H(Y, Zhat, T1, T2, C)` sits outside the `draft-irtf-cfrg-fiat-shamir` framework | `hash_to_field` under its own DST | [#3] |
//! | Sigma transcripts should use the SHAKE128 sponge and group codec of `draft-irtf-cfrg-fiat-shamir` | canonical SEC1 concatenation, ordered as the draft writes it | [#4] |
//! | `C'` is used before it is defined | assumed Pedersen `a'G + b'H` | [#5] |
//! | PR #39 specifies a one-of-N trapdoor commitment tree at `O(log n)` | textbook CDS OR proof, `O(n)` | [#6] |
//! | `m` is typed `Scalar`, which cannot carry `endorsement_context` | `m = opaque<V>(endorsement_context) \|\| nf[32]` | [#7] |
//! | `challenge_digest` appears in no structure or challenge upstream | bound into the OR-proof transcript | [#8] |
//!
//! Two further gaps are tracked but not closeable here: there are no test vectors
//! to validate against ([#10]) and the two grant exchanges still have no
//! correlation mechanism ([#11]). [#13] indexes all of it.
//!
//! [#4] and [#6] are deliberate deviations from things PR #39 *does* specify, held
//! because that PR is unmerged, carries its own `TODO` on the OR proof, and would
//! pull in two further CFRG drafts. [#7] and [#8] are places where following the
//! draft would produce something that cannot satisfy the protocols draft at all.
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

use p256::elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest};
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::{Field, PrimeField};
use p256::{EncodedPoint, NistP256, ProjectivePoint, Scalar};
use sha2::Sha256;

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

/// The RFC 9380 suite this profile uses, named in every DST.
///
/// The crypto draft asks for "the RO based Hash2Curve function" over a group the
/// architecture draft is supposed to fix as P-256. That combination is exactly
/// this suite, and it hashes with SHA-256.
pub const SUITE_ID: &[u8] = b"P256_XMD:SHA-256_SSWU_RO_";

// Per RFC 9380 Section 3.1 a DST is unique to the protocol *and* names the suite,
// so that changing the group forces a different domain. These follow the
// convention of that section's examples.
const DST_H2G_M: &[u8] = b"OR13_EXP_MOLE-V01-h2g-m-with-P256_XMD:SHA-256_SSWU_RO_";
const DST_H2G_GEN2: &[u8] = b"OR13_EXP_MOLE-V01-h2g-gen2-with-P256_XMD:SHA-256_SSWU_RO_";
const DST_CHAL_ENDORSEMENT: &[u8] =
    b"OR13_EXP_MOLE-V01-chal-endorsement-with-P256_XMD:SHA-256_SSWU_RO_";
const DST_CHAL_DLEQ: &[u8] = b"OR13_EXP_MOLE-V01-chal-dleq-with-P256_XMD:SHA-256_SSWU_RO_";
const DST_CHAL_OR: &[u8] = b"OR13_EXP_MOLE-V01-chal-or-with-P256_XMD:SHA-256_SSWU_RO_";
const DST_RANDOM: &[u8] = b"OR13_EXP_MOLE-V01-rand-with-P256_XMD:SHA-256_SSWU_RO_";

/// Compressed SEC1 encoding width for P-256 — and exactly the `Point[33]` the
/// protocols draft specifies.
const POINT_LEN: usize = 33;

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/// Hashes to the group, using the RFC 9380 `P256_XMD:SHA-256_SSWU_RO_` suite.
///
/// This is the suite the crypto draft's "RO based Hash2Curve function" names once
/// the group is P-256, so `expand_message_xmd` with SHA-256 is the specified
/// expansion rather than a choice of this crate's.
fn hash_to_group(msg: &[&[u8]], dst: &[u8]) -> Result<ProjectivePoint> {
    NistP256::hash_from_bytes::<ExpandMsgXmd<Sha256>>(msg, &[dst])
        .map_err(|_| Error::InvalidGroupElement)
}

/// Hashes to a scalar via RFC 9380 `hash_to_field`.
///
/// For P-256 that expands to 48 bytes per element before reduction, which is what
/// keeps the result unbiased with respect to the group order. The draft's `H`
/// "whose output length is sufficiently long" is satisfied by construction here
/// rather than by this crate picking a width.
fn hash_to_scalar(msg: &[&[u8]], dst: &[u8]) -> Result<Scalar> {
    NistP256::hash_to_scalar::<ExpandMsgXmd<Sha256>>(msg, &[dst])
        .map_err(|_| Error::InvalidGroupElement)
}

/// The Pedersen commitment's second generator.
///
/// Upstream PR #39 defines this: "G is the generator of the group. H is
/// `Hash2Curve("IHAT second generator")`." The message below is that literal
/// string, so this matches the draft. The DST is still this crate's, because the
/// draft supplies none.
fn pedersen_h() -> Result<ProjectivePoint> {
    hash_to_group(&[b"IHAT second generator"], DST_H2G_GEN2)
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// Encodes a point as SEC1 compressed, filling the drafts' `Point[33]` exactly.
///
/// The identity has no 33-byte SEC1 encoding — SEC1 writes it as a single zero
/// octet — so it is rejected rather than silently truncated. No honest step of the
/// protocol produces it.
fn encode_point(p: &ProjectivePoint) -> Result<Point> {
    if p == &ProjectivePoint::IDENTITY {
        return Err(Error::InvalidGroupElement);
    }
    let encoded = p.to_affine().to_encoded_point(true);
    let bytes: [u8; POINT_LEN] = encoded
        .as_bytes()
        .try_into()
        .map_err(|_| Error::InvalidGroupElement)?;
    Ok(Point(bytes))
}

/// Decodes SEC1 compressed bytes, rejecting off-curve points and the identity.
fn decode_point(p: &Point) -> Result<ProjectivePoint> {
    let encoded = EncodedPoint::from_bytes(p.0).map_err(|_| Error::InvalidGroupElement)?;
    let point = Option::<ProjectivePoint>::from(ProjectivePoint::from_encoded_point(&encoded))
        .ok_or(Error::InvalidGroupElement)?;
    if point == ProjectivePoint::IDENTITY {
        return Err(Error::InvalidGroupElement);
    }
    Ok(point)
}

fn read_point(r: &mut Reader<'_>) -> Result<ProjectivePoint> {
    decode_point(&Point(r.array::<POINT_LEN>()?))
}

fn write_point(p: &ProjectivePoint, out: &mut Vec<u8>) -> Result<()> {
    out.extend_from_slice(&encode_point(p)?.0);
    Ok(())
}

/// A point's transcript bytes: the same canonical SEC1 encoding used on the wire.
fn point_bytes(p: &ProjectivePoint) -> Result<[u8; POINT_LEN]> {
    Ok(encode_point(p)?.0)
}

/// Reads a scalar, rejecting non-canonical encodings (values >= the group order).
fn read_scalar(r: &mut Reader<'_>) -> Result<Scalar> {
    let bytes: [u8; 32] = r.array::<32>()?;
    Option::<Scalar>::from(Scalar::from_repr(bytes.into())).ok_or(Error::InvalidGroupElement)
}

fn write_scalar(s: &Scalar, out: &mut Vec<u8>) {
    let bytes: [u8; 32] = s.to_bytes().into();
    out.extend_from_slice(&bytes);
}

/// Draws a uniform scalar.
///
/// Routing raw randomness through `hash_to_field` rather than reducing it directly
/// keeps the result unbiased with respect to the P-256 group order, which a bare
/// 32-byte reduction would not be.
fn random_scalar<R: RandomSource>(rng: &mut R) -> Result<Scalar> {
    let mut b = [0u8; 32];
    rng.fill_bytes(&mut b);
    hash_to_scalar(&[&b], DST_RANDOM)
}

/// Draws a scalar that is invertible. Retries a bounded number of times so a
/// pathological [`RandomSource`] cannot spin forever.
fn random_nonzero_scalar<R: RandomSource>(rng: &mut R) -> Result<Scalar> {
    for _ in 0..8 {
        let s = random_scalar(rng)?;
        if !bool::from(s.is_zero()) {
            return Ok(s);
        }
    }
    Err(Error::VerificationFailed)
}

/// Inverts a scalar, failing rather than silently yielding zero.
fn invert(s: &Scalar) -> Result<Scalar> {
    Option::<Scalar>::from(s.invert()).ok_or(Error::VerificationFailed)
}

/// Sums scalars without relying on an `Iterator::sum` impl.
fn scalar_sum(items: impl Iterator<Item = Scalar>) -> Scalar {
    items.fold(Scalar::ZERO, |acc, s| acc + s)
}

// ---------------------------------------------------------------------------
// `m` (see #7)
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
    y_prime: &ProjectivePoint,
    x_pub: &ProjectivePoint,
    z_prime: &ProjectivePoint,
) -> Result<(Scalar, Scalar)> {
    let g = ProjectivePoint::GENERATOR;
    let k = random_scalar(rng)?;
    let a = g * k;
    let b = *y_prime * k;
    let c = dleq_challenge(y_prime, x_pub, z_prime, &a, &b)?;
    Ok((c, k + c * x))
}

fn dleq_challenge(
    y_prime: &ProjectivePoint,
    x_pub: &ProjectivePoint,
    z_prime: &ProjectivePoint,
    a: &ProjectivePoint,
    b: &ProjectivePoint,
) -> Result<Scalar> {
    let g = ProjectivePoint::GENERATOR;
    // Every element is a canonical fixed-width SEC1 compressed encoding, so
    // ordered concatenation is unambiguous without length prefixes.
    hash_to_scalar(
        &[
            &point_bytes(&g)?,
            &point_bytes(y_prime)?,
            &point_bytes(x_pub)?,
            &point_bytes(z_prime)?,
            &point_bytes(a)?,
            &point_bytes(b)?,
        ],
        DST_CHAL_DLEQ,
    )
}

fn dleq_verify(
    y_prime: &ProjectivePoint,
    x_pub: &ProjectivePoint,
    z_prime: &ProjectivePoint,
    c: &Scalar,
    s: &Scalar,
) -> Result<()> {
    let g = ProjectivePoint::GENERATOR;
    let a = g * s - *x_pub * c;
    let b = *y_prime * s - *z_prime * c;
    if dleq_challenge(y_prime, x_pub, z_prime, &a, &b)? == *c {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}

// ---------------------------------------------------------------------------
// OR proof (see #6, #8)
// ---------------------------------------------------------------------------

/// Challenge for the 1-of-n OR proof.
///
/// `challenge_digest` enters here, and only here. The endorsement proof
/// `(e, a, b, r)` is fixed at issuance and so cannot bind a per-presentation
/// value; the OR proof is computed at presentation time, which makes it the only
/// place Section 4.1.3's "`Present` MUST bind `challenge_digest` into the proof
/// transcript" can be satisfied. Upstream PR #39 confirms that division — every
/// other field of its `EndorsementPresentation` is issuance-time — and omits the
/// digest entirely. See #8.
///
/// `n` is committed as a `uint16` so that proofs over different accepted sets
/// cannot collide.
fn or_challenge(
    x_hat: &ProjectivePoint,
    keys: &[ProjectivePoint],
    commitments: &[ProjectivePoint],
    challenge_digest: &ChallengeDigest,
) -> Result<Scalar> {
    let mut transcript = Vec::new();
    transcript.extend_from_slice(&point_bytes(x_hat)?);
    transcript.extend_from_slice(
        &u16::try_from(keys.len())
            .map_err(|_| Error::VerificationFailed)?
            .to_be_bytes(),
    );
    for k in keys {
        transcript.extend_from_slice(&point_bytes(k)?);
    }
    for r in commitments {
        transcript.extend_from_slice(&point_bytes(r)?);
    }
    transcript.extend_from_slice(challenge_digest.as_bytes());
    hash_to_scalar(&[&transcript], DST_CHAL_OR)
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
    x_hat: &ProjectivePoint,
    keys: &[ProjectivePoint],
    real_index: usize,
    challenge_digest: &ChallengeDigest,
) -> Result<Vec<u8>> {
    let n = keys.len();
    let mut challenges = alloc::vec![Scalar::ZERO; n];
    let mut responses = alloc::vec![Scalar::ZERO; n];
    let mut commitments = alloc::vec![ProjectivePoint::IDENTITY; n];

    // Simulate every branch but the real one.
    for i in 0..n {
        if i == real_index {
            continue;
        }
        challenges[i] = random_scalar(rng)?;
        responses[i] = random_scalar(rng)?;
        commitments[i] = keys[i] * responses[i] - *x_hat * challenges[i];
    }

    // Commit honestly on the real branch.
    let k = random_scalar(rng)?;
    commitments[real_index] = keys[real_index] * k;

    let c = or_challenge(x_hat, keys, &commitments, challenge_digest)?;
    let simulated_sum = scalar_sum(
        challenges
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != real_index)
            .map(|(_, s)| *s),
    );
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
    x_hat: &ProjectivePoint,
    keys: &[ProjectivePoint],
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
        commitments.push(*key * s_i - *x_hat * c_i);
        challenges.push(c_i);
    }
    let expected = or_challenge(x_hat, keys, &commitments, challenge_digest)?;
    let sum = scalar_sum(challenges.iter().copied());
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
    public_key: Point,
    rng: RefCell<R>,
}

impl<R: RandomSource> ExpAnchor<R> {
    /// Creates an Anchor from a secret scalar and a source of randomness.
    ///
    /// # Errors
    /// Returns [`Error::InvalidGroupElement`] if `secret` is not a canonical
    /// scalar, and [`Error::VerificationFailed`] if it is zero.
    pub fn new(secret: [u8; 32], rng: R) -> Result<Self> {
        let secret = Option::<Scalar>::from(Scalar::from_repr(secret.into()))
            .ok_or(Error::InvalidGroupElement)?;
        if bool::from(secret.is_zero()) {
            return Err(Error::VerificationFailed);
        }
        let public_key = encode_point(&(ProjectivePoint::GENERATOR * secret))?;
        Ok(Self {
            secret,
            public_key,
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
        let g = ProjectivePoint::GENERATOR;
        let mut r = Reader::new(request_body);
        let y_prime = read_point(&mut r)?;
        r.expect_end()?;
        if y_prime == ProjectivePoint::IDENTITY {
            return Err(Error::InvalidGroupElement);
        }

        let mut rng = self.rng.borrow_mut();
        let z_prime = y_prime * self.secret;
        let a_prime = random_nonzero_scalar(&mut *rng)?;
        let b_prime = random_scalar(&mut *rng)?;
        let t_prime = random_scalar(&mut *rng)?;

        let c_prime = g * a_prime + pedersen_h()? * b_prime;
        let t1_prime = y_prime * t_prime;
        let t2_prime = g * t_prime;

        let x_pub = g * self.secret;
        let (dleq_c, dleq_s) = dleq_prove(&mut *rng, &self.secret, &y_prime, &x_pub, &z_prime)?;

        let mut body = Vec::new();
        write_point(&z_prime, &mut body)?;
        write_point(&c_prime, &mut body)?;
        write_point(&t1_prime, &mut body)?;
        write_point(&t2_prime, &mut body)?;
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
        self.public_key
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
    x_pub: ProjectivePoint,
    m: Vec<u8>,
    y: ProjectivePoint,
    y_prime: ProjectivePoint,
    v: Scalar,
    gamma: Scalar,
    /// Present only after `RequestProof`.
    stage_two: Option<StageTwo>,
}

#[derive(Debug, Clone)]
struct StageTwo {
    x_hat: ProjectivePoint,
    z_hat: ProjectivePoint,
    c_prime: ProjectivePoint,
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
    pub x_hat: ProjectivePoint,
    /// `Zhat = γxY`.
    pub z_hat: ProjectivePoint,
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
        let y = hash_to_group(&[&m], DST_H2G_M)?;
        if y == ProjectivePoint::IDENTITY {
            return Err(Error::InvalidGroupElement);
        }

        let v = random_nonzero_scalar(&mut self.rng)?;
        let gamma = random_nonzero_scalar(&mut self.rng)?;
        let y_prime = y * v;

        let mut body = Vec::new();
        write_point(&y_prime, &mut body)?;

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
        let g = ProjectivePoint::GENERATOR;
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

        let v_inv = invert(&state.v)?;
        let z_hat = z_prime * (state.gamma * v_inv);
        let x_hat = state.x_pub * state.gamma;

        let alpha = random_nonzero_scalar(&mut self.rng)?;
        let beta = random_scalar(&mut self.rng)?;
        let epsilon = random_nonzero_scalar(&mut self.rng)?;
        let rho = random_scalar(&mut self.rng)?;

        let alpha_inv = invert(&alpha)?;
        let epsilon_inv = invert(&epsilon)?;

        let c = c_prime * alpha_inv - pedersen_h()? * beta;
        let t1 = (t1_prime - state.y_prime * rho) * (epsilon_inv * v_inv);
        let t2 = (t2_prime - g * rho) * epsilon_inv;

        let e = endorsement_challenge(&state.y, &z_hat, &t1, &t2, &c)?;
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
        let g = ProjectivePoint::GENERATOR;
        let two = state.stage_two.ok_or(Error::VerificationFailed)?;

        let mut r = Reader::new(response_body);
        let r_prime = read_scalar(&mut r)?;
        let a_prime = read_scalar(&mut r)?;
        let b_prime = read_scalar(&mut r)?;
        r.expect_end()?;

        // "The client then checks Cprime = aprime G + bprime H, that aprime is
        // invertable" — the commitment opening.
        if bool::from(a_prime.is_zero()) {
            return Err(Error::VerificationFailed);
        }
        if g * a_prime + pedersen_h()? * b_prime != two.c_prime {
            return Err(Error::VerificationFailed);
        }

        let alpha_inv = invert(&two.alpha)?;
        let a = alpha_inv * a_prime;
        let b = alpha_inv * b_prime - two.beta;
        let r_final = invert(&two.epsilon)? * (r_prime - two.rho);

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
        let decoded: Result<Vec<ProjectivePoint>> = keys.iter().map(decode_point).collect();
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
        write_point(&endorsement.x_hat, &mut out)?;
        write_point(&endorsement.z_hat, &mut out)?;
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
    y: &ProjectivePoint,
    z_hat: &ProjectivePoint,
    t1: &ProjectivePoint,
    t2: &ProjectivePoint,
    c: &ProjectivePoint,
) -> Result<Scalar> {
    // `e = H(Y, Zhat, T1, T2, C)`, in the draft's order.
    hash_to_scalar(
        &[
            &point_bytes(y)?,
            &point_bytes(z_hat)?,
            &point_bytes(t1)?,
            &point_bytes(t2)?,
            &point_bytes(c)?,
        ],
        DST_CHAL_ENDORSEMENT,
    )
}

/// The draft's "Verifying such an endorsement", without the OR proof.
fn verify_endorsement_proof(e: &ExpEndorsement) -> Result<()> {
    let g = ProjectivePoint::GENERATOR;
    let y = hash_to_group(&[&e.m], DST_H2G_M)?;
    // "It checks a is not zero and Y is not the identity".
    if bool::from(e.a.is_zero()) || y == ProjectivePoint::IDENTITY {
        return Err(Error::VerificationFailed);
    }
    let t1 = y * e.r - e.z_hat * (e.e * e.a);
    let t2 = g * e.r - e.x_hat * (e.e * e.a);
    let c = g * e.a + pedersen_h()? * e.b;
    if endorsement_challenge(&y, &e.z_hat, &t1, &t2, &c)? == e.e {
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

        let decoded: Result<Vec<ProjectivePoint>> = keys.iter().map(decode_point).collect();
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
