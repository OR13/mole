//! **EXPERIMENTAL.** IHAT over NIST P-256, aligned byte-for-byte with the
//! reference implementation the MoLE authors publish.
//!
//! # What this is
//!
//! Unlike [`super::insecure_mock`], this is the real construction over a real
//! curve: blinding works, the Anchor never learns the nullifier, issuer hiding is
//! a genuine 1-of-n OR proof, and verification needs only public keys.
//!
//! It follows
//! [`ihat-rs`](https://github.com/Moderation-of-unLinkable-Endorsements/ihat-rs)
//! — "Implementation of the endorsement issuance and redemption protocols", by
//! Samuel Schlesinger, one of the MoLE draft authors — rather than the prose of
//! `draft-authors-mole-crypto.md`. Where the two disagree, `ihat-rs` wins: it is
//! executable and the draft is not, and interoperating with it is the only
//! validation available, since neither publishes test vectors.
//!
//! Taken from `ihat-rs`, and therefore *not* guesses:
//!
//! | | |
//! |---|---|
//! | Group | NIST P-256 |
//! | `Point` | SEC1 compressed, 33 bytes — the `opaque Point[33]` of protocols §4.1 |
//! | `Scalar` | 32 bytes big-endian |
//! | Hash-to-group | RFC 9380 `P256_XMD:SHA-256_SSWU_RO_` |
//! | Hash-to-scalar | RFC 9380 `hash_to_field` |
//! | Domain separation | `MOLE-IHAT-P256:<use>:v1`, four fixed tags |
//! | `Y` | `H₁(nf)` — hash-to-group of the raw nullifier |
//! | Pedersen generator | `H(endorsement_context)`, **context-bound** |
//! | Issuance transcript | `e = H_FS(X̂, Y, Ẑ, T₁, T₂, C, endorsement_context)` |
//! | OR proof | CDS 1-of-n, one `(t, c, s)` transcript per accepted key |
//! | Wire framing | TLS presentation language, `VarBytes` = two-byte big-endian |
//!
//! # Where `ihat-rs` departs from the drafts
//!
//! These are the interesting parts, and this module follows `ihat-rs` on all of
//! them:
//!
//! * **The issuance transcript binds more than the draft's.** The crypto draft says
//!   `e = H(Y, Zhat, T1, T2, C)`. `ihat-rs` additionally binds `X̂` and
//!   `endorsement_context`, commenting that this is "strengthened to bind the
//!   *full* statement: the rerandomised key `X_hat` — so a proof cannot be
//!   transported to a different `X_hat`". See [#4].
//! * **There is no separate DLEQ proof.** The draft has the Anchor send "a proof in
//!   the manner of \[DLEQ\]" in exchange one. `ihat-rs` sends none, because
//!   `(T₁', T₂', r')` already is one: `finalize` checks `Y'·r' = Z'·e'a' + T₁'` and
//!   `G·r' = X·e'a' + T₂'`, which together prove the Anchor used a single `x` for
//!   both `Z' = x·Y'` and `X = x·G`. A separate proof would be redundant.
//! * **The Pedersen generator is per-context, not fixed.** Upstream PR #39 defines
//!   `H = Hash2Curve("IHAT second generator")`, one global generator. `ihat-rs`
//!   derives `H` from `endorsement_context`, binding the context into `C`
//!   structurally. It is load-bearing: a context mismatch makes the Client's
//!   Pedersen check fail at finalize. See [#5].
//! * **Points are compressed.** PR #39 declares `uncompressed bytes[65]`;
//!   `ihat-rs` and protocols §4.1 both use 33-byte compressed. See [#1].
//! * **The OR proof is `O(n)` CDS.** PR #39 specifies an `O(log n)` trapdoor
//!   commitment tree. `ihat-rs` uses one Schnorr transcript per key. See [#6].
//! * **`m` does not exist.** The draft's `m` is just the nullifier: `ihat-rs`
//!   carries `nf` and `endorsement_context` as two separate fields and computes
//!   `Y = H₁(nf)`. See [#7].
//!
//! # Why you still must not deploy it
//!
//! `ihat-rs` says it of itself: "This code has not been audited." The construction
//! has no security proof and no public cryptanalysis, and it is still moving —
//! upstream PR #38 patched a "PQ tagging attack" and PR #39 is open.
//!
//! And one thing cannot be reconciled. Protocols §4.1.3 requires that "`Present`
//! MUST bind `challenge_digest` into the proof transcript" and that "`Verify` MUST
//! fail when given any other `challenge_digest`". **`ihat-rs` has no
//! `challenge_digest` anywhere** — not in a structure, not in a transcript, not in
//! its API. So byte-compatibility with the reference implementation and compliance
//! with the MoLE drafts are mutually exclusive. [`ChallengeBinding`] makes that
//! choice explicit rather than hiding it. See [#8].
//!
//! # A security property no draft states
//!
//! The Anchor MUST draw `a'`, `b'`, `t'` freshly per session. If a Client induces
//! reuse of `t'` and `a'` across two sessions, it obtains `r'_1 = t' + e'_1 a' x`
//! and `r'_2 = t' + e'_2 a' x` for chosen `e'_1 != e'_2`; subtracting yields `a'x`,
//! and `a'` is sent in the clear, so the Anchor's secret key falls out. This rules
//! out deriving the nonces deterministically from the request, which is why
//! [`ExpAnchor`] holds an RNG. See [#9].
//!
//! [#1]: https://github.com/OR13/mole/issues/1
//! [#4]: https://github.com/OR13/mole/issues/4
//! [#5]: https://github.com/OR13/mole/issues/5
//! [#6]: https://github.com/OR13/mole/issues/6
//! [#7]: https://github.com/OR13/mole/issues/7
//! [#8]: https://github.com/OR13/mole/issues/8
//! [#9]: https://github.com/OR13/mole/issues/9

// This module's identifiers are the construction's identifiers. `x`, `G`, `k`,
// `a'`, `b'`, `t'`, `T1'`, `T2'` are the names the protocol is written in, in both
// the draft and `ihat-rs`, and the point of a reference implementation is that a
// reader can check it against those line by line.
#![allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::struct_field_names
)]

use core::cell::RefCell;

use alloc::vec::Vec;

use p256::elliptic_curve::group::{Group, GroupEncoding};
use p256::elliptic_curve::hash2curve::{hash_to_field, ExpandMsgXmd, GroupDigest};
use p256::elliptic_curve::subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use p256::elliptic_curve::{Field, PrimeField};
use p256::{NistP256, ProjectivePoint, Scalar};
use sha2::Sha256;

use crate::binding::ChallengeDigest;
use crate::crypto::{IhatAnchor, IhatClient, IhatVerifier, RandomSource, VerifiedEndorsement};
use crate::endorsement::Point;
use crate::error::{Error, Result};

// ---------------------------------------------------------------------------
// Domain separation — verbatim from `ihat-rs`
// ---------------------------------------------------------------------------

/// `H₁`, hash-to-group applied to the nullifier.
pub const DST_H1: &[u8] = b"MOLE-IHAT-P256:H1-nullifier-to-group:v1";
/// The issuance Fiat–Shamir challenge.
pub const DST_FS: &[u8] = b"MOLE-IHAT-P256:fiat-shamir-getend:v1";
/// The context-bound Pedersen generator `H`.
pub const DST_PEDERSEN: &[u8] = b"MOLE-IHAT-P256:pedersen-generator-H:v1";
/// The redemption OR-proof challenge.
pub const DST_OR: &[u8] = b"MOLE-IHAT-P256:fiat-shamir-or-proof:v1";

/// Scalar sampling. Local to this crate — it never appears on the wire, so it has
/// no bearing on interoperability, and it deliberately does not claim the
/// `MOLE-IHAT` prefix.
const DST_RANDOM: &[u8] = b"OR13_EXP_MOLE-V01-rand-with-P256_XMD:SHA-256_SSWU_RO_";

/// SEC1 compressed width for P-256, and the `Point[33]` of protocols §4.1.
const POINT_LEN: usize = 33;
/// Big-endian scalar width for P-256.
const SCALAR_LEN: usize = 32;
/// One OR-proof branch: `t`, then `c`, then `s`.
const TRANSCRIPT_LEN: usize = POINT_LEN + SCALAR_LEN + SCALAR_LEN;

/// Whether `challenge_digest` is bound into the redemption transcript.
///
/// The MoLE drafts and the reference implementation disagree irreconcilably, so
/// this is a choice the caller makes rather than one this crate can make for them.
/// See the module docs and [issue #8](https://github.com/OR13/mole/issues/8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeBinding {
    /// Byte-compatible with `ihat-rs`: the digest is **not** bound.
    ///
    /// Presentations produced this way are the reference implementation's, which is
    /// what makes differential testing possible. It does **not** satisfy protocols
    /// §4.1.3, and a presentation is replayable against any challenge.
    IhatRsCompatible,
    /// Binds `challenge_digest` into the OR-proof transcript.
    ///
    /// Satisfies §4.1.3's two MUSTs. Not byte-compatible with `ihat-rs`, which has
    /// no such field, so presentations will not cross-verify.
    MoleBound,
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

fn hash_to_group(dst: &[u8], msg: &[u8]) -> Result<ProjectivePoint> {
    NistP256::hash_from_bytes::<ExpandMsgXmd<Sha256>>(&[msg], &[dst])
        .map_err(|_| Error::InvalidGroupElement)
}

fn hash_to_scalar(dst: &[u8], msgs: &[&[u8]]) -> Result<Scalar> {
    let mut out = [Scalar::default()];
    hash_to_field::<ExpandMsgXmd<Sha256>, Scalar>(msgs, &[dst], &mut out)
        .map_err(|_| Error::InvalidGroupElement)?;
    Ok(out[0])
}

/// `Y = H₁(nf)`.
fn hash_nullifier(nf: &[u8]) -> Result<ProjectivePoint> {
    hash_to_group(DST_H1, nf)
}

/// The Pedersen generator for one endorsement context.
///
/// Derived from the context rather than fixed, so the context is bound into `C`
/// structurally: a Client and Anchor that disagree about it derive different `H`
/// and the Pedersen check fails at finalize.
fn pedersen_generator(endorsement_context: &[u8]) -> Result<ProjectivePoint> {
    hash_to_group(DST_PEDERSEN, endorsement_context)
}

/// `ihat-rs`'s transcript length prefix: `u64` little-endian.
///
/// Note this is little-endian while the *wire* framing is big-endian. That is the
/// reference implementation's convention, and matching it exactly is the point.
#[allow(clippy::cast_possible_truncation)]
fn len_prefix(n: usize) -> [u8; 8] {
    (n as u64).to_le_bytes()
}

/// `e = H_FS(X̂, Y, Ẑ, T₁, T₂, C, endorsement_context)`.
///
/// Six fixed-width points in order, then the length-prefixed context. This binds
/// strictly more than the crypto draft's `H(Y, Zhat, T1, T2, C)` — see the module
/// docs.
fn fiat_shamir(
    x_hat: &ProjectivePoint,
    y: &ProjectivePoint,
    z_hat: &ProjectivePoint,
    t1: &ProjectivePoint,
    t2: &ProjectivePoint,
    c: &ProjectivePoint,
    endorsement_context: &[u8],
) -> Result<Scalar> {
    let pts = [
        compress(x_hat),
        compress(y),
        compress(z_hat),
        compress(t1),
        compress(t2),
        compress(c),
    ];
    let ctx_len = len_prefix(endorsement_context.len());
    let mut refs: Vec<&[u8]> = pts.iter().map(<[u8; POINT_LEN]>::as_slice).collect();
    refs.push(&ctx_len);
    refs.push(endorsement_context);
    hash_to_scalar(DST_FS, &refs)
}

/// The OR-proof challenge, over the accepted set, `X̂`, and the commitments.
///
/// Every variable-count group is length-prefixed, so the transcript is injective
/// for any shape. Under [`ChallengeBinding::MoleBound`] the `challenge_digest` is
/// appended, which is precisely where this diverges from `ihat-rs`.
fn fiat_shamir_or(
    accepted: &[ProjectivePoint],
    x_hat: &ProjectivePoint,
    commitments: &[ProjectivePoint],
    binding: ChallengeBinding,
    challenge_digest: &ChallengeDigest,
) -> Result<Scalar> {
    let n_acc = len_prefix(accepted.len());
    let n_com = len_prefix(commitments.len());
    let acc: Vec<[u8; POINT_LEN]> = accepted.iter().map(compress).collect();
    let com: Vec<[u8; POINT_LEN]> = commitments.iter().map(compress).collect();
    let xh = compress(x_hat);

    let mut refs: Vec<&[u8]> = Vec::with_capacity(acc.len() + com.len() + 4);
    refs.push(&n_acc);
    refs.extend(acc.iter().map(<[u8; POINT_LEN]>::as_slice));
    refs.push(&xh);
    refs.push(&n_com);
    refs.extend(com.iter().map(<[u8; POINT_LEN]>::as_slice));
    if binding == ChallengeBinding::MoleBound {
        refs.push(challenge_digest.as_bytes());
    }
    hash_to_scalar(DST_OR, &refs)
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

fn compress(p: &ProjectivePoint) -> [u8; POINT_LEN] {
    let mut out = [0u8; POINT_LEN];
    let repr = p.to_bytes();
    let bytes: &[u8] = repr.as_ref();
    out.copy_from_slice(bytes);
    out
}

fn decode_point_bytes(b: &[u8; POINT_LEN]) -> Result<ProjectivePoint> {
    let repr = p256::CompressedPoint::from(*b);
    Option::<ProjectivePoint>::from(ProjectivePoint::from_bytes(&repr))
        .ok_or(Error::InvalidGroupElement)
}

fn decode_scalar_bytes(b: [u8; SCALAR_LEN]) -> Result<Scalar> {
    Option::<Scalar>::from(Scalar::from_repr(b.into())).ok_or(Error::InvalidGroupElement)
}

fn scalar_bytes(s: &Scalar) -> [u8; SCALAR_LEN] {
    s.to_bytes().into()
}

/// A minimal cursor.
///
/// This module cannot use [`crate::codec::Reader`]'s `<V>` vectors: `ihat-rs`
/// frames variable-length fields with a two-byte big-endian length, not a MoLE
/// varint, and byte compatibility is the whole point. The inner encoding of an
/// endorsement presentation is `[CRYPTO]`'s business, not the transport draft's.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(Error::UnexpectedEof {
                needed: n,
                available: self.remaining(),
            });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn point(&mut self) -> Result<ProjectivePoint> {
        let b: [u8; POINT_LEN] = self
            .take(POINT_LEN)?
            .try_into()
            .map_err(|_| Error::InvalidGroupElement)?;
        decode_point_bytes(&b)
    }

    fn scalar(&mut self) -> Result<Scalar> {
        let b: [u8; SCALAR_LEN] = self
            .take(SCALAR_LEN)?
            .try_into()
            .map_err(|_| Error::InvalidGroupElement)?;
        decode_scalar_bytes(b)
    }

    /// `VarBytes<0..2^16-1>` — two-byte big-endian length, then that many bytes.
    fn var_bytes(&mut self) -> Result<&'a [u8]> {
        let b = self.take(2)?;
        let n = usize::from(u16::from_be_bytes([b[0], b[1]]));
        self.take(n)
    }

    fn expect_end(&self) -> Result<()> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(Error::TrailingBytes(self.remaining()))
        }
    }
}

fn put_point(p: &ProjectivePoint, out: &mut Vec<u8>) {
    out.extend_from_slice(&compress(p));
}

fn put_scalar(s: &Scalar, out: &mut Vec<u8>) {
    out.extend_from_slice(&scalar_bytes(s));
}

fn put_u16_len(n: usize, field: &'static str, out: &mut Vec<u8>) -> Result<()> {
    let n = u16::try_from(n).map_err(|_| Error::FieldTooLong {
        field,
        len: n,
        max: usize::from(u16::MAX),
    })?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn put_var_bytes(b: &[u8], field: &'static str, out: &mut Vec<u8>) -> Result<()> {
    put_u16_len(b.len(), field, out)?;
    out.extend_from_slice(b);
    Ok(())
}

fn random_scalar<R: RandomSource>(rng: &mut R) -> Result<Scalar> {
    let mut b = [0u8; 32];
    rng.fill_bytes(&mut b);
    hash_to_scalar(DST_RANDOM, &[&b])
}

fn random_nonzero_scalar<R: RandomSource>(rng: &mut R) -> Result<Scalar> {
    for _ in 0..8 {
        let s = random_scalar(rng)?;
        if !bool::from(s.is_zero()) {
            return Ok(s);
        }
    }
    Err(Error::VerificationFailed)
}

fn invert(s: &Scalar) -> Result<Scalar> {
    Option::<Scalar>::from(s.invert()).ok_or(Error::VerificationFailed)
}

fn decode_keys(keys: &[Point]) -> Result<Vec<ProjectivePoint>> {
    keys.iter().map(|k| decode_point_bytes(&k.0)).collect()
}

// ---------------------------------------------------------------------------
// OR proof
// ---------------------------------------------------------------------------

/// One CDS branch: commitment `t`, sub-challenge `c`, response `s`.
#[derive(Clone, Copy, Debug)]
struct Branch {
    t: ProjectivePoint,
    c: Scalar,
    s: Scalar,
}

/// Builds the 1-of-n OR proof of `∃j: X̂ = γ·X_j`.
///
/// **Constant-time in `real_index`.** No control flow or indexing depends on it:
/// the real base is recovered by a `subtle` select across the whole accepted set,
/// every branch computes a simulated commitment, and the honest one is selected in.
/// A version that branched on the index — as an earlier revision of this module
/// did — leaks through timing and cache behaviour exactly the thing issuer hiding
/// exists to conceal.
fn or_prove<R: RandomSource>(
    rng: &mut R,
    accepted: &[ProjectivePoint],
    x_hat: &ProjectivePoint,
    real_index: usize,
    witness: &Scalar,
    binding: ChallengeBinding,
    challenge_digest: &ChallengeDigest,
) -> Result<Vec<Branch>> {
    let n = accepted.len();
    if n == 0 || real_index >= n {
        return Err(Error::UnknownAnchorKey);
    }

    let mut c_dec = Vec::with_capacity(n);
    let mut s_dec = Vec::with_capacity(n);
    for _ in 0..n {
        c_dec.push(random_scalar(rng)?);
        s_dec.push(random_scalar(rng)?);
    }
    let k = random_scalar(rng)?;

    let real = u64::try_from(real_index).map_err(|_| Error::UnknownAnchorKey)?;
    let is_real: Vec<Choice> = (0..n)
        .map(|l| u64::try_from(l).unwrap_or(u64::MAX).ct_eq(&real))
        .collect();

    // Recover the real base and its decoy challenge without indexing by the
    // secret, totalling the decoy challenges in the same pass.
    let mut b_real = ProjectivePoint::IDENTITY;
    let mut total = Scalar::ZERO;
    let mut c_dec_real = Scalar::ZERO;
    for l in 0..n {
        b_real = ProjectivePoint::conditional_select(&b_real, &accepted[l], is_real[l]);
        total += c_dec[l];
        c_dec_real = Scalar::conditional_select(&c_dec_real, &c_dec[l], is_real[l]);
    }
    let honest_t = b_real * k;

    let commitments: Vec<ProjectivePoint> = (0..n)
        .map(|l| {
            let simulated = accepted[l] * s_dec[l] - *x_hat * c_dec[l];
            ProjectivePoint::conditional_select(&simulated, &honest_t, is_real[l])
        })
        .collect();

    let c = fiat_shamir_or(accepted, x_hat, &commitments, binding, challenge_digest)?;
    // c_real = c − Σ_{l != real} c_dec[l]
    let c_real = c - (total - c_dec_real);
    let s_real = k + c_real * witness;

    Ok((0..n)
        .map(|l| Branch {
            t: commitments[l],
            c: Scalar::conditional_select(&c_dec[l], &c_real, is_real[l]),
            s: Scalar::conditional_select(&s_dec[l], &s_real, is_real[l]),
        })
        .collect())
}

/// Checks every branch equation and that the sub-challenges sum to the transcript
/// challenge.
fn or_verify(
    branches: &[Branch],
    accepted: &[ProjectivePoint],
    x_hat: &ProjectivePoint,
    binding: ChallengeBinding,
    challenge_digest: &ChallengeDigest,
) -> Result<()> {
    if branches.len() != accepted.len() || accepted.is_empty() {
        return Err(Error::VerificationFailed);
    }
    if bool::from(x_hat.is_identity()) || accepted.iter().any(|b| bool::from(b.is_identity())) {
        return Err(Error::VerificationFailed);
    }

    // Each branch: s·B == t + c·X̂.
    for (b, branch) in accepted.iter().zip(branches) {
        if *b * branch.s != branch.t + *x_hat * branch.c {
            return Err(Error::VerificationFailed);
        }
    }

    let commitments: Vec<ProjectivePoint> = branches.iter().map(|t| t.t).collect();
    let expected = fiat_shamir_or(accepted, x_hat, &commitments, binding, challenge_digest)?;
    let sum = branches
        .iter()
        .fold(Scalar::ZERO, |acc, branch| acc + branch.c);
    if sum == expected {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}

// ---------------------------------------------------------------------------
// Anchor
// ---------------------------------------------------------------------------

/// An Anchor.
///
/// Holds an RNG behind a [`RefCell`] because [`IhatAnchor::sign`] takes `&self`
/// while `a'`, `b'`, `t'` must be fresh per session — deriving them from the
/// request would leak the secret key. See the module docs.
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
    /// [`Error::InvalidGroupElement`] if `secret` is not canonical,
    /// [`Error::VerificationFailed`] if it is zero.
    pub fn new(secret: [u8; 32], rng: R) -> Result<Self> {
        let secret = decode_scalar_bytes(secret)?;
        if bool::from(secret.is_zero()) {
            return Err(Error::VerificationFailed);
        }
        let pk = ProjectivePoint::GENERATOR * secret;
        Ok(Self {
            secret,
            public_key: Point(compress(&pk)),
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

    /// `SignatureRequest` → `Signature`.
    ///
    /// No DLEQ proof is emitted: `(T₁', T₂', r')` already constitutes one, and the
    /// Client checks it at finalize.
    fn sign(&self, request_body: &[u8]) -> Result<(Vec<u8>, Self::State)> {
        let g = ProjectivePoint::GENERATOR;
        let mut r = Cursor::new(request_body);
        let y_prime = r.point()?;
        let endorsement_context = r.var_bytes()?;
        r.expect_end()?;
        if bool::from(y_prime.is_identity()) {
            return Err(Error::InvalidGroupElement);
        }

        // The Pedersen generator is bound to the context the Client sent, so `C'`
        // commits under the same `H` the Client and verifier derive.
        let h = pedersen_generator(endorsement_context)?;

        let mut rng = self.rng.borrow_mut();
        let a_prime = random_nonzero_scalar(&mut *rng)?;
        let b_prime = random_scalar(&mut *rng)?;
        let t_prime = random_scalar(&mut *rng)?;

        let mut body = Vec::with_capacity(4 * POINT_LEN);
        put_point(&(y_prime * self.secret), &mut body); // Z'
        put_point(&(g * a_prime + h * b_prime), &mut body); // C'
        put_point(&(y_prime * t_prime), &mut body); // T1'
        put_point(&(g * t_prime), &mut body); // T2'

        Ok((
            body,
            AnchorState {
                a_prime,
                b_prime,
                t_prime,
            },
        ))
    }

    /// `ProofRequest` → `Proof`.
    fn prove(&self, state: Self::State, request_body: &[u8]) -> Result<Vec<u8>> {
        let mut r = Cursor::new(request_body);
        let e_prime = r.scalar()?;
        r.expect_end()?;

        let mut body = Vec::with_capacity(3 * SCALAR_LEN);
        put_scalar(
            &(state.t_prime + e_prime * state.a_prime * self.secret),
            &mut body,
        ); // r'
        put_scalar(&state.a_prime, &mut body);
        put_scalar(&state.b_prime, &mut body);
        Ok(body)
    }

    fn public_key(&self) -> Point {
        self.public_key
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// A Client.
#[derive(Debug, Clone)]
pub struct ExpClient<R: RandomSource> {
    rng: R,
    binding: ChallengeBinding,
}

impl<R: RandomSource> ExpClient<R> {
    /// Creates a Client that binds `challenge_digest`, satisfying protocols §4.1.3
    /// at the cost of `ihat-rs` compatibility.
    pub const fn new(rng: R) -> Self {
        Self {
            rng,
            binding: ChallengeBinding::MoleBound,
        }
    }

    /// Creates a Client with an explicit binding mode.
    pub const fn with_binding(rng: R, binding: ChallengeBinding) -> Self {
        Self { rng, binding }
    }

    /// Which binding mode this Client uses.
    pub const fn binding(&self) -> ChallengeBinding {
        self.binding
    }
}

/// Client state after `Prepare`.
#[derive(Debug, Clone)]
pub struct ClientState {
    anchor_public_key: Point,
    x_pub: ProjectivePoint,
    nf: Vec<u8>,
    endorsement_context: Vec<u8>,
    y: ProjectivePoint,
    y_prime: ProjectivePoint,
    v: Scalar,
    gamma: Scalar,
    alpha: Scalar,
    beta: Scalar,
    epsilon: Scalar,
    rho: Scalar,
    stage_two: Option<StageTwo>,
}

#[derive(Debug, Clone)]
struct StageTwo {
    z_prime: ProjectivePoint,
    c_prime: ProjectivePoint,
    t1_prime: ProjectivePoint,
    t2_prime: ProjectivePoint,
    x_hat: ProjectivePoint,
    z_hat: ProjectivePoint,
    e: Scalar,
    e_prime: Scalar,
}

/// A finalized Endorsement.
///
/// `gamma` and the granting Anchor's key are private Client data, never
/// transmitted.
#[derive(Debug, Clone)]
pub struct ExpEndorsement {
    /// `X̂ = γX`, the rerandomized Anchor key issuer hiding rests on.
    pub x_hat: ProjectivePoint,
    /// `Ẑ = γxY`.
    pub z_hat: ProjectivePoint,
    /// The nullifier, revealed at presentation.
    pub nf: Vec<u8>,
    /// Fiat–Shamir challenge.
    pub e: Scalar,
    /// Opened commitment scalar `a`.
    pub a: Scalar,
    /// Opened commitment scalar `b`.
    pub b: Scalar,
    /// Response scalar `r`.
    pub r: Scalar,
    /// The epoch this Endorsement was granted under.
    pub endorsement_context: Vec<u8>,
    gamma: Scalar,
    anchor_public_key: Point,
}

impl<R: RandomSource> ExpClient<R> {
    /// Runs both grant exchanges against `anchor`, then presents.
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

    /// `Prepare` → `SignatureRequest`.
    ///
    /// The nullifier is drawn here and never leaves the Client. The Anchor receives
    /// `Y' = vY` and the context — the latter deliberately, because it needs it to
    /// derive the same Pedersen generator `H`.
    fn prepare(
        &mut self,
        anchor_public_key: &Point,
        endorsement_context: &[u8],
    ) -> Result<(Vec<u8>, Self::State)> {
        let x_pub = decode_point_bytes(&anchor_public_key.0)?;

        let mut nf = alloc::vec![0u8; 32];
        self.rng.fill_bytes(&mut nf);
        let y = hash_nullifier(&nf)?;

        let v = random_nonzero_scalar(&mut self.rng)?;
        let gamma = random_nonzero_scalar(&mut self.rng)?;
        let alpha = random_nonzero_scalar(&mut self.rng)?;
        let beta = random_scalar(&mut self.rng)?;
        let epsilon = random_nonzero_scalar(&mut self.rng)?;
        let rho = random_scalar(&mut self.rng)?;
        let y_prime = y * v;

        let mut body = Vec::new();
        put_point(&y_prime, &mut body);
        put_var_bytes(endorsement_context, "endorsement_context", &mut body)?;

        Ok((
            body,
            ClientState {
                anchor_public_key: *anchor_public_key,
                x_pub,
                nf,
                endorsement_context: endorsement_context.to_vec(),
                y,
                y_prime,
                v,
                gamma,
                alpha,
                beta,
                epsilon,
                rho,
                stage_two: None,
            },
        ))
    }

    /// `Signature` → `ProofRequest`.
    fn request_proof(
        &mut self,
        mut state: Self::State,
        response_body: &[u8],
    ) -> Result<(Vec<u8>, Self::State)> {
        let g = ProjectivePoint::GENERATOR;
        let mut r = Cursor::new(response_body);
        let z_prime = r.point()?;
        let c_prime = r.point()?;
        let t1_prime = r.point()?;
        let t2_prime = r.point()?;
        r.expect_end()?;

        let v_inv = invert(&state.v)?;
        let alpha_inv = invert(&state.alpha)?;
        let eps_inv = invert(&state.epsilon)?;
        let h = pedersen_generator(&state.endorsement_context)?;

        let x_hat = state.x_pub * state.gamma;
        let z_hat = z_prime * (state.gamma * v_inv);
        let c = c_prime * alpha_inv - h * state.beta;
        let t1 = (t1_prime - state.y_prime * state.rho) * (eps_inv * v_inv);
        let t2 = (t2_prime - g * state.rho) * eps_inv;

        let e = fiat_shamir(
            &x_hat,
            &state.y,
            &z_hat,
            &t1,
            &t2,
            &c,
            &state.endorsement_context,
        )?;
        let e_prime = state.epsilon * alpha_inv * state.gamma * e;

        let mut body = Vec::with_capacity(SCALAR_LEN);
        put_scalar(&e_prime, &mut body);

        state.stage_two = Some(StageTwo {
            z_prime,
            c_prime,
            t1_prime,
            t2_prime,
            x_hat,
            z_hat,
            e,
            e_prime,
        });
        Ok((body, state))
    }

    /// `Proof` → Endorsement.
    ///
    /// Runs the Pedersen opening check and, in place of a separate DLEQ proof, the
    /// two relations proving the Anchor applied one `x` to both `Y'` and `G`. All
    /// four combine as constant-time `Choice`s, so only the public accept/reject
    /// outcome is branched on.
    fn finalize(&mut self, state: Self::State, response_body: &[u8]) -> Result<Self::Endorsement> {
        let g = ProjectivePoint::GENERATOR;
        let two = state.stage_two.ok_or(Error::VerificationFailed)?;

        let mut r = Cursor::new(response_body);
        let r_prime = r.scalar()?;
        let a_prime = r.scalar()?;
        let b_prime = r.scalar()?;
        r.expect_end()?;

        let h = pedersen_generator(&state.endorsement_context)?;
        let ea = two.e_prime * a_prime;

        let a_prime_nonzero = !a_prime.ct_eq(&Scalar::ZERO);
        let pedersen_ok = two.c_prime.ct_eq(&(g * a_prime + h * b_prime));
        let dleq_y = (state.y_prime * r_prime).ct_eq(&(two.z_prime * ea + two.t1_prime));
        let dleq_g = (g * r_prime).ct_eq(&(state.x_pub * ea + two.t2_prime));
        if !bool::from(a_prime_nonzero & pedersen_ok & dleq_y & dleq_g) {
            return Err(Error::VerificationFailed);
        }

        let alpha_inv = invert(&state.alpha)?;
        let eps_inv = invert(&state.epsilon)?;
        Ok(ExpEndorsement {
            x_hat: two.x_hat,
            z_hat: two.z_hat,
            nf: state.nf,
            e: two.e,
            a: alpha_inv * a_prime,
            b: alpha_inv * b_prime - state.beta,
            r: eps_inv * (r_prime - state.rho),
            endorsement_context: state.endorsement_context,
            gamma: state.gamma,
            anchor_public_key: state.anchor_public_key,
        })
    }

    /// `Present` → `Presentation`.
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
        let accepted = decode_keys(keys)?;

        let branches = or_prove(
            &mut self.rng,
            &accepted,
            &endorsement.x_hat,
            real_index,
            &endorsement.gamma,
            self.binding,
            challenge_digest,
        )?;

        let mut out = Vec::new();
        // Endorsement
        put_point(&endorsement.x_hat, &mut out);
        put_point(&endorsement.z_hat, &mut out);
        put_var_bytes(&endorsement.nf, "nf", &mut out)?;
        put_scalar(&endorsement.e, &mut out);
        put_scalar(&endorsement.a, &mut out);
        put_scalar(&endorsement.b, &mut out);
        put_scalar(&endorsement.r, &mut out);
        put_var_bytes(
            &endorsement.endorsement_context,
            "endorsement_context",
            &mut out,
        )?;
        // OrProof: transcripts<0..2^16-1>, a byte length that is a multiple of 97.
        put_u16_len(
            branches.len() * TRANSCRIPT_LEN,
            "OrProof.transcripts",
            &mut out,
        )?;
        for branch in &branches {
            put_point(&branch.t, &mut out);
            put_scalar(&branch.c, &mut out);
            put_scalar(&branch.s, &mut out);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// The Moderator's verifier.
///
/// Publicly verifiable: it holds no secret, only the accepted keys passed in.
#[derive(Debug, Clone, Copy)]
pub struct ExpVerifier {
    binding: ChallengeBinding,
}

impl Default for ExpVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ExpVerifier {
    /// A verifier that requires `challenge_digest` binding, per protocols §4.1.3.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            binding: ChallengeBinding::MoleBound,
        }
    }

    /// A verifier with an explicit binding mode.
    #[must_use]
    pub const fn with_binding(binding: ChallengeBinding) -> Self {
        Self { binding }
    }
}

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
        let g = ProjectivePoint::GENERATOR;
        let accepted = decode_keys(keys)?;

        let mut r = Cursor::new(presentation);
        let x_hat = r.point()?;
        let z_hat = r.point()?;
        let nf = r.var_bytes()?;
        let e = r.scalar()?;
        let a = r.scalar()?;
        let b = r.scalar()?;
        let r_scalar = r.scalar()?;
        let endorsement_context = r.var_bytes()?;

        let proof_bytes = r.var_bytes()?;
        r.expect_end()?;
        if proof_bytes.len() % TRANSCRIPT_LEN != 0 {
            return Err(Error::RaggedVector {
                len: proof_bytes.len(),
                element_size: TRANSCRIPT_LEN,
            });
        }
        let mut pr = Cursor::new(proof_bytes);
        let mut branches = Vec::with_capacity(proof_bytes.len() / TRANSCRIPT_LEN);
        while pr.remaining() > 0 {
            branches.push(Branch {
                t: pr.point()?,
                c: pr.scalar()?,
                s: pr.scalar()?,
            });
        }

        // Well-formedness, in the order `ihat-rs` checks it.
        if bool::from(a.is_zero())
            || bool::from(x_hat.is_identity())
            || bool::from(z_hat.is_identity())
        {
            return Err(Error::VerificationFailed);
        }
        let y = hash_nullifier(nf)?;
        if bool::from(y.is_identity()) {
            return Err(Error::VerificationFailed);
        }

        let ea = e * a;
        let t1 = y * r_scalar - z_hat * ea;
        let t2 = g * r_scalar - x_hat * ea;
        let h = pedersen_generator(endorsement_context)?;
        let c = g * a + h * b;
        if fiat_shamir(&x_hat, &y, &z_hat, &t1, &t2, &c, endorsement_context)? != e {
            return Err(Error::VerificationFailed);
        }

        or_verify(&branches, &accepted, &x_hat, self.binding, challenge_digest)?;

        Ok(VerifiedEndorsement {
            nullifier: nf.to_vec(),
            endorsement_context: endorsement_context.to_vec(),
        })
    }
}
