# The `exp-ihat` profile

**This profile is not interoperable with anything, has no test vectors, and
implements a construction with no public cryptanalysis. It exists to find out what
implementing IHAT actually requires. Do not deploy it.**

`crypto::exp_ihat`, behind the off-by-default `exp-ihat` feature, implements the
IHAT construction from the upstream
[`draft-authors-mole-crypto.md`](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/blob/main/draft-authors-mole-crypto.md).

## How this differs from `insecure_mock`

The crate has two stand-ins for `[CRYPTO]` and they are not the same kind of
thing. `insecure_mock` fakes the *interface* so the encoding and state-machine
layers can be tested. `exp_ihat` implements the *construction* — the algebra is
the draft's algebra, and the security properties are real.

| Property | `insecure_mock` | `exp_ihat` |
|---|---|---|
| Blind signing — Anchor never learns `nf` | ❌ sent in cleartext | ✅ Anchor sees only `Y' = vY` |
| Issuer hiding | ❌ carries the Anchor's index | ✅ 1-of-n CDS OR proof |
| Public verifiability | ❌ verifier needs every secret key | ✅ public keys only |
| Unlinkability across grants | ❌ byte-identical presentations | ✅ no shared field |
| Challenge binding | ✅ | ✅ |
| Interoperable | ❌ | ❌ |
| Validated against test vectors | n/a | ❌ none exist |

## The construction

Ten decisions had to be invented. Each is an open issue; [#13] indexes them.

### Group: ristretto255 — [#1]

The draft says only "let hash2curve be the Hash2Curve function from
{{Hash2Curve}}". RFC 9380 defines suites for seven curves and the draft names
none.

ristretto255 was chosen because the construction stacks three sigma protocols
(DLEQ, the endorsement proof, and the OR proof) and cofactor confusion in a
non-prime-order group makes those unsound in ways that are easy to miss. Raw
curve25519 has cofactor 8; ristretto255 is the prime-order group over the same
field, with canonical encodings.

**This collides with the protocols draft.** §4.1 pins `opaque Point[33]`, and 33
bytes is a SEC1 *compressed* point on a 256-bit curve — P-256 or secp256k1, not
ristretto255, which encodes to 32. Meanwhile `draft-schlesinger-cfrg-act-01` uses
ristretto255, by an overlapping author set, and upstream issue #37 folds ACT into
the crypto draft. The two documents point at different groups.

The profile keeps the draft's wire width: a point is a `0x00` tag byte followed by
the 32-byte ristretto encoding. Anchor keys still round-trip through
`endorsement::ihat::Challenge` untouched.

### Hashing: SHA-256, widened — [#2], [#3]

`H` is specified as "a hash function whose output length is sufficiently long".
No hash is named. (ACT uses BLAKE3, a third answer.)

This profile uses SHA-256 and widens it to 64 bytes with `expand_message_xmd`
(RFC 9380 §5.3.1) before any reduction. The widening is not decoration: ristretto255
scalars are mod `ℓ ≈ 2^252`, and reducing a bare 32-byte SHA-256 output mod `ℓ` is
measurably biased. Sixty-four bytes wide-reduced is not. This is probably what
"sufficiently long" means, but the draft does not say so.

The same expansion feeds `hash_to_group`, which makes it exactly the
`hash_to_ristretto255` construction with SHA-256 in place of the suite's SHA-512.

Base DST is `OR13_EXP_MOLE`, with a suffix per context:

| Use | DST |
|---|---|
| `Y = Hash2Curve(m)` | `OR13_EXP_MOLE/h2g/m/v1` |
| Pedersen generator | `OR13_EXP_MOLE/h2g/pedersen-H/v1` |
| endorsement challenge | `OR13_EXP_MOLE/chal/endorsement/v1` |
| DLEQ challenge | `OR13_EXP_MOLE/chal/dleq/v1` |
| OR-proof challenge | `OR13_EXP_MOLE/chal/or/v1` |

The DST names this repository, not MoLE, so it cannot squat a string the eventual
specification might want and nothing here can be mistaken for interoperable.

### Transcripts — [#4]

The crypto draft declares TLS notation in its Conventions section and then defines
**zero** structures, while the construction depends on hashing tuples of group
elements. An unspecified Fiat–Shamir transcript is the highest-risk gap in the
document: under-binding one is the classic route to a forgery.

Every element is its canonical 32-byte ristretto encoding, so ordered
concatenation is unambiguous without length prefixes. Order follows the draft. The
OR transcript additionally commits the branch count as a `uint16`, so proofs over
different-sized accepted sets cannot collide.

What remains unverified is whether these transcripts bind everything the
construction's security argument needs — which cannot be checked against a
document that does not contain that argument.

### Pedersen commitment — [#5]

Step one says only "It computes a commitment", never saying of what. You learn it
is Pedersen from step two's check, `Cprime = aprime G + bprime H`. The profile
assumes `C' = a'G + b'H` on that basis.

The generator `H` there is a *group element*, and it collides notationally with
`H` the hash function from the same paragraph. Nothing says where it comes from,
and it matters: if `log_G H` were knowable the commitment would not be binding and
the opening check in `finalize` would prove nothing. The profile derives it as
`hash_to_group("pedersen-H")` — nothing up anyone's sleeve.

This is the one guess flagged `help wanted`. It is defensible but it is a guess
about intent, and the notational collision suggests the draft text needs an
editorial pass.

### OR proof — [#6]

The draft, in full: "This is a standard OR sigma proof, and we can use sigma
stacking to compact the proof." That specifies neither the challenge derivation,
the branch ordering, the serialization, nor the stacking scheme.

The profile uses the textbook Cramer–Damgård–Schoenmakers OR proof: simulate every
branch but the real one, share one challenge, send `(c_i, s_i)` per branch.
Verification recomputes `R_i = s_i·X_i − c_i·Xhat` and checks `Σ c_i` against the
transcript hash. Without stacking the proof is `O(n)` — 64 bytes per Anchor — where
upstream presumably wants compaction, since anonymity-set size is the point.

Branch `i` corresponds to `keys[i]`, honouring §4.1.3's normative branch ordering.

### `m` and the nullifier — [#7]

The crypto draft gives the Endorsement an `m` with `Y = Hash2Curve(m)` and never
defines it. The protocols draft §4.1.3 says verification "exposes `nf` and
`endorsement_context`", neither of which the crypto draft mentions. This is the
seam between the two documents and it is unjoined.

The profile sets `m = opaque<V>(endorsement_context) || nf[32]`, with `nf` drawn
at random during `Prepare`. Since `m` is revealed at presentation and verification
must expose exactly those two fields, letting `m` *be* them is the least
invention available. It costs no blindness — the Anchor sees only `Y' = vY`.

A consequence: `m` is fixed at issuance and carries the epoch, so an Endorsement
is epoch-bound. That is consistent with `endorsement_context` naming the epoch and
with `Moderator::redeem` checking epoch before nullifier freshness.

### Challenge binding — [#8]

§4.1.3 requires `Present` to bind `challenge_digest` into the proof transcript and
`Verify` to fail on any other digest. The crypto draft's verification procedure
never mentions `challenge_digest`.

The endorsement proof `(e, a, b, r)` is fixed at issuance, so it cannot bind a
value known only at presentation. The OR proof is the only part computed at
presentation time, so that is where the digest is committed. This is more forced
than chosen, but the draft does not say it.

## A security property no draft states — [#9]

Found while implementing.

The Anchor must draw `a'`, `b'`, `t'` freshly per session. Given reuse of `t'` and
`a'` across two sessions with chosen `e'_1 ≠ e'_2`:

```
r'_1 = t' + e'_1 a' x
r'_2 = t' + e'_2 a' x
```

Subtracting gives `(e'_1 − e'_2) a' x`, which solves for `a'x` — and `a'` is sent
to the Client in the clear in exchange two. The Anchor's long-term secret key
falls out with one division.

Two consequences:

1. **Nonces must not be derived deterministically from the request.** This inverts
   the usual advice (RFC 6979, Ed25519), which makes it a live footgun — a careful
   implementer reaches for deterministic nonces by default. `IhatAnchor::sign`
   takes `&self`, so the obvious workaround *is* the dangerous one. `ExpAnchor`
   holds an RNG behind a `RefCell` instead.
2. **Anchor state must be single-use.** `IhatAnchor::prove` consuming
   `Self::State` by value enforces it at the type level.

The protocols draft tells the *Client* "It MUST NOT retry with the same state" and
says nothing to the Anchor. The crypto draft says nothing about nonce generation.
Both should.

## What the tests establish, and what they do not

`tests/exp_ihat_profile.rs` — twelve tests:

- the full two-exchange grant, then a presentation a verifier accepts
- blindness, asserted against the actual request bytes: neither the nullifier nor
  the epoch appears in anything the Anchor receives, and the two request bodies
  are exactly 33 and 32 bytes
- issuer hiding across a three-Anchor set, with presentation size invariant to
  which branch is real
- unlinkability: two grants share no field
- challenge binding: a different digest fails
- public verifiability: the verifier is constructed from nothing
- an Anchor outside the accepted set is rejected; so is substituting the set
- every single-byte flip in a presentation is detected
- a corrupted DLEQ proof is caught by the Client
- malformed and truncated input is rejected without panicking

All twelve passing means the algebra closes and the profile is self-consistent.

It does **not** mean the profile agrees with the eventual specification — no test
vectors exist ([#10]) — and it is not cryptanalysis. The construction has no
security proof and no public review, and it is still moving: upstream PR #38
patched a "PQ tagging attack" and PR #39, "Add more text to try to define proof",
is open. The two grant exchanges still have no correlation mechanism ([#11]); in
this profile correlation is implicit in the Rust call sequence, which is exactly
what a network protocol cannot rely on.

## Building

```
cargo test --features exp-ihat
cargo build --no-default-features --features exp-ihat --target thumbv7em-none-eabi
```

The profile is `no_std`-clean. It adds one dependency, `curve25519-dalek`, held at
the `4.x` line because `5.x` requires Rust 1.85 against this crate's 1.75 MSRV;
`zeroize` is pinned in `Cargo.lock` for the same reason ([#12]).

[#1]: https://github.com/OR13/mole/issues/1
[#2]: https://github.com/OR13/mole/issues/2
[#3]: https://github.com/OR13/mole/issues/3
[#4]: https://github.com/OR13/mole/issues/4
[#5]: https://github.com/OR13/mole/issues/5
[#6]: https://github.com/OR13/mole/issues/6
[#7]: https://github.com/OR13/mole/issues/7
[#8]: https://github.com/OR13/mole/issues/8
[#9]: https://github.com/OR13/mole/issues/9
[#10]: https://github.com/OR13/mole/issues/10
[#11]: https://github.com/OR13/mole/issues/11
[#12]: https://github.com/OR13/mole/issues/12
[#13]: https://github.com/OR13/mole/issues/13
