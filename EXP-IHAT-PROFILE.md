# The `exp-ihat` profile

**This profile is not interoperable with anything, has no test vectors, and
implements a construction with no public cryptanalysis. It exists to find out what
implementing IHAT actually requires. Do not deploy it.**

`crypto::exp_ihat`, behind the off-by-default `exp-ihat` feature, implements the
IHAT construction from the upstream
[`draft-authors-mole-crypto.md`](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/blob/main/draft-authors-mole-crypto.md),
over **P-256**.

## How this differs from `insecure_mock`

The crate has two stand-ins for `[CRYPTO]` and they are not the same kind of
thing. `insecure_mock` fakes the *interface* so the encoding and state-machine
layers can be tested. `exp_ihat` implements the *construction* — the algebra is
the draft's algebra, over the curve the drafts point at, and the security
properties are real.

| Property | `insecure_mock` | `exp_ihat` |
|---|---|---|
| Blind signing — Anchor never learns `nf` | ❌ sent in cleartext | ✅ Anchor sees only `Y' = vY` |
| Issuer hiding | ❌ carries the Anchor's index | ✅ 1-of-n CDS OR proof |
| Public verifiability | ❌ verifier needs every secret | ✅ public keys only |
| Unlinkability across grants | ❌ byte-identical presentations | ✅ no shared field |
| Challenge binding | ✅ | ✅ |
| Real group | ❌ not curve points at all | ✅ P-256 |
| Interoperable | ❌ | ❌ |
| Validated against test vectors | n/a | ❌ none exist |

## What is now specified rather than guessed

The profile originally used ristretto255 and invented four things that P-256 makes
unnecessary. Aligning on the drafts' group **removed** inventions:

| | before | now |
|---|---|---|
| Group | ristretto255 (our choice) | **P-256**, per the crypto draft |
| `Point[33]` | 32-byte ristretto plus a `0x00` tag byte | **genuine SEC1 compressed point** |
| Hash-to-curve | `expand_message_xmd(SHA-256)` + ristretto map, our assembly | RFC 9380 **`P256_XMD:SHA-256_SSWU_RO_`**, the suite the draft's "RO based Hash2Curve" names |
| Scalar derivation | SHA-256 widened to 64 bytes, our choice of width | RFC 9380 **`hash_to_field`**, 48 bytes for P-256 by the spec |
| Pedersen generator | hash of our own label | **`Hash2Curve("IHAT second generator")`**, the literal string from PR #39 |

Two notes on that.

**SHA-256 is now the specified hash, not a preference.** `P256_XMD:SHA-256_SSWU_RO_`
expands with SHA-256 internally, so the hash comes from the suite. The draft's `H`
"whose output length is sufficiently long" is likewise satisfied by construction —
`hash_to_field` for P-256 expands to 48 bytes per element before reduction, which
is what keeps scalars unbiased.

**The `Point[33]` hack is gone.** This is the clearest win. A compressed SEC1 P-256
point is exactly 33 bytes, so `opaque Point[33]` from
`draft-jms-mole-protocols-00` §4.1 is the encoding rather than something we pad to
fit. `tests/exp_ihat_profile.rs` asserts the leading byte is `0x02` or `0x03` and
that both parities actually occur.

## What is still guessed

Six things, each an open issue; [#13] indexes them.

### Point compression — [#1]

Both MoLE drafts now imply P-256 and **disagree on compression**:

| Document | Width | Encoding |
|---|---|---|
| `draft-jms-mole-protocols-00` §4.1 | `opaque Point[33]` | SEC1 compressed |
| `draft-authors-mole-crypto` (PR #39) | `uncompressed bytes[65]` | SEC1 uncompressed |
| `draft-schlesinger-cfrg-act-01` | 32 | ristretto255 |

This profile uses **compressed**, matching the protocols draft, because that is the
width the rest of this crate already implements and `ihat::Challenge` already
parses. One of the two MoLE drafts needs to change.

Also worth noting: the crypto draft's only statement about which group to use is
"`{{ARCH}}` currently instantiates this protocol with P-256" — and the architecture
draft contains **no group instantiation at all**. So P-256 is inferred from a
forward reference to content that does not exist, corroborated by `Point[33]` and
`bytes[65]` both being P-256 SEC1 widths. That inference is why this profile is on
P-256, and it is not the same thing as the draft specifying it.

### Domain separation tags — [#2]

RFC 9380 §3.1 requires a DST unique to the protocol. The crypto draft supplies
none, even though PR #39 introduces two hash-to-curve *inputs*
(`"IHAT second generator"`, `"IHAT unknown discrete logarithm point"`) — those are
messages, not DSTs.

This profile uses, following the convention of RFC 9380's own examples:

| Use | DST |
|---|---|
| `Y = Hash2Curve(m)` | `OR13_EXP_MOLE-V01-h2g-m-with-P256_XMD:SHA-256_SSWU_RO_` |
| second generator | `OR13_EXP_MOLE-V01-h2g-gen2-with-P256_XMD:SHA-256_SSWU_RO_` |
| endorsement challenge | `OR13_EXP_MOLE-V01-chal-endorsement-with-P256_XMD:SHA-256_SSWU_RO_` |
| DLEQ challenge | `OR13_EXP_MOLE-V01-chal-dleq-with-P256_XMD:SHA-256_SSWU_RO_` |
| OR-proof challenge | `OR13_EXP_MOLE-V01-chal-or-with-P256_XMD:SHA-256_SSWU_RO_` |
| scalar sampling | `OR13_EXP_MOLE-V01-rand-with-P256_XMD:SHA-256_SSWU_RO_` |

Each names this repository, so it cannot squat a string the specification might
want, and each names the suite, so changing the group necessarily changes the
domain.

### `e = H(Y, Zhat, T1, T2, C)` sits outside the sigma framework — [#3], [#4]

PR #39 specifies that the DLEQ and OR proofs be "instantiated using the DLEQ proof
of `{{DLEQ}}`, the appropriate group Codec for the group used, and SHAKE128 sponge
in `{{FIAT}}`" — that is `draft-irtf-cfrg-sigma-protocols-02` and
`draft-irtf-cfrg-fiat-shamir-02`, which together define a SHAKE128 duplex sponge
and a concrete P-256 codec.

That is a real specified mechanism and it is better than what this profile does.
`exp_ihat` instead concatenates canonical SEC1 encodings in the draft's stated
order and hashes with `hash_to_field`. Since every element is fixed-width and
canonical, the concatenation is unambiguous — but it is not the specified
construction.

**Held deliberately.** Adopting it means implementing a Keccak duplex sponge and
the sigma-protocol codec framework, against a PR that has not merged. Tracked
rather than done.

Note also that `e = H(...)` in Issuance Step Two is *not* covered by that framework
even in PR #39 — it remains a bare hash over a tuple, the only such hash left in
the design. Either it should move inside, or the draft should say why it differs.

### `C'` is used before it is defined — [#5]

Issuance Step One says only "It computes a commitment." PR #39 does not touch that
sentence, so the reader still infers `C' = a'G + b'H` from Step Two's check. This
profile assumes exactly that.

The generator half of this issue is resolved: PR #39 defines `H` as
`Hash2Curve("IHAT second generator")`, which is the same nothing-up-my-sleeve
construction this crate had guessed, and the profile now uses that literal string.

### The OR proof — [#6]

PR #39 replaces "we can use sigma stacking" with a full construction: one-of-two
binding commitments with trapdoor equivocation, composed into a tree for one-of-N
with `n = ceil(log2 N)` levels, plus `P = Hash2Curve("IHAT unknown discrete
logarithm point")`.

This profile uses the textbook Cramer–Damgård–Schoenmakers OR proof — simulate
every branch but the real one, share one challenge, send `(c_i, s_i)` per branch.
Verification recomputes `R_i = s_i·X_i − c_i·Xhat` and checks `Σ c_i` against the
transcript hash. Branch `i` corresponds to `keys[i]`, honouring §4.1.3's normative
branch ordering.

| | this profile | PR #39 |
|---|---|---|
| proof size | `2n` scalars, `O(n)` | opening plus one shared third message |
| parameters | none | `n = O(log N)` points |
| technique | simulate all-but-one, split challenge | trapdoor equivocation over a commitment tree |

**Held deliberately**, for two reasons: the PR is unmerged, and it carries its own
`TODO: consider more efficient, but harder to describe (and maybe more susceptible
to side channel) constructions`. Implementing a construction its authors say they
may replace is poor value.

One question worth putting to upstream: the tree specifies that "the same
randomness is used at each level". Reusing a single `s` across every level of a
Pedersen commitment tree is stated without justification. It is clearly deliberate
— equivocation has to recompute consistently — but it wants an explicit argument.
Flagged as a question; no analysis claimed.

### `m` — [#7]

The crypto draft gives the Endorsement an `m` with `Y = Hash2Curve(m)`. The
protocols draft §4.1.3 says verification "exposes `nf` and `endorsement_context`",
neither of which the crypto draft mentions.

PR #39 makes this a **contradiction rather than a silence**: its
`EndorsementPresentation` types `m` as `Scalar`, which is `bytes[32]`. A single
32-byte scalar cannot carry a variable-length `endorsement_context` *and* a
nullifier, so §4.1.3 is unsatisfiable against that structure. It also looks like a
plain typing error — `Hash2Curve` consumes octets, not a field element.

This profile sets `m = opaque<V>(endorsement_context) || nf[32]`, with `nf` drawn
at random during `Prepare`. Since `m` is revealed at presentation and verification
must expose exactly those two fields, letting `m` *be* them is the least invention
available, and it costs no blindness — the Anchor sees only `Y' = vY`.

A consequence: `m` is fixed at issuance and carries the epoch, so an Endorsement is
epoch-bound. That is consistent with `endorsement_context` naming the epoch and
with `Moderator::redeem` checking epoch before nullifier freshness.

### `challenge_digest` — [#8]

§4.1.3 requires `Present` to bind `challenge_digest` into the proof transcript and
`Verify` to fail on any other digest. In the crypto draft it appears **nowhere**:
not in `EndorsementPresentation`, not in `e = H(Y, Zhat, T1, T2, C)`, not in the OR
challenge `H(params, Xi, C)`, not in the verification procedure. Both MUSTs are
unsatisfiable as specified, which would make presentations replayable across
challenges.

This profile commits the digest in the OR-proof transcript. That is the only place
it can go: the partial endorsement `(e, a, b, r)` is fixed at issuance, and PR #39
confirms the division — every field of its presentation except `proof` is
issuance-time. Upstream needs to put it there.

## A security property no draft states — [#9]

Found while implementing.

The Anchor must draw `a'`, `b'`, `t'` freshly per session. Given reuse of `t'` and
`a'` across two sessions with chosen `e'_1 ≠ e'_2`:

```
r'_1 = t' + e'_1 a' x
r'_2 = t' + e'_2 a' x
```

Subtracting gives `(e'_1 − e'_2) a' x`, which solves for `a'x` — and `a'` is sent
to the Client in the clear in exchange two, which PR #39's `AnchorSecondMessage`
confirms. The Anchor's long-term secret key falls out with one division.

Two consequences:

1. **Nonces must not be derived deterministically from the request.** This inverts
   the usual advice (RFC 6979, Ed25519), which makes it a live footgun — a careful
   implementer reaches for deterministic nonces by default. `IhatAnchor::sign`
   takes `&self`, so the obvious workaround *is* the dangerous one. `ExpAnchor`
   holds an RNG behind a `RefCell` instead.
2. **Anchor state must be single-use.** `IhatAnchor::prove` consuming
   `Self::State` by value enforces it at the type level.

The protocols draft tells the *Client* "It MUST NOT retry with the same state" and
says nothing to the Anchor. PR #39 adds a Security Considerations section covering
only single-show unlinkability and a PQ public-key caveat — so there is now an
obvious place to put this.

## What the tests establish, and what they do not

`tests/exp_ihat_profile.rs` — fourteen tests:

- the full two-exchange grant, then a presentation a verifier accepts
- blindness, asserted against the actual request bytes: neither the nullifier nor
  the epoch appears in anything the Anchor receives, and the two request bodies
  are exactly 33 and 32 bytes
- issuer hiding across a three-Anchor set, with presentation size invariant to
  which branch is real
- unlinkability: two grants share no field
- challenge binding: a different digest fails
- public verifiability: the verifier is constructed from nothing
- Anchor keys are genuine SEC1 compressed P-256 points, both parities occurring
- the identity is refused rather than truncated into a 33-byte lookalike
- an Anchor outside the accepted set is rejected; so is substituting the set
- every single-byte flip in a presentation is detected
- a corrupted DLEQ proof is caught by the Client
- malformed and truncated input is rejected without panicking

All fourteen passing means the algebra closes over P-256 and the profile is
self-consistent.

It does **not** mean the profile agrees with the eventual specification — no test
vectors exist ([#10]) — and it is not cryptanalysis. The construction has no
security proof and no public review, and it is still moving: PR #38 patched a "PQ
tagging attack" and PR #39 is open. The two grant exchanges still have no
correlation mechanism ([#11]); PR #39 now defines all four grant messages and none
carries a session identifier, which forecloses that option by omission. In this
profile correlation is implicit in the Rust call sequence, which is exactly what a
network protocol cannot rely on.

## Building

```
cargo test --features exp-ihat
cargo build --no-default-features --features exp-ihat --target thumbv7em-none-eabi
```

The profile is `no_std`-clean. It adds one dependency, `p256` with the `hash2curve`
feature, held at the `0.13` line because `0.14` requires Rust 1.85 against this
crate's 1.75 MSRV; `zeroize` is pinned in `Cargo.lock` for the same reason
([#12]).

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
