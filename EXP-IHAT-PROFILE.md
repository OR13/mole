# The `exp-ihat` profile

**This profile interoperates with the reference implementation. That is not the
same as being safe to deploy: `ihat-rs` says of itself "This code has not been
audited", the construction has no security proof and no public cryptanalysis, and
it is still being revised upstream.**

`crypto::exp_ihat`, behind the off-by-default `exp-ihat` feature, implements IHAT
over NIST P-256, aligned byte-for-byte with
[`ihat-rs`](https://github.com/Moderation-of-unLinkable-Endorsements/ihat-rs) —
"Implementation of the endorsement issuance and redemption protocols", published in
the MoLE org by Samuel Schlesinger, one of the draft authors.

## Following code, not prose

This is the profile's central decision. The crypto draft
([`draft-authors-mole-crypto.md`](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/blob/main/draft-authors-mole-crypto.md))
is about fifty lines of prose that names no group, no DST, and no wire structures.
`ihat-rs` is 2,469 lines of executable Rust with a canonical wire format. Where they
disagree, **`ihat-rs` wins** — it is executable, it is by an author, and
interoperating with it is the only validation available, since neither publishes test
vectors.

Taken from `ihat-rs`, and therefore not guesses:

| | |
|---|---|
| Group | NIST P-256 |
| `Point` | SEC1 compressed, 33 bytes — the `opaque Point[33]` of protocols §4.1 |
| `Scalar` | 32 bytes big-endian (SEC1 I2OSP) |
| Hash-to-group | RFC 9380 `P256_XMD:SHA-256_SSWU_RO_` |
| Hash-to-scalar | RFC 9380 `hash_to_field` |
| Domain separation | `MOLE-IHAT-P256:<use>:v1` — four fixed tags |
| `Y` | `H₁(nf)`, hash-to-group of the raw nullifier |
| Pedersen generator | `H(endorsement_context)`, context-bound |
| Issuance transcript | `e = H_FS(X̂, Y, Ẑ, T₁, T₂, C, endorsement_context)` |
| OR proof | CDS 1-of-n, one `(t, c, s)` transcript per accepted key, 97 bytes each |
| Wire framing | TLS presentation language; `VarBytes` = two-byte big-endian |

The four DSTs, verbatim:

```
MOLE-IHAT-P256:H1-nullifier-to-group:v1
MOLE-IHAT-P256:fiat-shamir-getend:v1
MOLE-IHAT-P256:pedersen-generator-H:v1
MOLE-IHAT-P256:fiat-shamir-or-proof:v1
```

One DST is this crate's own and never appears on the wire: scalar sampling uses
`OR13_EXP_MOLE-V01-rand-with-P256_XMD:SHA-256_SSWU_RO_`, deliberately not claiming
the `MOLE-IHAT` prefix.

## How this differs from `insecure_mock`

| Property | `insecure_mock` | `exp_ihat` |
|---|---|---|
| Blind signing — Anchor never learns `nf` | ❌ sent in cleartext | ✅ Anchor sees only `Y' = vY` |
| Issuer hiding | ❌ carries the Anchor's index | ✅ 1-of-n CDS OR proof, constant-time in the real index |
| Public verifiability | ❌ verifier needs every secret | ✅ public keys only |
| Unlinkability across grants | ❌ byte-identical presentations | ✅ no shared field |
| Real group | ❌ not curve points at all | ✅ P-256 |
| Interoperable | ❌ | ✅ with `ihat-rs`, both directions |
| Audited | n/a | ❌ |

## Where `ihat-rs` departs from the drafts

These are the interesting findings, and the profile follows `ihat-rs` on all of
them.

### The issuance transcript binds more — [#4]

The crypto draft says `e = H(Y, Zhat, T1, T2, C)`. `ihat-rs` binds `X̂` and
`endorsement_context` as well, with the comment:

> strengthened to bind the *full* statement: the rerandomised key `X_hat` — so a
> proof cannot be transported to a different `X_hat`

So the reference implementation's author considered the draft's transcript
insufficient and strengthened it. An earlier revision of this profile followed the
draft literally; it now matches `ihat-rs`.

### There is no separate DLEQ proof — [#4]

The draft has the Anchor send "a proof in the manner of \[DLEQ\]" in exchange one.
`ihat-rs` sends none, and does not need to: `(T₁', T₂', r')` already constitutes
one. `finalize` checks

```
Y'·r' = Z'·e'a' + T₁'
G·r'  = X·e'a'  + T₂'
```

which together prove the Anchor applied a single `x` to both `Z' = x·Y'` and
`X = x·G`. A separate proof would be redundant, and the earlier revision of this
profile carried one — 64 wasted bytes per grant.

Note `{{DLEQ}}` in the draft resolves to `draft-irtf-cfrg-sigma-protocols`, not
RFC 9497; §2.2.8 there is the DLEQ statement.

### The Pedersen generator is per-context — [#5]

Upstream PR #39 defines `H = Hash2Curve("IHAT second generator")`, one global
generator. `ihat-rs` derives `H` from `endorsement_context`, which binds the context
into `C` structurally. It is load-bearing: a Client and Anchor that disagree about
the context derive different `H`, and the Pedersen check fails at finalize.
`tests/exp_ihat_profile.rs::context_mismatch_fails_the_pedersen_check` asserts it.

### Points are compressed — [#1]

PR #39 declares `uncompressed bytes[65]`. `ihat-rs` and protocols §4.1 both use
33-byte compressed, so PR #39 contradicts the authors' own implementation. A
compressed SEC1 P-256 point is exactly 33 bytes, so `opaque Point[33]` is the
encoding rather than something to pad.

### The OR proof is `O(n)` CDS — [#6]

PR #39 specifies an `O(log n)` trapdoor commitment tree. `ihat-rs` uses one Schnorr
transcript per accepted key. Again the code contradicts the open PR.

`ihat-rs` is also explicitly **constant-time in the real branch index**, recovering
the honest base by a `subtle` select across the whole accepted set so that no
control flow or memory access depends on which Anchor issued. An earlier revision of
this profile branched on the index — a timing and cache channel leaking precisely
what issuer hiding exists to conceal. Now fixed, following `ihat-rs`'s structure.

### `m` does not exist — [#7]

The draft gives the Endorsement an `m` with `Y = Hash2Curve(m)` and never defines
it, and PR #39 types it as a 32-byte `Scalar` — which cannot carry the
`endorsement_context` protocols §4.1.3 requires verification to expose.

`ihat-rs` has no `m`. It carries `nf` and `endorsement_context` as two separate
`VarBytes` fields and computes `Y = H₁(nf)`. An earlier revision of this profile
invented `m = opaque<V>(ctx) || nf[32]` to work around a problem the reference
implementation does not have.

## The one irreconcilable difference — [#8]

Protocols §4.1.3 requires:

> `Present` MUST bind `challenge_digest` into the proof transcript.

> `Verify` MUST fail when given any other `challenge_digest`.

**`ihat-rs` has no `challenge_digest` anywhere** — not in a structure, not in a
transcript, not in its API, whose verb is `show(&accepted, index, rng)` and whose
verifier is `verify(&pp, &accepted)`. Its own docs note that a presentation "verifies
every time".

So byte-compatibility with the reference implementation and compliance with the MoLE
drafts are mutually exclusive. Rather than pick silently, the profile exposes
`ChallengeBinding`:

| Mode | Binds the digest | Interoperates with `ihat-rs` | Satisfies §4.1.3 |
|---|---|---|---|
| `IhatRsCompatible` | ❌ | ✅ | ❌ — presentations are replayable |
| `MoleBound` (default) | ✅, into the OR transcript | ❌ | ✅ |

Both modes are tested, including that they do **not** cross-verify, which is the
concrete shape of the contradiction. The OR transcript is the only place the digest
can go: the partial endorsement `(e, a, b, r)` is fixed at issuance, and PR #39's
own structure confirms that everything except the proof is issuance-time.

## A security property no draft states — [#9]

Found while implementing.

The Anchor must draw `a'`, `b'`, `t'` freshly per session. Given reuse of `t'` and
`a'` across two sessions with chosen `e'_1 ≠ e'_2`:

```
r'_1 = t' + e'_1 a' x
r'_2 = t' + e'_2 a' x
```

Subtracting gives `(e'_1 − e'_2) a' x`, which solves for `a'x` — and `a'` is sent to
the Client in the clear in exchange two. The Anchor's long-term secret key falls out
with one division.

Two consequences:

1. **Nonces must not be derived deterministically from the request.** This inverts
   the usual advice (RFC 6979, Ed25519), which makes it a live footgun.
   `IhatAnchor::sign` takes `&self`, so the obvious workaround *is* the dangerous
   one; `ExpAnchor` holds an RNG behind a `RefCell` instead.
2. **Anchor state must be single-use.** `IhatAnchor::prove` consuming `Self::State`
   by value enforces it at the type level.

The protocols draft tells only the *Client* "It MUST NOT retry with the same state".
PR #39 adds a Security Considerations section covering only single-show
unlinkability and a PQ public-key caveat, so there is now an obvious home for this.

## Validation

### Cross-verification against `ihat-rs`

`interop/` is a detached package — separate because it needs a git dependency and
Cargo cannot make dev-dependencies optional — pinned to a specific upstream
revision. Four tests, run in `IhatRsCompatible` mode:

- `ihat-rs` parses and accepts presentations `mole-exp` produced, for every issuer
  in a four-Anchor set, and **re-encodes them to byte-identical output**
- `mole-exp` parses and accepts presentations `ihat-rs` produced, recovering the
  same nullifier and endorsement context
- Anchor public keys round-trip between the two implementations in both directions
- neither implementation accepts a substituted accepted set

Since neither the drafts nor `ihat-rs` publish test vectors, this stands in for
them — and it is stronger, because it exercises both roles rather than fixed byte
strings.

```
cargo test --manifest-path interop/Cargo.toml
```

### End-to-end through the protocol

`tests/appendix_a_exp_ihat.rs` drives Appendix A of the protocols draft on this
profile: the `WWW-Authenticate` challenge, challenge binding over the decoded
octets, both grant exchanges with their bodies carried inside real
`EndorsementRequest`/`EndorsementResponse` envelopes, redemption through
`Moderator::redeem`, the credential exchange, and the update. Seven tests, including:

- issuer hiding at the protocol level — every Anchor in the accepted set can issue,
  presentation size does not vary, and what the Moderator ends up holding is an epoch
  it already knew plus a nullifier
- an endorsement cannot be redeemed twice (real nullifier, real store)
- a redemption bound to another challenge fails — and note the error is
  `VerificationFailed`, not the mock's `ChallengeMismatch`, because with real
  cryptography the Moderator genuinely cannot distinguish "wrong challenge" from
  "invalid proof". That is the better outcome: §8 warns that `redeem`'s distinct
  error variants must not be surfaced to Clients, and here there is nothing to
  surface
- an endorsement from a previous epoch verifies cryptographically but is refused by
  the epoch check, so the two checks are independent and correctly ordered
- the accepted set's order is load-bearing: a permutation does not verify
- an unaccepted Anchor completes the grant fine but cannot present

This matters because it exercises the profile against the *protocol machinery*
rather than a harness built around it. The only remaining stand-in is the Privacy
Pass token in the credential half.

### Property tests

`tests/exp_ihat_profile.rs` — 21 tests:

- the full two-exchange grant, then a presentation a verifier accepts
- **grant message widths** match `ihat-rs`'s wire format exactly: 33 + 2 + |ctx|,
  4×33, 32, 3×32
- **presentation layout** matches: separate `nf` and `endorsement_context`, a
  declared OR-proof length that is a multiple of 97
- **the four DSTs** are pinned verbatim, because a silent drift breaks everything
  and nothing else would catch it
- blindness, asserted against the actual request bytes: the nullifier appears in
  neither request. The context *does* appear in the first, by design — the Anchor
  needs it to derive `H`
- issuer hiding across a three-Anchor set, size invariant to the real branch
- both binding modes, including that they do not cross-verify
- unlinkability: two grants share no field
- a context mismatch fails the Pedersen check at finalize
- an Anchor that used the wrong key, and a corrupted `Z'`, are both caught by the
  DLEQ relations at finalize
- Anchor keys are SEC1 compressed with both parities occurring
- an identity key in the accepted set is refused
- every single-byte flip in a presentation is detected
- malformed, truncated, and ragged input is rejected without panicking

### What none of this establishes

That the construction is sound. `ihat-rs` has not been audited, there is no security
proof and no public cryptanalysis, upstream PR #38 patched a "PQ tagging attack",
and PR #39 is open. Interoperability is agreement, not correctness — if the
construction is flawed, both implementations are flawed identically.

The two grant exchanges also still have no correlation mechanism ([#11]). PR #39
now defines all four grant messages and none carries a session identifier, which
forecloses that option by omission. In this profile correlation is implicit in the
Rust call sequence — exactly what a network protocol cannot rely on.

## Building

```
cargo test --features exp-ihat
cargo build --no-default-features --features exp-ihat --target thumbv7em-none-eabi
cargo test --manifest-path interop/Cargo.toml
```

`no_std`-clean. One dependency, `p256` with `hash2curve`, held at the `0.13` line
because `0.14` requires Rust 1.85 against this crate's 1.75 MSRV; `zeroize` is
pinned in `Cargo.lock` for the same reason ([#12]).

[#1]: https://github.com/OR13/mole/issues/1
[#4]: https://github.com/OR13/mole/issues/4
[#5]: https://github.com/OR13/mole/issues/5
[#6]: https://github.com/OR13/mole/issues/6
[#7]: https://github.com/OR13/mole/issues/7
[#8]: https://github.com/OR13/mole/issues/8
[#9]: https://github.com/OR13/mole/issues/9
[#11]: https://github.com/OR13/mole/issues/11
[#12]: https://github.com/OR13/mole/issues/12
[#13]: https://github.com/OR13/mole/issues/13
