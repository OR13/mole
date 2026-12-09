# The `exp-ihat` profile

**Not deployable.** `ihat-rs` says of itself "This code has not been audited", the
construction has no security proof and no public cryptanalysis, and it is still being
revised upstream. Interoperating with the reference implementation means agreeing
with it, not being correct.

`crypto::exp_ihat`, behind the off-by-default `exp-ihat` feature, implements IHAT
over NIST P-256, aligned byte-for-byte with
[`ihat-rs`](https://github.com/Moderation-of-unLinkable-Endorsements/ihat-rs) —
published in the MoLE org by Samuel Schlesinger, one of the draft authors.

This is the **legacy draft-00** profile. Its interoperability tests use
historical `ihat-rs` revision `38673f1`, not the current repository that the old
URL redirects to. The newer EC-IHAT grant and redemption adapter is in
[`ec-ihat/`](ec-ihat/README.md); it is not wire-compatible with this profile.

## It follows code, not prose

This is the profile's central decision. The crypto draft
([`draft-authors-mole-crypto.md`](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/blob/main/draft-authors-mole-crypto.md))
is prose that names no group, no DST, and no wire structures. `ihat-rs` is executable
and has a canonical wire format. Where they disagree, `ihat-rs` wins — and
interoperating with it is the only validation available, since neither publishes test
vectors.

| | |
|---|---|
| Group | NIST P-256 |
| `Point` | SEC1 compressed, 33 bytes — the `opaque Point[33]` of protocols §4.1 |
| `Scalar` | 32 bytes big-endian (SEC1 I2OSP) |
| Hash-to-group | RFC 9380 `P256_XMD:SHA-256_SSWU_RO_` |
| Hash-to-scalar | RFC 9380 `hash_to_field` |
| `Y` | `H₁(nf)`, hash-to-group of the raw nullifier |
| Pedersen generator | `H(endorsement_context)`, context-bound |
| Issuance transcript | `e = H_FS(X̂, Y, Ẑ, T₁, T₂, C, endorsement_context)` |
| OR proof | CDS 1-of-n, one `(t, c, s)` transcript per accepted key, 97 bytes each |
| Wire framing | TLS presentation language; `VarBytes` = two-byte big-endian |

Domain separation tags, verbatim from `ihat-rs`:

```
MOLE-IHAT-P256:H1-nullifier-to-group:v1
MOLE-IHAT-P256:fiat-shamir-getend:v1
MOLE-IHAT-P256:pedersen-generator-H:v1
MOLE-IHAT-P256:fiat-shamir-or-proof:v1
```

Scalar sampling uses one tag of this crate's own,
`OR13_EXP_MOLE-V01-rand-with-P256_XMD:SHA-256_SSWU_RO_`. It never appears on the
wire, so it has no bearing on interoperability, and it deliberately does not claim
the `MOLE-IHAT` prefix.

## Where the reference implementation departs from the drafts

Each is an open issue, because the drafts should say what the code does.

**The issuance transcript binds more than the draft's** ([#4]). The draft says
`e = H(Y, Zhat, T1, T2, C)`; `ihat-rs` also binds `X̂` and `endorsement_context`,
commenting that this is "strengthened to bind the *full* statement: the rerandomised
key `X_hat` — so a proof cannot be transported to a different `X_hat`".

**There is no separate DLEQ proof** ([#4]). The draft has the Anchor send "a proof in
the manner of \[DLEQ\]" in exchange one. None is needed: `(T₁', T₂', r')` already is
one, and `finalize` checks

```
Y'·r' = Z'·e'a' + T₁'
G·r'  = X·e'a'  + T₂'
```

which together prove the Anchor applied a single `x` to both `Z' = x·Y'` and
`X = x·G`. (`{{DLEQ}}` resolves to `draft-irtf-cfrg-sigma-protocols`, §2.2.8.)

**The Pedersen generator is per-context, not global** ([#5]). `H` is derived from
`endorsement_context`, binding it into `C` structurally. This is load-bearing: a
Client and Anchor that disagree about the context derive different `H` and the
Pedersen check fails at finalize.

**`C'` is never defined** ([#5]). Issuance Step One says only "It computes a
commitment"; `C' = a'G + b'H` is inferred from Step Two's check.

**`m` does not exist** ([#7]). `nf` and `endorsement_context` are two separate
`VarBytes` fields and `Y = H₁(nf)`. The drafts' `m`, typed as a 32-byte `Scalar`,
could not carry `endorsement_context` at all.

**Points are compressed** ([#1]) and **the OR proof is `O(n)` CDS** ([#6]) — both as
protocols §4.1 and `ihat-rs` have it.

## The one irreconcilable difference — [#8]

Protocols §4.1.3 requires that `Present` MUST bind `challenge_digest` into the proof
transcript, and that `Verify` MUST fail when given any other.

**`ihat-rs` has no `challenge_digest` anywhere** — not in a structure, not in a
transcript, not in its API. Its docs note that a presentation "verifies every time".

So byte-compatibility with the reference implementation and compliance with the MoLE
drafts are mutually exclusive. `ChallengeBinding` makes the choice explicit:

| Mode | Binds the digest | Interoperates | Satisfies §4.1.3 |
|---|---|---|---|
| `IhatRsCompatible` | ❌ | ✅ | ❌ — presentations are replayable |
| `MoleBound` (default) | ✅, into the OR transcript | ❌ | ✅ |

The OR transcript is the only place the digest can go: the partial endorsement
`(e, a, b, r)` is fixed at issuance, so nothing else in a presentation is computed
when the challenge is known.

## A security property no draft states — [#9]

Found while implementing. The Anchor must draw `a'`, `b'`, `t'` freshly per session.
Given reuse of `t'` and `a'` across two sessions with chosen `e'_1 ≠ e'_2`:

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

The protocols draft constrains only the *Client's* state reuse.

## Validation

**Cross-verification.** `interop/` is a detached package pinned to a specific
upstream revision. Both directions pass: `ihat-rs` accepts presentations this crate
produced and re-encodes them byte-identically; this crate accepts `ihat-rs`'s,
recovering the same nullifier and endorsement context; keys round-trip both ways;
neither accepts a substituted accepted set. A CI job runs it.

Since neither the drafts nor `ihat-rs` publish test vectors, this stands in for them,
and it is stronger — it exercises both roles against an independent implementation.

**End to end.** `tests/appendix_a_flow.rs` drives Appendix A of the protocols draft
on this profile: the challenge, binding over the decoded octets, both grant exchanges
with their bodies inside real `EndorsementRequest`/`EndorsementResponse` envelopes,
redemption through `Moderator::redeem`, then the credential exchange and update. It
asserts issuer hiding at the protocol level — every Anchor in the accepted set can
issue, presentation size does not vary, and the Moderator ends up holding an epoch it
already knew plus a nullifier — and that the accepted set's order is load-bearing.

`interop/tests/appendix_a_end_to_end.rs` runs the same exchange with **no mocks at
all**, pairing this profile with real RFC 9578 Privacy Pass credentials.

Note one deliberate consequence: a redemption bound to another challenge fails with
`VerificationFailed` rather than a distinguishable "wrong challenge" error. With real
cryptography the Moderator cannot tell the two apart, which is what §8 wants — it
warns that `redeem`'s distinct error variants must not be surfaced to Clients.

**Property tests.** `tests/exp_ihat_profile.rs` covers blindness against the actual
request bytes, issuer hiding, both binding modes and that they do not cross-verify,
unlinkability, the context-mismatch failure, SEC1 encoding with both parities,
rejection of an identity key in the accepted set, detection of every single-byte
flip, and that malformed input is refused without panicking. The four DSTs are pinned
verbatim, because a silent drift breaks all interoperability and nothing else would
catch it.

## Building

```
cargo test --features exp-ihat
cargo build --no-default-features --features exp-ihat --target thumbv7em-none-eabi
cargo test --manifest-path interop/Cargo.toml
```

`no_std`-clean. One dependency, `p256` with `hash2curve`, held at the `0.13` line
because `0.14` requires Rust 1.85 against this crate's 1.75 MSRV; `zeroize` is pinned
in `Cargo.lock` for the same reason ([#12]).

[#1]: https://github.com/OR13/mole/issues/1
[#4]: https://github.com/OR13/mole/issues/4
[#5]: https://github.com/OR13/mole/issues/5
[#6]: https://github.com/OR13/mole/issues/6
[#7]: https://github.com/OR13/mole/issues/7
[#8]: https://github.com/OR13/mole/issues/8
[#9]: https://github.com/OR13/mole/issues/9
[#12]: https://github.com/OR13/mole/issues/12
