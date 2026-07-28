# mole-exp

An experimental Rust implementation of **MoLE** — Moderation of unLinkable
Endorsements — covering the parts that the IETF drafts actually specify, plus an
IHAT profile that cross-verifies against the reference implementation the MoLE
authors publish.

Not published to crates.io, and `publish = false` in the manifest. The `-exp`
suffix is load-bearing.

[![CI](https://github.com/OR13/mole/actions/workflows/ci.yml/badge.svg)](https://github.com/OR13/mole/actions/workflows/ci.yml)

MoLE lets a party performing access control (a **Moderator**) bootstrap trust in a
client from a third party (an **Anchor**) that already has a relationship with that
client, then adjust that trust over time — dynamic rate limiting, for example —
without being able to identify the client or link its sessions. It is the
three-party successor to Privacy Pass (RFC 9576/9577/9578), developed by authors
from Google, Mozilla, and Cloudflare.

## ⚠️ Read this before you use it

**The core of this crate contains no cryptography, and that is not an oversight.**

The protocols draft specifies IHAT's message *structures* and then defers every
cryptographic operation to a companion document:

> The cryptographic operations, and the contents of every message body, are
> defined in [CRYPTO]. Until that document is complete, bodies in this section are
> opaque byte strings produced and consumed by the functions named below.
>
> — [§4.1, `draft-jms-mole-protocols-00`](https://datatracker.ietf.org/doc/draft-jms-mole-protocols/)

### Where `[CRYPTO]` actually stands

`[CRYPTO]` ("MoLE Cryptography") is cited in `-protocols-00` with no date. Since
that draft was published it **has been written**:
[`draft-authors-mole-crypto.md`](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/blob/main/draft-authors-mole-crypto.md)
landed upstream on 15 July 2026 (PR #38, closing issue #31). It is **not** on the
IETF Datatracker — `draft-authors-mole-crypto` returns 404 — and it is not
submitted.

It is also not yet an interoperable specification. On `main` it runs about fifty
lines of cryptographic content in prose: it names no group, no hash, and no domain
separation tag, declares TLS notation in its Conventions section and then defines
**zero** structures, uses `C'` before defining it, leaves the Pedersen generator
undefined, defers the OR proof to "sigma stacking", and publishes no test vectors.

Open [PR #39](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/pull/39)
closes a good deal of that — it adds message structures, defines the second
generator, specifies a full OR-proof construction, and routes the sigma proofs
through `draft-irtf-cfrg-sigma-protocols` and `draft-irtf-cfrg-fiat-shamir`. What
remains open, or newly broken, after it:

- The group is named only by forward reference: "`{{ARCH}}` currently instantiates
  this protocol with P-256" — and the architecture draft contains **no group
  instantiation at all**.
- The two MoLE drafts disagree on point encoding: `Point[33]` (compressed) versus
  PR #39's `bytes[65]` (uncompressed). ACT, with overlapping authors, uses 32-byte
  ristretto255.
- No domain separation tag, which RFC 9380 requires.
- `m` is typed as a 32-byte `Scalar`, which **cannot** carry the
  `endorsement_context` that protocols §4.1.3 requires verification to expose.
- `challenge_digest` appears in no structure and no challenge, so §4.1.3's two
  MUSTs about binding it are unsatisfiable as written.
- Still no test vectors, and still no correlation mechanism for the two grant
  exchanges — PR #39 defines all four grant messages and none carries a session
  identifier.

The same protocols draft notes that "IHAT is a placeholder name," that the two
grant exchanges still need a correlation mechanism, and that the protocols "are not
final. Some may be removed, others added." The registry values are labelled
candidates, not assignments.

So the core of this crate is everything the drafts *do* pin down — the wire format,
the HTTP carriage, challenge binding, the registries and greasing rules, and the
Moderator's replay state machine — with the cryptography expressed as the trait
boundary in `src/crypto.rs`. Nothing in the default build invents a scheme.

### Two off-by-default stand-ins

| Feature | What it is |
|---|---|
| `insecure-mock` | Fakes the *interface* so the encoding and state-machine layers can be tested end to end. No blindness, no issuer hiding, no public verifiability, no unlinkability. A test fixture. |
| `exp-ihat` | Implements the *construction* over **P-256**, aligned byte-for-byte with [`ihat-rs`](https://github.com/Moderation-of-unLinkable-Endorsements/ihat-rs), the reference implementation published by a MoLE draft author. **Cross-verified in both directions.** Blindness, issuer hiding, public verifiability and unlinkability are real. |

Neither is deployable. `exp-ihat` is the more dangerous of the two precisely
because it works, and now interoperates: it produces endorsements the authors' own
implementation accepts, for a construction that `ihat-rs` itself says "has not been
audited" and that has no security proof or public cryptanalysis. Interoperability is
not soundness.

One thing cannot be reconciled: `ihat-rs` has **no `challenge_digest` anywhere**, so
protocols §4.1.3's two MUSTs about binding it are satisfied by nobody. The profile
exposes `ChallengeBinding` with two modes — one byte-compatible with `ihat-rs`, one
compliant with §4.1.3 — because they cannot be the same thing until upstream
decides. See [`EXP-IHAT-PROFILE.md`](EXP-IHAT-PROFILE.md) and
[#13](https://github.com/OR13/mole/issues/13).

## What is implemented

| Area | Status |
|---|---|
| `<V>` variable-length integers, **minimum-size encoding enforced** | ✅ |
| `optional<T>` presence octet, invalid octets rejected | ✅ |
| All endorsement + credential message structures | ✅ |
| All transport structures and their example refinements | ✅ |
| `challenge_digest = SHA-256(challenge)` over octets, never ASCII | ✅ |
| `Mole` HTTP auth scheme; multi-challenge parsing; `Mole-Credential` | ✅ |
| Type registries, reserved `0x0000` rejection, testing ranges | ✅ |
| Greasing: value selection, and grease-as-unknown on the Moderator | ✅ |
| Epoch nullifier store, single-use enforcement, token nonce replay | ✅ |
| 200/401/403 challenge semantics | ✅ |
| IHAT cryptography | 🟡 trait boundary; `exp-ihat` implements it over P-256, cross-verified against `ihat-rs` |
| Longfellow proving/verifying | ❌ needs `draft-google-cfrg-libzk` + circuit |
| ACT spend/refund | ❌ needs `draft-schlesinger-cfrg-act` |
| Privacy Pass issuance (VOPRF, batched tokens) | ⬜ carried opaquely per §5.2.1; `reverse_flow::Token` parses what a Moderator must read; demonstrated end to end against `privacypass` in `interop/` |
| Key rotation and discovery | ❌ draft section is `TODO.` |

[`SPEC-COVERAGE.md`](SPEC-COVERAGE.md) maps every draft section to what this crate
does with it, including the drafts' own open questions.

## Usage

Not on crates.io. Take it by path or git if you want to experiment:

```toml
[dependencies]
mole-exp = { git = "https://github.com/OR13/mole" }
```

The library is still `mole` to import. Two dependencies in the default build,
`sha2` and `base64`; `exp-ihat` adds `p256`. `#![no_std]` with `alloc` throughout,
including the profile; `forbid(unsafe_code)`.

```rust
use mole::binding::ChallengeDigest;
use mole::codec::Message;
use mole::credential::budget;
use mole::http::{parse_www_authenticate, MoleChallenge};
use mole::registry::CredentialType;
use mole::transport::CredentialChallenge;

// A Moderator offers Budget Privacy Pass, charging one unit.
let inner = budget::Challenge { amount: 1 }.to_wire()?;
let challenge = CredentialChallenge {
    credential_type: CredentialType::BUDGET_PRIVACY_PASS,
    challenge: inner,
}.to_wire()?;

let header = MoleChallenge::new(&challenge, Some("moderator")).to_header_value();
// WWW-Authenticate: Mole challenge="AAMIAAAAAAAAAAE", realm="moderator"

// A Client decodes, then binds to the resulting octets.
let parsed = parse_www_authenticate(&header);
let digest = ChallengeDigest::new(&parsed[0].challenge_octets()?);
# Ok::<(), mole::Error>(())
```

## Details worth knowing

A few places where the drafts are easy to misread, and which this crate tests
explicitly:

**Varints are not RFC 9000 varints.** The encoding is the QUIC one, but
`draft-jms-mole-http-transport-00` §3.2 "requires a minimum-size encoding." `0`
encoded in two bytes is legal QUIC and malformed MoLE. `Reader::varint` rejects it.

**The digest is over octets, never the ASCII.** §3.3: "When a challenge arrives
base64url encoded in an HTTP header, the Client first decodes it, then hashes the
resulting octets. The digest is never computed over the ASCII form." The only
base64-aware constructor, `ChallengeDigest::from_base64url`, decodes first; there is
deliberately no constructor that hashes a `&str`.

**A Moderator must not enumerate greased values.** §3.2: "a Moderator that
enumerates greased values defeats their purpose and will still receive unknown types
it did not enumerate." `Moderator::dispatch` is a membership test over the types it
*supports*, so it is structurally unable to treat grease specially — a test asserts
grease and an arbitrary unassigned value take identical paths.

**An absent update is a signal, not a missing field.** §6.3.3: the Moderator "MUST
send `Mole-Credential` with the update parameter after a presentation… It marks the
update as absent to intentionally consume the Credential." `OptionalCredentialUpdate::absent()`
encodes to one zero octet, distinct from omitting the header.

**Reverse-flow anti-replay is not challenge binding.** §5.2.2: the token's digest is
the Moderator's *constant* value, so "anti-replay… comes from the token being
single-use. The Moderator MUST reject a token whose nonce it has already seen."
That is `moderator::NonceStore`, kept separate from the epoch `NullifierStore`.

## Tests

```
cargo test --all-features                        # 121 tests
cargo test --manifest-path interop/Cargo.toml     # 7 interop + end-to-end tests
cargo clippy --all-features --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps
cargo build --no-default-features                # no_std
```

`cargo doc` is part of the check, not an afterthought: the docs quote the drafts
constantly, and a bracketed citation like `[ACT]` is a broken intra-doc link that
only rustdoc will catch.

`tests/wire_vectors.rs` holds byte-exact hex vectors — the drafts publish none, so
these are this crate's, offered for cross-implementation checking.
`tests/appendix_a_flow.rs` drives the complete exchange from Appendix A of the
protocols draft on `insecure_mock`; **`tests/appendix_a_exp_ihat.rs` drives the same
exchange on real cryptography** — the profile's actual grant messages carried inside
the actual `EndorsementRequest`/`EndorsementResponse` envelopes, redeemed through a
real OR proof against a real accepted set. `tests/exp_ihat_profile.rs` exercises the
profile in isolation.

And `interop/tests/appendix_a_end_to_end.rs` runs the same exchange with **no mocks
at all** — real IHAT endorsements plus real RFC 9578 Privacy Pass credentials via
`privacypass`, including presentation and reissue. Every piece of cryptography in the
reachable protocol surface is now real.

`interop/` is a detached package for tests that need dependencies the library
refuses to take. It differential-tests the profile against `ihat-rs` in both
directions — our presentations verify under theirs, theirs verify
under ours, and re-encoding is byte-identical. Since neither the drafts nor
`ihat-rs` publish test vectors, that cross-check stands in for them, and it is
stronger: it exercises both roles rather than fixed byte strings. It also holds the no-mocks end-to-end run, which needs
`privacypass` — std-only, with an async issuer API. Keeping both out there is what
lets the library stay `no_std` with two dependencies while still being demonstrably
complete.

## Drafts tracked

All revision `-00`, published 6 July 2026, by Samuel Schlesinger (Google), Dennis
Jackson (Mozilla), and Thibault Meunier (Cloudflare):

- [`draft-jms-mole-architecture-00`](https://datatracker.ietf.org/doc/draft-jms-mole-architecture/)
- [`draft-jms-mole-protocols-00`](https://datatracker.ietf.org/doc/draft-jms-mole-protocols/)
- [`draft-jms-mole-http-transport-00`](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/)

For the `exp-ihat` profile the normative artifact is
[`ihat-rs`](https://github.com/Moderation-of-unLinkable-Endorsements/ihat-rs)
(pinned by revision in `interop/Cargo.toml`), not the prose. Where the two disagree
— the issuance transcript, the Pedersen generator, point compression, the OR proof,
the existence of `m` — the profile follows the code, because the code is executable
and the draft is not.

Also relevant,
[`draft-authors-mole-crypto.md`](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/blob/main/draft-authors-mole-crypto.md)
— repository `main` as of 28 July 2026, with the group and second generator taken
from open [PR #39](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/pull/39).
It has no Datatracker entry and no revision number, so there is no stable
identifier to track it by; the profile is pinned to a reading of the file, not to a
published draft.

Transitively, `exp-ihat` also relies on RFC 9380 for hash-to-curve. PR #39 further
points the sigma proofs at `draft-irtf-cfrg-sigma-protocols-02` and
`draft-irtf-cfrg-fiat-shamir-02`, which this profile does **not** yet follow — see
[`EXP-IHAT-PROFILE.md`](EXP-IHAT-PROFILE.md).

Upstream source: [Moderation-of-unLinkable-Endorsements/internet-drafts](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts).

This is an independent implementation. It is not affiliated with or endorsed by the
draft authors, their employers, or the IETF.

## License

MIT
