# mole

A Rust implementation of **MoLE** — Moderation of unLinkable Endorsements — covering
the parts that the IETF drafts actually specify.

[![CI](https://github.com/OR13/mole/actions/workflows/ci.yml/badge.svg)](https://github.com/OR13/mole/actions/workflows/ci.yml)

MoLE lets a party performing access control (a **Moderator**) bootstrap trust in a
client from a third party (an **Anchor**) that already has a relationship with that
client, then adjust that trust over time — dynamic rate limiting, for example —
without being able to identify the client or link its sessions. It is the
three-party successor to Privacy Pass (RFC 9576/9577/9578), developed by authors
from Google, Mozilla, and Cloudflare.

## ⚠️ Read this before you use it

**This crate contains no working cryptography, and that is not an oversight.**

The protocols draft specifies IHAT's message *structures* and then defers every
cryptographic operation to a companion document that does not exist yet:

> The cryptographic operations, and the contents of every message body, are
> defined in [CRYPTO]. Until that document is complete, bodies in this section are
> opaque byte strings produced and consumed by the functions named below.
>
> — [§4.1, `draft-jms-mole-protocols-00`](https://datatracker.ietf.org/doc/draft-jms-mole-protocols/)

`[CRYPTO]` ("MoLE Cryptography") is cited with no date and is not on the
Datatracker. The same draft notes that "IHAT is a placeholder name," that the two
grant exchanges still need a correlation mechanism, and that the protocols "are not
final. Some may be removed, others added." The registry values are labelled
candidates, not assignments.

So what you get here is everything the drafts *do* pin down — the wire format, the
HTTP carriage, challenge binding, the registries and greasing rules, and the
Moderator's replay state machine — with the cryptography expressed as the trait
boundary a future `[CRYPTO]` implementation plugs into. Nothing in this crate
invents a scheme to fill that gap.

For running the flow end to end there is `crypto::insecure_mock`, behind an
off-by-default feature. It provides no blindness, no issuer hiding, no public
verifiability, and no unlinkability. It is a test fixture. Do not deploy it.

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
| IHAT cryptography | ❌ `[CRYPTO]` unpublished — trait only |
| Longfellow proving/verifying | ❌ needs `draft-google-cfrg-libzk` + circuit |
| ACT spend/refund | ❌ needs `draft-schlesinger-cfrg-act` |
| Privacy Pass issuance (VOPRF, batched tokens) | ❌ needs RFC 9578 impl |
| Key rotation and discovery | ❌ draft section is `TODO.` |

[`SPEC-COVERAGE.md`](SPEC-COVERAGE.md) maps every draft section to what this crate
does with it, including the drafts' own open questions.

## Usage

```toml
[dependencies]
mole = "0.1"
```

Two dependencies: `sha2` and `base64`. `#![no_std]` with `alloc`; `forbid(unsafe_code)`.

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
cargo test --all-features    # 88 tests
cargo clippy --all-features --all-targets
cargo build --no-default-features   # no_std
```

`tests/wire_vectors.rs` holds byte-exact hex vectors — the drafts publish none, so
these are this crate's, offered for cross-implementation checking.
`tests/appendix_a_flow.rs` drives the complete exchange from Appendix A of the
protocols draft.

## Drafts tracked

All revision `-00`, published 6 July 2026, by Samuel Schlesinger (Google), Dennis
Jackson (Mozilla), and Thibault Meunier (Cloudflare):

- [`draft-jms-mole-architecture-00`](https://datatracker.ietf.org/doc/draft-jms-mole-architecture/)
- [`draft-jms-mole-protocols-00`](https://datatracker.ietf.org/doc/draft-jms-mole-protocols/)
- [`draft-jms-mole-http-transport-00`](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/)

Upstream source: [Moderation-of-unLinkable-Endorsements/internet-drafts](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts).

This is an independent implementation. It is not affiliated with or endorsed by the
draft authors, their employers, or the IETF.

## License

MIT
