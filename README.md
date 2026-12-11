# MoLE experiments

[Open the live MoLE sandbox](https://mole.ietf.or13.io/v0/) to take the
protocol tour, see Moderator activity, or try the protected kitten PDF.

MoLE (Moderation of unLinkable Endorsements) lets a Client use an Anchor's
endorsement to obtain a Moderator credential. The Moderator can then enforce
an access policy as the Client spends and replaces credentials. This repository
supports experiments with the MOLE Internet-Drafts. The code and deployment
are experimental. [MOLE Architecture draft 01 §7](https://www.ietf.org/archive/id/draft-jms-mole-architecture-01.html#section-7)

## Try the sandbox

- [Protocol tour](https://mole.ietf.or13.io/v0/#exchange)
- [Anchor Monitor](https://mole.ietf.or13.io/v0/#anchor-monitor) shows a measured local Anchor fixture.
- [Moderator Observer](https://mole.ietf.or13.io/v0/#moderator-observer) shows aggregate counts from the hosted Worker.
- [Moderator configuration](https://mole.ietf.or13.io/v0/moderator/configuration) publishes the accepted World ID Sandbox Anchor and the EC-ACT credential key.
- [Protected kitten PDF](https://mole.ietf.or13.io/v0/protected/kitten.pdf) costs five demo credits and returns a typed `401` challenge before authentication.

Public HTTPS checks cover discovery and the anonymous challenge. Local
fixtures cover authenticated PDF delivery, credential replacement, and
inspection of measured exchanges. See the [Moderator guide](apps/moderator/README.md)
to run them.

## Source and coverage

| Component | Scope |
| --- | --- |
| [`mole-exp`](src/) | Rust 1.75 library with `no_std` and `alloc`. Draft-00 wire and state APIs, opt-in legacy IHAT, and separate draft-01 HTTP and EC-IHAT framing. |
| [`ec-ihat/`](ec-ihat/README.md) | Draft-01 EC-IHAT grant and redemption adapter tested against pinned upstream roles. |
| [`interop/`](interop/TEST-MATRIX.md) | Legacy IHAT and Privacy Pass interoperability checks, with a matrix of tested peers and revisions. |
| [`apps/`](apps/README.md) | Separate current-stable Cargo workspace for the adapted upstream MCP client and Cloudflare sandbox Moderator. |

For exact draft sections, limitations, and experimental choices, see
[spec coverage](SPEC-COVERAGE.md), the [legacy IHAT profile](EXP-IHAT-PROFILE.md),
and the [interop test matrix](interop/TEST-MATRIX.md). Browse the
[upstream MOLE drafts](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts)
for the current documents.

To use the experimental library, add a Git dependency and import it as `mole`.

```toml
[dependencies]
mole-exp = { git = "https://github.com/OR13/mole" }
```

## Run the checks

From the repository root, these check the library with its experimental
features and the default `no_std` build on a bare-metal target.

```sh
cargo test --locked --all-features
rustup target add thumbv7em-none-eabi
cargo build --locked --no-default-features --target thumbv7em-none-eabi
```

Use current stable Rust for the companion interop suites and sandbox apps.

```sh
cargo test --locked --manifest-path ec-ihat/Cargo.toml
cargo test --locked --manifest-path interop/Cargo.toml
cargo test --locked --manifest-path apps/Cargo.toml -p mole-plugin
rustup target add wasm32-unknown-unknown
cargo check --locked --manifest-path apps/Cargo.toml \
  -p mole-cloudflare-interop --target wasm32-unknown-unknown
```

The [Moderator guide](apps/moderator/README.md#reproduce-the-fixture) covers
the local Workerd round trip and the [monitor and observer fixture](apps/moderator/README.md#exercise-the-monitor-and-observer).

[MIT license](LICENSE) · [Ahu proposal and review workflow](.ahu/README.md)

[![CI](https://github.com/OR13/mole/actions/workflows/ci.yml/badge.svg)](https://github.com/OR13/mole/actions/workflows/ci.yml)
