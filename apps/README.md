# MoLE sandbox applications

The [live sandbox](https://mole.ietf.or13.io/v0/) runs the draft-01 Moderator.
The apps share a Cargo workspace and lockfile on current stable Rust. The
root `mole-exp` library has its own Rust 1.75 toolchain contract.

| App | Role |
| --- | --- |
| [`client/`](client/) | Upstream [aurel-fr/mole-plugin](https://github.com/aurel-fr/mole-plugin) at `6abebe2b89e7a7811385bc30227b7e2004714ec2`, adapted here for configurable Anchor discovery and PDF attachments. |
| [`moderator/`](moderator/) | OR13 Cloudflare Worker that verifies endorsements, issues credentials, and protects the kitten PDF. |

The client retains the upstream MIT and Apache-2.0 notices and uses the
upstream OAuth client registration by default. Both apps use the EC-IHAT
and EC-ACT implementations from [mole-p256-rs at `95f64290`](https://github.com/Moderation-of-unLinkable-Endorsements/mole-p256-rs/tree/95f64290b2a0dc77ba0e819740d0f2e38a2fcee3).

From the repository root:

```sh
cargo test --locked --manifest-path apps/Cargo.toml -p mole-plugin
rustup target add wasm32-unknown-unknown
cargo check --locked --manifest-path apps/Cargo.toml \
  -p mole-cloudflare-interop --target wasm32-unknown-unknown
```

See the [Moderator guide](moderator/README.md) for hosted endpoints and the
local Anchor, PDF, and observer fixtures.
