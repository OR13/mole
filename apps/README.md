# MoLE sandbox applications

These share a modern Cargo workspace and lockfile. Use current stable Rust.
The repo root remains a standalone Rust 1.75 `mole-exp` crate; its default
build, feature flags, and `no_std` support are unchanged. The existing
`ec-ihat` adapter and `interop` suites retain their separate pins and locks.

| Directory | Role |
| --- | --- |
| [client](client/) | Vendored [aurel-fr/mole-plugin](https://github.com/aurel-fr/mole-plugin) at `6abebe2b89e7a7811385bc30227b7e2004714ec2`, an external MCP interoperability peer |
| [moderator](moderator/) | OR13's sandbox-only Cloudflare Worker Moderator; uses this checkout's wire codec |

The client source, tests, metadata, and MIT/Apache-2.0 notices are unchanged.
Only its standalone Cargo lockfile is omitted in favor of this workspace's
lockfile. Its OAuth client metadata URL still points upstream; vendoring it
does not create an OR13 OAuth registration or make this a first-party plugin.
Do not publish or redistribute it under a different client identity without
explicitly deciding how OAuth metadata and registration will work.

The apps use the existing upstream `mole-p256-rs` EC-ACT and EC-IHAT
implementations at the same pinned Git revision. This is not an independent
crypto implementation or evidence of an audit.

From the repo root:

```sh
cargo test --manifest-path apps/Cargo.toml --locked -p mole-plugin
rustup target add wasm32-unknown-unknown
cargo check --manifest-path apps/Cargo.toml --locked \
  -p mole-cloudflare-interop --target wasm32-unknown-unknown
```

See the [Moderator guide](moderator/) for the local Worker round trip and
sandbox-hosting prerequisites. Keep environment files and Worker secrets out of Git.
