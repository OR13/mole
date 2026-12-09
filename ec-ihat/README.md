# Experimental MOLE draft-01 EC-IHAT adapter

This separate Rust package uses P256-SHA256 from
[`mole-p256-rs` at `424d1c8`](https://github.com/Moderation-of-unLinkable-Endorsements/mole-p256-rs/tree/424d1c8ee0cf64c597f92a51d0c3fe6b22f28411).
It does not implement cryptographic primitives. It adds the MOLE
[draft-01 EC-IHAT grant and redemption exchanges](https://www.ietf.org/archive/id/draft-jms-mole-protocols-01.html#section-4.4)
on top of the pinned code. The parent library's draft-00 implementation,
dependency graph, Rust 1.75 baseline, and bare-metal builds are unchanged
apart from the new dependency-free grant wire types.

```sh
cargo test --locked --manifest-path ec-ihat/Cargo.toml
```

The tests exercise both directions: the adapter Client with a direct upstream
Anchor and verifier, and a direct upstream Client with the adapter Anchor and
verifier. The peer side constructs/parses grant message bytes independently
of the adapter framing, and both use the same upstream cryptographic code.
The tests cover the draft-01 HTTP media types and redemption framing; they
do not connect to a public deployment or prove an independent crypto
implementation interoperates. They do not implement EC-ACT, post-quantum
primitives, Credential issuance or presentation, or recovery.

## Integration boundaries

- A caller routes the grant POST, checks its typed media type, never follows
  redirects carrying grant state automatically, and enforces body, batch,
  state, time, and resource limits. Only grant after authenticating the
  applicable client and enforcing the Anchor's policy.
- Reserve a randomly generated batch ID uniquely. For the second request,
  use `AnchorGrant::session_for` to extract the ID and atomically claim the
  stored batch before decoding or answering it. Keep a tombstone through
  expiry even on failure; do not make a copy of consumed state. This package
  owns ephemeral states but does not supply persistent or distributed
  storage, a tombstone store, or a transactional server.
- Match both responses to the pending HTTP exchange. Do not reuse failed or
  lost Client states. Validate configuration, ciphersuite, Anchor Set and
  issuance context before use. Use the Moderator's own current challenge for
  verification, never a challenge submitted as truth by the Client.
- Verify redemption within the correct accepted context, then atomically
  check and record the returned nullifier in the Moderator's replay scope
  before issuing a Credential. Verification alone never authorizes issuance.

This integration and the pinned upstream implementation are experimental
and unaudited. Do not deploy this as an access-control service.

## Optional RustCrypto ↔ BoringSSL check

The regular tests use RustCrypto on both sides. To exercise two different
P-256 backends with the same pinned upstream EC-IHAT protocol code, run the
`test-boringssl` profile. The adapter uses BoringSSL while the direct peer
explicitly uses RustCrypto. A test asserts the selected backends differ.

Use a disposable checkout/copy of this repository: the local Cargo patch can
rewrite the companion lockfile. Build BoringSSL at
[`68083367`](https://github.com/google/boringssl/tree/6808336722d5b841f6a1b9a9c7766a5c642c021e)
following [the pinned upstream build instructions](https://github.com/Moderation-of-unLinkable-Endorsements/mole-p256-rs/blob/424d1c8ee0cf64c597f92a51d0c3fe6b22f28411/scripts/build-boringssl.sh)
and set `BORINGSSL_BUILD_DIR` for that build. Point Cargo's
`[patch.crates-io]` for `bssl-sys` at the built source tree, then run:

```sh
cargo test --manifest-path ec-ihat/Cargo.toml --features test-boringssl --config /path/to/boringssl/cargo-config.toml
```
