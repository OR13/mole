# MoLE interoperability checks

These tests are local component exchanges, not evidence of full draft-01
interoperability with an operational deployment. The main package remains
experimental.

| Scope | Tested pairing | Result |
| --- | --- | --- |
| Legacy grant and redemption | MoLE's legacy profile and pinned historical `ihat-rs` (`38673f1`) | Passed both directions using the legacy profile. |
| Draft-01 EC-IHAT grant and redemption | MoLE's adapter and direct `mole-p256-rs` (`424d1c8`) | Passed both directions with RustCrypto, and with BoringSSL on the adapter side and RustCrypto on the direct peer. Both peers use the same pinned protocol library. |
| RFC 9578 P-384 with draft-01 MoLE framing | Rust `privacypass` and TypeScript `privacypass-ts` (`7ca2516`) | Passed issuance and token verification both ways using the peers' native codecs. |

Run the legacy suite with
`cargo test --locked --manifest-path interop/Cargo.toml`. See the
[EC-IHAT companion](../ec-ihat/README.md) for the backend checks and the
[Privacy Pass runner](PRIVACY-PASS-PEERS.md) for the cross-language checks.

The component tests do not contact a public service. They do not demonstrate
live Anchor or Moderator interoperability, durable replay and recovery, or
EC-ACT or VOLE integration.
