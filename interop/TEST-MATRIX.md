# MoLE interoperability checks

These tests are local component exchanges, not evidence of full draft-01
interoperability with an operational deployment. The main package remains
experimental.

| Scope | Tested pairing | Result |
| --- | --- | --- |
| Legacy grant and redemption | MoLE's legacy profile and pinned historical `ihat-rs` (`38673f1`) | Passed both directions using the legacy profile. |
| Draft-01 EC-IHAT grant and redemption | MoLE's adapter and direct `mole-p256-rs` (`424d1c8`) | Passed both directions with RustCrypto, and with BoringSSL on the adapter side and RustCrypto on the direct peer. Both peers use the same pinned protocol library. |
| RFC 9578 P-384 with draft-01 MoLE framing | Rust `privacypass` and TypeScript `privacypass-ts` (`7ca2516`) | Passed issuance and token verification both ways using the peers' native codecs. |
| RFC 9578 Blind RSA with draft-01 MoLE framing | Rust, TypeScript, Go kasper, Apple Swift | All six pairs passed both ways, including replacement token verification. This uses token type 0x0002, not P-384. |
| EC-IHAT with Guac | MoLE adapter and Guac (e8d3247) | Both grant directions passed. Stock redemption differs on the challenge digest ([#17](https://github.com/OR13/mole/issues/17)); both directions passed in a diagnostic run with one Guac-only change. |
| EC-IHAT with Talpidian | MoLE adapter and Talpidian (7a9f9ce) | Grants and redemption passed both ways. The mixed client completed grant, redemption, EC-ACT issuance, protected access, and missed-update recovery after a clean Moderator restart over loopback HTTPS. Talpidian supplied EC-ACT. |

Run the legacy suite with
`cargo test --locked --manifest-path interop/Cargo.toml`. See the
[EC-IHAT companion](../ec-ihat/README.md) for the backend checks and the
[Privacy Pass runner](PRIVACY-PASS-PEERS.md) for the cross-language checks.
See the [Guac](guac-grant/README.md) and [Talpidian](talpidian/README.md)
fixtures for the independently implemented protocol and transport checks.

The component tests do not contact a public service. They do not demonstrate
public Anchor or Moderator interoperability, crash durability, lost grant or issuance responses, or an OR13 EC-ACT or VOLE implementation. These are limits of the tested coverage, not observed bugs.
