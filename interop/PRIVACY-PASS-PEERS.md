# Cross-language Privacy Pass checks

The local fixture exercises [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578.html#section-5)
P-384 token issuance and verification in both directions between Rust
`privacypass` and TypeScript `privacypass-ts`. MoLE carries the requests,
responses, and presentation/update data using the draft-01 framing. The
fixture uses public test data. It is not a complete MoLE deployment and
does not exercise an Anchor trust policy, protected HTTP operation, or a
durable replay or recovery service.

From the MoLE repository root, with Node.js and npm installed:

```sh
scratch=$(mktemp -d)
git clone https://github.com/cloudflare/privacypass-ts.git "$scratch/privacypass-ts"
git -C "$scratch/privacypass-ts" checkout --detach 7ca251670a487230c0ab302eb8e798aff32a2f6b
(cd "$scratch/privacypass-ts" && npm ci --ignore-scripts && npm run build)
export MOLE_PRIVACYPASS_TS_ROOT="$scratch/privacypass-ts"
export MOLE_PRIVACYPASS_PEER="$PWD/interop/privacypass-ts-peer/peer.mjs"
cargo test --locked --manifest-path interop/Cargo.toml --test privacypass_wire -- --ignored
```

The tests require a real issuer response, finalize and verify the token, and
check the fixed challenge digest. The Rust issuer also rejects a second
redemption in its in-memory test store.
