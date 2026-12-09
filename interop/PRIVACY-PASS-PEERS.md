# Cross-language Privacy Pass checks

## P-384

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
cargo test --locked --manifest-path interop/Cargo.toml --test privacypass_wire -- --ignored --skip rsa::
```

The tests require a real issuer response, finalize and verify the token, and
check the fixed challenge digest. The Rust issuer also rejects a second
redemption in its in-memory test store.

## Blind RSA

The Blind RSA token type (0x0002, [RFC 9578 §6](https://www.rfc-editor.org/rfc/rfc9578.html#section-6))
is distinct from the MoLE credential type (0x0002, Privacy Pass Reverse Flow).
[MOLE Protocols -01 §5.3](https://datatracker.ietf.org/doc/html/draft-jms-mole-protocols-01#section-5.3)
uses the configured Privacy Pass token type. This matrix uses Rust
privacypass, Cloudflare's TypeScript library, Go
[kasper v1.1.0](https://github.com/vitalvas/kasper/tree/b829749a2dc1a47d1bf03fc8d217e02201d87771),
and Apple's [Swift PrivacyPass](https://github.com/apple/pir-service-example/tree/00d107f46d587a889f0d5555034c02b8a71e2bdb).
Each test verifies the first token and finalizes and verifies a fresh
replacement. The Rust issuer path also checks rejection of a second use in
its in-memory nonce store. No Cloudflare Go library or patch is involved.

Use the scratch directory and pinned TypeScript checkout from the P-384
setup above, and install Go 1.27 or newer. Generate disposable fixture keys:

```sh
root=$PWD
umask 077
for peer in go ts swift; do
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$scratch/$peer.pem"
  openssl pkcs8 -topk8 -nocrypt -in "$scratch/$peer.pem" -outform DER -out "$scratch/$peer.pkcs8"
done
openssl pkey -in "$scratch/ts.pem" -pubout -outform DER -out "$scratch/ts.spki"
(cd interop/kasper-peer && go build -mod=readonly -o "$scratch/kasper-peer" .)
export MOLE_RSA_GO_KEY="$scratch/go.pkcs8"
export MOLE_RSA_TS_KEY="$scratch/ts.pkcs8" MOLE_RSA_TS_PUBLIC="$scratch/ts.spki"
export MOLE_PRIVACYPASS_RSA_GO="$scratch/kasper-peer"
export MOLE_PRIVACYPASS_RSA_TS="$root/interop/privacypass-ts-peer/rsa-peer.mjs"
```

Optionally add Apple on macOS with Swift 6.1 or newer. The test builds
unmodified PrivacyPass and Util sources and does not run the PIR service.

```sh
git clone https://github.com/apple/pir-service-example.git "$scratch/apple-src"
git -C "$scratch/apple-src" checkout --detach 00d107f46d587a889f0d5555034c02b8a71e2bdb
mkdir -p "$scratch/apple-build/Sources/MolePrivacyPassPeer"
cp interop/apple-privacypass-peer/Package.swift "$scratch/apple-build/"
cp interop/apple-privacypass-peer/main.swift "$scratch/apple-build/Sources/MolePrivacyPassPeer/"
cp -R "$scratch/apple-src/Sources/PrivacyPass" "$scratch/apple-src/Sources/Util" "$scratch/apple-build/Sources/"
(cd "$scratch/apple-build" && swift build --product MolePrivacyPassPeer)
export MOLE_PRIVACYPASS_RSA_SWIFT="$(cd "$scratch/apple-build" && swift build --show-bin-path)/MolePrivacyPassPeer"
export MOLE_RSA_SWIFT_KEY="$scratch/swift.pkcs8"
cargo test --locked --manifest-path interop/Cargo.toml --test privacypass_wire -- --ignored
```

Without Swift, add `--skip apple` after `--ignored` in the test command.
Delete the disposable keys when finished.
