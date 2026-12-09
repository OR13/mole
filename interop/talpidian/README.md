# MoLE and Talpidian

The pinned peer is [Talpidian 7a9f9ce](https://github.com/ekovac/talpidian-e2e/tree/7a9f9ce3d516b36d6ad28f490dbfcaca5587a67e).
Its own lockfile pins EC-IHAT at 4ec48b3; the MoLE adapter pins 424d1c8.
Both directions issue a batch and use a resulting endorsement. The
mixed client uses MoLE's EC-IHAT adapter and HTTP framing, plus the peer's
EC-ACT code. The unmodified Talpidian Anchor and Moderator serve HTTPS on
loopback with a disposable CA. The test redeems an endorsement, issues an
EC-ACT credential, presents it to reach a protected local origin, and
checks immediate credential replacement. It drops one update, restarts the
Moderator with its SQLite database, then recovers and spends the replacement;
the origin counter verifies recovery did not forward another request.
It does not use Talpidian's held-update or Mole-Session extension.

The reverse direction uses Talpidian's wire codecs and its pinned EC-IHAT
client against MoLE's library, not a second HTTPS deployment. The test
does not cover lost grant or issuance responses or crash durability.

From the MoLE repository root (Rust 1.95+, SQLite development libraries):

```sh
root=$PWD
scratch=$(mktemp -d)
git clone https://github.com/ekovac/talpidian-e2e.git "$scratch/talpidian"
git -C "$scratch/talpidian" checkout --detach 7a9f9ce3d516b36d6ad28f490dbfcaca5587a67e
cd "$scratch/talpidian"
cargo test --locked -p prototalpid-anchor --test anchor_integration
cp "$root/interop/talpidian/cross_grant.rs" crates/prototalpid-anchor/tests/mole_cross.rs
cat >> crates/prototalpid-anchor/Cargo.toml <<TOML
mole = { package = "mole-exp", path = "$root" }
mole-ec-ihat = { path = "$root/ec-ihat" }
prototalpid-moderator-proxy.workspace = true
ec-act.workspace = true
TOML
cargo test -p prototalpid-anchor --test mole_cross
```

The extra dependencies are test-only in the scratch peer's existing
dev-dependencies section. Check that the peer's existing EC-IHAT lock
entry still points to 4ec48b3 after the two MoLE path packages are added.
