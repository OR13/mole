# Guac and MoLE: crossed EC-IHAT grants and redemption

Run the fixture with Rust 1.88 or newer:

```sh
cargo test --locked --manifest-path interop/guac-grant/Cargo.toml
```

Both grant directions pass with [Guac e8d3247](https://github.com/cloudflareresearch/guac/tree/e8d3247e849fb09a0b4125cc47b06a510a133c44).
The implementations use separate grant and HTTP field code and two
revisions of the same cryptographic library (Guac's 8cf522c and MoLE's 424d1c8).

Stock Guac redemption does not cross-verify. [OR13/mole #17](https://github.com/OR13/mole/issues/17) tracks this.
[MOLE Protocols -01 §4.1](https://datatracker.ietf.org/doc/html/draft-jms-mole-protocols-01#section-4.1)
hashes the decoded RedemptionChallenge octets. Guac additionally hashes the
endorsement type and a length prefix. The draft discussion in [#147](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/147)
and merged [PR #164](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/pull/164)
explicitly removed that wrapper; the [checked editor revision](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/blob/2f5b82b3938b036b061b8b1c8fe154e6b2ccbf63/draft-jms-mole-protocols.md#redemption-challenge-binding) agrees with -01.
The fixture checks which input each
proof verifies against. In a disposable Guac checkout, changing only the
redemption hash input made both directions pass. The test knob
`MOLE_GUAC_RAW_DIGEST_TRIAL=1` selects the expectations for that scratch
run; it does not change any implementation or run the patched peer by default.
A green stock test means it reproduced the expected rejection, not that
stock redemption interoperated. Use `-- --nocapture` to see the distinction.

Guac supplies the EC-ACT issuance used as a positive control. No online
service, protected operation or recovery was tested.
