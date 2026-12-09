# Guac and MoLE: crossed EC-IHAT grants and redemption

Run the fixture with Rust 1.88 or newer:

```sh
cargo test --locked --manifest-path interop/guac-grant/Cargo.toml
```

Both grant directions pass with [Guac e8d3247](https://github.com/cloudflareresearch/guac/tree/e8d3247e849fb09a0b4125cc47b06a510a133c44).
The implementations use separate grant and HTTP field code and two
revisions of the same cryptographic library (Guac's 8cf522c and MoLE's 424d1c8).

Stock redemption does not cross-verify. [MOLE Protocols -01 §4.1](https://datatracker.ietf.org/doc/html/draft-jms-mole-protocols-01#section-4.1)
hashes the decoded RedemptionChallenge octets. Guac additionally hashes the
endorsement type and a length prefix. The fixture checks which input each
proof verifies against. In a disposable Guac checkout, changing only the
redemption hash input made both directions pass. The test knob
`MOLE_GUAC_RAW_DIGEST_TRIAL=1` selects the expectations for that scratch
run; it does not change any implementation or run the patched peer by default.

Guac supplies the EC-ACT issuance used as a positive control. No online
service, protected operation or recovery was tested.
