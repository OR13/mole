# Spec coverage

Section-by-section map of the three MoLE drafts (all `-00`, 6 July 2026) to what
this crate does with them.

Legend: ✅ implemented · 🟡 partial, see note · ⬜ structures only, semantics external ·
❌ not implemented · 📄 informative, nothing to implement

---

## draft-jms-mole-protocols-00

| § | Title | Status | Where / note |
|---|---|---|---|
| 1 | Introduction | 📄 | Carries the "not final" caveat, reproduced in `lib.rs`. |
| 2 | Conventions and Definitions | ✅ | Action vocabulary (Grant/Redeem/Issue/Present/Update/Finalize) is the `crypto` trait naming. |
| 3.1 | Message Types | ✅ | `registry`. `uint16` prefix on every message; `0x0000` rejected in both directions; unknown types ignored via `moderator::Disposition::Ignored`. |
| 3.2 | Greasing | ✅ | `client::grease_presentation` picks from the 16 reserved values with a random body; `client::choose_presentation` also declines optional challenges. `moderator::dispatch` cannot special-case grease. |
| 3.3 | Challenge Binding | ✅ | `binding::ChallengeDigest`. SHA-256 over the TLS-presentation octets; `from_base64url` decodes before hashing. |
| 4 | Endorsement Protocols | ✅ | `endorsement::{EndorsementRequest, EndorsementResponse}` + both media type constants. |
| 4.1 | IHAT | 🟡 | `endorsement::ihat` has `Challenge` (ordered `Point keys<V>`) and `Presentation`. Crypto is the trait boundary `crypto::{IhatAnchor, IhatClient, IhatVerifier}`; `crypto::exp_ihat` implements it over P-256, cross-verified in both directions against [`ihat-rs`](https://github.com/Moderation-of-unLinkable-Endorsements/ihat-rs) (`interop/`). `[CRYPTO]` itself remains unsubmitted and not interoperably specified — the reference implementation, not the prose, is what this crate follows. |
| 4.1.1 | Configuration | 🟡 | `pkA` and `endorsement_context` are trait/API parameters. There is no config-document parser because §6 does not define one. |
| 4.1.2 | Grant | 🟡 | Two exchanges, `Prepare`/`Sign`/`RequestProof`/`Prove`/`Finalize` as trait methods, implemented by `exp_ihat`. `finalize` takes state **by value**, enforcing "MUST NOT retry with the same state." The draft's open TODO on correlating the two exchanges is unresolved upstream ([#11]). The draft also fails to require the *Anchor* to use fresh per-session nonces, which key recovery depends on ([#9]). |
| 4.1.3 | Redemption | ✅ | `moderator::Moderator::redeem` runs the checks in order: verify, epoch, nullifier freshness. Key order is preserved by `ihat::Challenge`, and `exp_ihat`'s OR proof matches branches to keys by position as required. |
| 4.2 | Longfellow | ⬜ | `endorsement::longfellow` has the empty `Challenge` and the `Presentation` (`circuit_id`, `nullifier`, `proof`). Proving/verifying is `crypto::LongfellowVerifier`; needs `draft-google-cfrg-libzk` and an out-of-band circuit. |
| 4.2.3 | Differences from IHAT | 📄 | Scarcity rationale. |
| 5 | Credential Protocols | ✅ | `credential::{CredentialRequest, CredentialResponse}`, including the rule that type `0x0001` carries an empty `endorsement_presentation`. |
| 5.1 | ACT | ⬜ | `credential::act` has `IssuanceRequest`, `IssuanceResponse`, `PresentationAndUpdate`, `Update`. `Challenge` is an opaque passthrough because the draft says its "contents are not yet defined". Spend/refund need `draft-schlesinger-cfrg-act`. |
| 5.2 | Privacy Pass Reverse Flow | ✅ | `credential::reverse_flow`. Empty `Challenge`; `PresentationAndUpdate`; `Update` (empty = out of credentials). No `IssuanceRequest`/`IssuanceResponse` wrappers, deliberately — the draft says those fields carry raw RFC 9578 `TokenRequest`/`TokenResponse`. `reverse_flow::Token` parses the one RFC 9578 structure a Moderator must read. Exercised end to end against `privacypass` in `interop/`. |
| 5.2.2 | Presentation and Update | 🟡 | Single-use-nonce semantics are `moderator::NonceStore`, enforced over `reverse_flow::Token`'s parsed nonce. **The constant-digest MUST is unsatisfiable as written** — it cross-references §3.3, but the token's `challenge_digest` is computed by RFC 9578 over an RFC 9577 `TokenChallenge`, which is never empty ([#16]). This crate takes the workable reading: one fixed `TokenChallenge` per Moderator. |
| 5.2.3 | Limitations | 📄 | Device binding is an open problem upstream. |
| 5.3 | Budget Privacy Pass | ⬜ | `credential::budget`. `Challenge { uint64 amount }`, `PresentationAndUpdate` (≥1 token enforced), `Update`. Batched issuance needs `draft-ietf-privacypass-batched-tokens`. |
| 6 | Key Rotation and Discovery | ❌ | The draft section is literally `TODO.` with four open questions (JWKS vs Privacy Pass directory, rotation, key identifiers, config validation). Nothing to implement yet. |
| 7 | Privacy Considerations | ❌ | `TODO.` upstream. Anchor-set verification, config partitioning, and epoch width are unaddressed by the draft. |
| 8 | Security Considerations | 🟡 | `TODO.` upstream. Two of its four items are reflected in the code: no eviction in `NullifierStore` (early eviction re-admits spent Endorsements), and a documented warning that `redeem`'s distinct error variants must not be surfaced to Clients. |
| 9.1 | Endorsement Type registry | ✅ | `registry::EndorsementType`, candidate values `0x0001`–`0x0003`, testing range `0xFF00`+. |
| 9.2 | Credential Type registry | ✅ | `registry::CredentialType`, candidate values `0x0001`–`0x0003`. |
| 9.2.4 | Greased Values | ✅ | `registry::GREASE_CREDENTIAL_TYPES`, with a test that the table equals the documented `0x?A?A` pattern. |
| 9.3 | Media Types | ✅ | `endorsement::ENDORSEMENT_{REQUEST,RESPONSE}_MEDIA_TYPE`. Full registration templates are a draft TODO. |
| A | Example | ✅ | `tests/appendix_a_flow.rs` drives the whole figure on `insecure_mock`; `tests/appendix_a_exp_ihat.rs` drives it on real IHAT cryptography, with the grant bodies carried through the real transport envelopes. The credential half is still a stand-in token pending RFC 9578 issuance. |

## draft-jms-mole-http-transport-00

| § | Title | Status | Where / note |
|---|---|---|---|
| 1 | Introduction | 📄 | `TODO` upstream. |
| 3.1 | Optional Value | ✅ | `codec::{encode_optional, decode_optional}`; presence octet other than 0/1 rejected as malformed. |
| 3.2 | Variable-Size Vector Length Headers | ✅ | `codec::{encode_varint, Reader::varint}`. QUIC §16 encoding **plus** the minimum-size requirement, which is where MoLE differs; non-minimal forms are rejected. |
| 4 | HTTP Authentication Scheme | ✅ | `http`. `Mole` scheme, unpadded base64url everywhere, multiple challenges per field value, non-Mole schemes skipped. |
| 5 | Configuration | ❌ | Points at §6 of the protocols draft, which is `TODO`. |
| 6 | Error Handling | ✅ | `moderator::ChallengeMode` — 200 optional / 401 required / 403 rejected-under-policy. |
| 6.1.1 | Anchor → Client | ✅ | `transport::EndorsementChallenge`. |
| 6.1.2 | Client ↔ Anchor | ⬜ | Grant carriage is per endorsement type; the POST envelopes are `endorsement::EndorsementRequest`/`Response`. |
| 6.2.1 | Moderator → Client | ✅ | `transport::ModeratorChallenge`, plus the example refinement `MoleModeratorChallenge` (with `anchor_set` kept opaque, as required). |
| 6.2.2 | Client → Moderator | ✅ | `http::Authorization::CredentialRequest`. |
| 6.2.3 | Moderator → Client | ✅ | `http::MoleCredential::Response`. |
| 6.3.1 | Challenge | ✅ | `transport::CredentialChallenge`, plus `MoleCredentialChallenge` (two-byte `moderator_uri` length, zero rejected) and `MolePresentationContext` (non-empty `policy_context` enforced). |
| 6.3.2 | Presentation | ✅ | `transport::CredentialPresentation`, `http::Authorization::Presentation`. |
| 6.3.3 | Update | ✅ | `transport::{CredentialUpdate, OptionalCredentialUpdate}`, `http::MoleCredential::Update`. Absent-vs-present is preserved. The draft's TODO about header size limits is unresolved upstream. |
| 7 | Security Considerations | 📄 | `TODO` upstream. HTTPS is a deployment requirement, not a crate one. |
| 8 | IANA Considerations | ✅ | Scheme name and `Mole-Credential` field name are `http::{SCHEME, MOLE_CREDENTIAL_HEADER}`. |

## draft-jms-mole-architecture-00

Informative for this crate: it defines the roles and the required properties of
Endorsements and Credentials, and explicitly "does not say how to build them." The
role vocabulary drives the module layout (`client`, `moderator`, and the Anchor half
of `crypto`). Its consistency requirements on configuration depend on §6 of the
protocols draft, which is unwritten.

---

## Deliberate deviations

In the default build, none. Where the drafts are silent the core crate stops rather
than guessing, and every such stop is a row above. Two choices are this crate's own
and are not specification requirements:

1. **`GreasePolicy` default rates** (5%). The draft says "some non-trivial
   probability" without fixing a value.
2. **The wire vectors** in `tests/wire_vectors.rs`. The drafts publish none.

**The `exp-ihat` feature is the exception, and it now follows code rather than
prose.** It implements IHAT over **P-256**, aligned byte-for-byte with `ihat-rs`,
the reference implementation published in the MoLE org by a draft author. Group,
point encoding, DSTs, hash-to-curve suite, the Pedersen generator, both Fiat–Shamir
transcripts and the wire framing all come from there, and `interop/` verifies in
both directions that presentations cross-validate and re-encode identically.

Where `ihat-rs` and the drafts disagree the profile follows `ihat-rs`, and each
disagreement is an open issue: point compression ([#1]), the issuance transcript
binding `X̂` and the context ([#4]), the Pedersen generator being per-context rather
than global ([#5]), the OR proof being `O(n)` CDS rather than PR #39's commitment
tree ([#6]), and `m` not existing at all ([#7]).

**One thing cannot be reconciled.** `ihat-rs` has no `challenge_digest` anywhere, so
§4.1.3's two MUSTs about binding it are satisfied by no implementation. The profile
exposes `ChallengeBinding` with a mode for each side of that contradiction ([#8]).
It is off by default, `publish = false`, and everything is indexed by [#13]. See
`EXP-IHAT-PROFILE.md`. Nothing in the profile should be read as a claim about what
MoLE specifies — only about what its authors' code does.

## Things the drafts leave open

Collected here because they are the interesting parts, and an implementer will hit
them:

- `[CRYPTO]` now exists upstream as `draft-authors-mole-crypto.md` (merged 15 July
  2026, PR #38) but is **not** on the Datatracker and is not an interoperable
  specification: no group, no hash, no DSTs, no wire structures, no test vectors,
  and PR #39 is still open to "try to define proof". IHAT can be *implemented* —
  `crypto::exp_ihat` does over P-256 — but by following `ihat-rs`, the authors'
  reference implementation, which settles the group, DSTs, encodings and transcripts
  the draft leaves open, and which departs from the draft in five places ([#13]).
- IHAT's two grant exchanges have no defined correlation mechanism — the draft
  offers "either `[CRYPTO]` adds a session identifier … or this document mandates
  connection reuse" and picks neither ([#11]). This is the sharpest gap, and it is
  now time-sensitive: the crypto draft's two-round issuance is exactly where a
  session identifier would live, and it is being edited.
- The drafts never require the **Anchor** to use fresh per-session nonces. Reuse of
  `t'` and `a'` across two grants recovers the Anchor's secret key by subtraction,
  since `a'` is sent to the Client in the clear ([#9]). The protocols draft
  constrains only the Client's state reuse.
- The group is P-256 by inference, not statement: the crypto draft says
  "`{{ARCH}}` currently instantiates this protocol with P-256" and the architecture
  draft contains no group instantiation at all. It is corroborated only by
  `Point[33]` and PR #39's `bytes[65]` both being P-256 SEC1 widths — which is also
  the defect, since those two are the compressed and uncompressed encodings and the
  drafts must pick one ([#1]).
- ACT's `Challenge` must express a predicate and a charged amount; its contents are
  undefined.
- Reverse flow has no device binding, so an update is not provably bound to the
  presented credential ("Bound Update: No" in the registry). The draft calls this an
  open problem.
- Configuration format, key rotation, and key identifiers are all unspecified.
- Anchor-set verification — how a Client confirms the accepted Anchors are real
  rather than padding invented by the Moderator to shrink the anonymity set — is
  listed as a privacy consideration to be written.

[#1]: https://github.com/OR13/mole/issues/1
[#2]: https://github.com/OR13/mole/issues/2
[#3]: https://github.com/OR13/mole/issues/3
[#4]: https://github.com/OR13/mole/issues/4
[#5]: https://github.com/OR13/mole/issues/5
[#6]: https://github.com/OR13/mole/issues/6
[#7]: https://github.com/OR13/mole/issues/7
[#8]: https://github.com/OR13/mole/issues/8
[#9]: https://github.com/OR13/mole/issues/9
[#11]: https://github.com/OR13/mole/issues/11
[#13]: https://github.com/OR13/mole/issues/13
[#16]: https://github.com/OR13/mole/issues/16
