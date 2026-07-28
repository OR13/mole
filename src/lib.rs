//! # MoLE — Moderation of unLinkable Endorsements
//!
//! A Rust implementation of the parts of MoLE that are actually specified:
//! the TLS-presentation wire format, the `Mole` HTTP authentication scheme,
//! challenge binding, the type registries and greasing rules, and the
//! Moderator-side epoch/nullifier state machine.
//!
//! Tracked drafts, all revision `-00`, published 6 July 2026:
//!
//! | Draft | What this crate takes from it |
//! |---|---|
//! | [`draft-jms-mole-architecture-00`](https://datatracker.ietf.org/doc/draft-jms-mole-architecture/) | Roles and terminology |
//! | [`draft-jms-mole-protocols-00`](https://datatracker.ietf.org/doc/draft-jms-mole-protocols/) | Message structures, registries, greasing, challenge binding |
//! | [`draft-jms-mole-http-transport-00`](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/) | `optional<T>`, `<V>`, header carriage |
//!
//! ## The three roles
//!
//! * **Client** — holds Endorsements and Credentials.
//! * **Anchor** — already has a trust relationship with the Client and vouches
//!   for it by granting an Endorsement.
//! * **Moderator** — performs access control. It bootstraps trust from an
//!   Endorsement without learning *which* Anchor granted it, issues a Credential
//!   in exchange, and then adjusts that Credential over time without being able
//!   to link presentations.
//!
//! ## What is NOT implemented, and why
//!
//! **No cryptography in the default build.** This is the load-bearing caveat.
//! Section 4.1 of the protocols draft specifies IHAT's message structures and then
//! defers every cryptographic operation to a `[CRYPTO]` document:
//!
//! > The cryptographic operations, and the contents of every message body, are
//! > defined in \[CRYPTO\]. Until that document is complete, bodies in this
//! > section are opaque byte strings produced and consumed by the functions named
//! > below.
//!
//! `[CRYPTO]` has since been written — `draft-authors-mole-crypto.md` landed in the
//! upstream repository on 15 July 2026 — but it is not on the IETF Datatracker and
//! is not yet an interoperable specification: it names no group directly, supplies
//! no domain separation tag, and publishes no test vectors. Open upstream PR #39
//! adds message structures and an OR-proof construction, but leaves the group to a
//! forward reference the architecture draft does not satisfy, and types `m` and
//! omits `challenge_digest` in ways that contradict protocols Section 4.1.3.
//!
//! The other schemes are likewise external: Longfellow needs
//! `draft-google-cfrg-libzk` plus an out-of-band circuit, ACT needs
//! `draft-schlesinger-cfrg-act`, and the Privacy Pass credential types need
//! RFC 9578 issuance. So the cryptographic surface here is the trait boundary in
//! [`crypto`], and the default build invents no scheme to fill it.
//!
//! Two off-by-default features do fill it, neither deployable:
//!
//! * `insecure-mock` — [`crypto::insecure_mock`] fakes the *interface* so the
//!   encoding and state-machine layers can be driven end to end. Deliberately and
//!   thoroughly insecure; read its module documentation before touching it.
//! * `exp-ihat` — `crypto::exp_ihat` implements the *construction* over P-256,
//!   aligned byte-for-byte with `ihat-rs`, the reference implementation published in
//!   the MoLE org by a draft author, and cross-verified against it in both
//!   directions. The security properties are real and it interoperates — but
//!   `ihat-rs` is explicit that it has not been audited. See `EXP-IHAT-PROFILE.md`.
//!
//! ## Example: a Moderator challenge, and a Client answering it
//!
//! ```
//! use mole::codec::Message;
//! use mole::binding::ChallengeDigest;
//! use mole::credential::{budget, CredentialRequest};
//! use mole::http::{parse_www_authenticate, Authorization, MoleChallenge};
//! use mole::registry::{CredentialType, EndorsementType};
//! use mole::transport::CredentialChallenge;
//!
//! # fn main() -> Result<(), mole::Error> {
//! // The Moderator offers Budget Privacy Pass, charging one unit.
//! let inner = budget::Challenge { amount: 1 }.to_wire()?;
//! let challenge = CredentialChallenge {
//!     credential_type: CredentialType::BUDGET_PRIVACY_PASS,
//!     challenge: inner,
//! }
//! .to_wire()?;
//! let header = MoleChallenge::new(&challenge, Some("moderator")).to_header_value();
//!
//! // The Client parses it, and binds to the DECODED octets — never the ASCII.
//! let parsed = parse_www_authenticate(&header);
//! let octets = parsed[0].challenge_octets()?;
//! let digest = ChallengeDigest::new(&octets);
//! assert_eq!(digest, ChallengeDigest::new(&challenge));
//!
//! // It answers with a Redeem & Issue request.
//! let request = CredentialRequest {
//!     endorsement_type: EndorsementType::IHAT,
//!     endorsement_presentation: vec![/* opaque, from [CRYPTO] */ 0xAB],
//!     credential_type: CredentialType::BUDGET_PRIVACY_PASS,
//!     issuance_request: vec![/* BatchTokenRequest */],
//! };
//! let auth = Authorization::CredentialRequest(request.to_wire()?);
//! assert!(auth.to_header_value().starts_with("Mole credential-request="));
//! # Ok(())
//! # }
//! ```
//!
//! ## Stability
//!
//! The drafts are `-00` and say so loudly — "the protocols below reflect our
//! current understanding of how MoLE may work, and showcase agility. They are not
//! final. Some may be removed, others added." Registry values are candidates, not
//! assignments. Expect this crate to change shape with the drafts.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod binding;
pub mod client;
pub mod codec;
pub mod credential;
pub mod crypto;
pub mod endorsement;
pub mod error;
pub mod http;
pub mod moderator;
pub mod registry;
pub mod transport;

pub use error::{Error, Result};
