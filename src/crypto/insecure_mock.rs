//! **INSECURE.** A stand-in for `[CRYPTO]`, so that the message flow can be
//! exercised end to end.
//!
//! For an implementation of the actual construction — real blinding, real issuer
//! hiding, real public verifiability, but with every unspecified parameter guessed
//! — see `crypto::exp_ihat` behind the `exp-ihat` feature. This module is the
//! cheaper fixture and remains the right one for testing the encoding and
//! state-machine layers, because it has no cryptographic cost.
//!
//! # This is not IHAT and provides no security
//!
//! It exists for exactly one reason: to let integration tests drive a complete
//! grant → redeem → issue → present → update sequence and assert that the
//! *encoding, binding, and state-machine* layers behave. It is enabled only by
//! the off-by-default `insecure-mock` feature.
//!
//! Every property that makes IHAT worth having is absent here:
//!
//! | Property IHAT requires | What this mock does |
//! |---|---|
//! | Blind signing — the Anchor never learns `nf` | The Client sends `nf` to the Anchor in cleartext |
//! | Issuer hiding via a 1-of-n OR proof | The presentation carries the Anchor's **index** in the accepted set |
//! | Public verifiability (Section 9.1.1) | The verifier must hold every Anchor's **secret key** |
//! | Unlinkability across presentations | Presentations are byte-identical for the same Endorsement |
//!
//! Consequently a Moderator using this mock learns which Anchor vouched for the
//! Client and can link that Client's presentations. Do not use it for anything.
//!
//! The one property it *does* implement faithfully is challenge binding: the
//! `challenge_digest` is covered by the MAC, so [`InsecureVerifier::verify`] fails
//! when given a different digest, as Section 4.1.3 requires of a real `Verify`.

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::binding::ChallengeDigest;
use crate::codec::{write_opaque_v, Reader};
use crate::crypto::{IhatAnchor, IhatClient, IhatVerifier, RandomSource, VerifiedEndorsement};
use crate::endorsement::Point;
use crate::error::{Error, Result};

fn derive_public_key(secret: &[u8; 32]) -> Point {
    let mut h = Sha256::new();
    h.update(b"mole/insecure-mock/pk");
    h.update(secret);
    let d: [u8; 32] = h.finalize().into();
    let mut pk = [0u8; 33];
    // Shaped like a SEC1 compressed point. It is not a curve point.
    pk[0] = 0x02;
    pk[1..].copy_from_slice(&d);
    Point(pk)
}

fn mac(secret: &[u8; 32], nullifier: &[u8], context: &[u8], digest: &ChallengeDigest) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"mole/insecure-mock/mac");
    h.update((nullifier.len() as u64).to_be_bytes());
    h.update(nullifier);
    h.update((context.len() as u64).to_be_bytes());
    h.update(context);
    h.update(digest.as_bytes());
    h.update(secret);
    h.finalize().into()
}

/// **INSECURE.** Mock Anchor. See the module docs.
#[derive(Debug, Clone)]
pub struct InsecureAnchor {
    secret: [u8; 32],
}

impl InsecureAnchor {
    /// Creates a mock Anchor from a fixed secret.
    #[must_use]
    pub const fn new(secret: [u8; 32]) -> Self {
        Self { secret }
    }

    /// Exposes the secret so [`InsecureVerifier`] can be constructed — itself a
    /// demonstration that this mock is not publicly verifiable.
    #[must_use]
    pub const fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}

/// State the mock Anchor keeps between the two grant exchanges.
#[derive(Debug, Clone)]
pub struct AnchorState {
    endorsement_context: Vec<u8>,
}

impl IhatAnchor for InsecureAnchor {
    type State = AnchorState;

    fn sign(&self, request_body: &[u8]) -> Result<(Vec<u8>, Self::State)> {
        // Exchange 1: the request body is the endorsement_context.
        let endorsement_context = request_body.to_vec();
        let mut h = Sha256::new();
        h.update(b"mole/insecure-mock/commit");
        h.update(&endorsement_context);
        h.update(self.secret);
        let commitment: [u8; 32] = h.finalize().into();
        Ok((
            commitment.to_vec(),
            AnchorState {
                endorsement_context,
            },
        ))
    }

    fn prove(&self, state: Self::State, request_body: &[u8]) -> Result<Vec<u8>> {
        // Exchange 2: the request body is `nf || challenge_digest`, both of which
        // a real Anchor would never see.
        let mut r = Reader::new(request_body);
        let nullifier = r.opaque_v_vec()?;
        let digest = ChallengeDigest(r.array::<32>()?);
        r.expect_end()?;
        Ok(mac(
            &self.secret,
            &nullifier,
            &state.endorsement_context,
            &digest,
        )
        .to_vec())
    }

    fn public_key(&self) -> Point {
        derive_public_key(&self.secret)
    }
}

/// **INSECURE.** Mock Client. See the module docs.
#[derive(Debug, Clone)]
pub struct InsecureClient<R: RandomSource> {
    rng: R,
}

impl<R: RandomSource> InsecureClient<R> {
    /// Creates a mock Client drawing nullifiers from `rng`.
    pub const fn new(rng: R) -> Self {
        Self { rng }
    }
}

/// Client state across the mock grant.
#[derive(Debug, Clone)]
pub struct ClientState {
    anchor_public_key: Point,
    endorsement_context: Vec<u8>,
    nullifier: Vec<u8>,
    /// The digest the Endorsement will be bound to.
    ///
    /// A real IHAT Endorsement is *not* bound to a challenge at grant time — the
    /// binding happens in `Present`. Binding it here is a shortcut this mock takes
    /// because it has no proof system, and it is why a mock Endorsement can only
    /// ever be redeemed against the one challenge it was granted for.
    challenge_digest: ChallengeDigest,
}

/// A finalized mock Endorsement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsecureEndorsement {
    /// The nullifier the Moderator will record.
    pub nullifier: Vec<u8>,
    /// The epoch this Endorsement was granted in.
    pub endorsement_context: Vec<u8>,
    /// The Anchor's MAC.
    pub mac: [u8; 32],
    /// Which challenge this Endorsement is bound to.
    pub challenge_digest: ChallengeDigest,
    /// The granting Anchor's key, used to locate the OR-proof branch position.
    ///
    /// A real IHAT Endorsement would not need this at presentation time; the OR
    /// proof covers the whole accepted set.
    pub anchor_public_key: Point,
}

impl<R: RandomSource> InsecureClient<R> {
    /// Runs the whole mock grant against `anchor`, then produces a redemption
    /// bound to `challenge_digest`.
    ///
    /// This is a convenience wrapper over the trait methods, matching the two
    /// exchanges of Section 4.1.2.
    pub fn grant_and_present(
        &mut self,
        anchor: &InsecureAnchor,
        endorsement_context: &[u8],
        keys: &[Point],
        challenge_digest: &ChallengeDigest,
    ) -> Result<Vec<u8>> {
        let pk = anchor.public_key();

        // Exchange 1.
        let (req1, mut state) = self.prepare(&pk, endorsement_context)?;
        state.challenge_digest = *challenge_digest;
        let (resp1, anchor_state) = anchor.sign(&req1)?;

        // Exchange 2.
        let (req2, state) = self.request_proof(state, &resp1)?;
        let resp2 = anchor.prove(anchor_state, &req2)?;

        let endorsement = self.finalize(state, &resp2)?;
        self.present(&endorsement, keys, challenge_digest)
    }
}

impl<R: RandomSource> IhatClient for InsecureClient<R> {
    type State = ClientState;
    type Endorsement = InsecureEndorsement;

    fn prepare(
        &mut self,
        anchor_public_key: &Point,
        endorsement_context: &[u8],
    ) -> Result<(Vec<u8>, Self::State)> {
        let mut nullifier = alloc::vec![0u8; 32];
        self.rng.fill_bytes(&mut nullifier);
        Ok((
            endorsement_context.to_vec(),
            ClientState {
                anchor_public_key: *anchor_public_key,
                endorsement_context: endorsement_context.to_vec(),
                nullifier,
                challenge_digest: ChallengeDigest([0u8; 32]),
            },
        ))
    }

    fn request_proof(
        &mut self,
        state: Self::State,
        _response_body: &[u8],
    ) -> Result<(Vec<u8>, Self::State)> {
        // Here is the blindness failure: `nf` goes to the Anchor in cleartext.
        let mut body = Vec::new();
        write_opaque_v(&state.nullifier, &mut body);
        body.extend_from_slice(state.challenge_digest.as_bytes());
        Ok((body, state))
    }

    fn finalize(&mut self, state: Self::State, response_body: &[u8]) -> Result<Self::Endorsement> {
        let mac_bytes: [u8; 32] = response_body
            .try_into()
            .map_err(|_| Error::VerificationFailed)?;
        Ok(InsecureEndorsement {
            nullifier: state.nullifier,
            endorsement_context: state.endorsement_context,
            mac: mac_bytes,
            challenge_digest: state.challenge_digest,
            anchor_public_key: state.anchor_public_key,
        })
    }

    fn present(
        &mut self,
        endorsement: &Self::Endorsement,
        keys: &[Point],
        challenge_digest: &ChallengeDigest,
    ) -> Result<Vec<u8>> {
        if *challenge_digest != endorsement.challenge_digest {
            return Err(Error::ChallengeMismatch);
        }
        // Here is the issuer-hiding failure: the Client writes the *position* of
        // its own Anchor in the accepted set, where real IHAT would write a
        // 1-of-n OR proof that reveals nothing about which branch is real.
        let branch = keys
            .iter()
            .position(|k| *k == endorsement.anchor_public_key)
            .ok_or(Error::VerificationFailed)?;
        let branch = u16::try_from(branch).map_err(|_| Error::VerificationFailed)?;

        let mut out = Vec::new();
        out.extend_from_slice(&branch.to_be_bytes());
        write_opaque_v(&endorsement.nullifier, &mut out);
        write_opaque_v(&endorsement.endorsement_context, &mut out);
        out.extend_from_slice(&endorsement.mac);
        out.extend_from_slice(challenge_digest.as_bytes());
        Ok(out)
    }
}

/// **INSECURE.** Mock verifier. Requires every Anchor's secret key, which is
/// itself proof that this is not the publicly verifiable scheme IHAT specifies.
#[derive(Debug, Clone, Default)]
pub struct InsecureVerifier {
    anchor_secrets: Vec<[u8; 32]>,
}

impl InsecureVerifier {
    /// Builds a verifier that accepts endorsements from any of `secrets`.
    #[must_use]
    pub fn new(secrets: Vec<[u8; 32]>) -> Self {
        Self {
            anchor_secrets: secrets,
        }
    }

    /// The public keys corresponding to the configured secrets, in order.
    ///
    /// This is the accepted Anchor set a Moderator would publish, and the order is
    /// normative (Section 4.1.3).
    #[must_use]
    pub fn accepted_keys(&self) -> Vec<Point> {
        self.anchor_secrets.iter().map(derive_public_key).collect()
    }
}

impl IhatVerifier for InsecureVerifier {
    fn verify(
        &self,
        presentation: &[u8],
        keys: &[Point],
        challenge_digest: &ChallengeDigest,
    ) -> Result<VerifiedEndorsement> {
        let mut r = Reader::new(presentation);
        let _branch = r.u16()?;
        let nullifier = r.opaque_v_vec()?;
        let endorsement_context = r.opaque_v_vec()?;
        let claimed_mac = r.array::<32>()?;
        let bound_digest = ChallengeDigest(r.array::<32>()?);
        r.expect_end()?;

        // Challenge binding, which the mock DOES implement: a presentation bound
        // to another challenge must not verify.
        if bound_digest != *challenge_digest {
            return Err(Error::ChallengeMismatch);
        }

        // Try every accepted Anchor whose key is in `keys`. A real verifier checks
        // one OR proof instead.
        let accepted = self.accepted_keys();
        for (secret, pk) in self.anchor_secrets.iter().zip(accepted.iter()) {
            if !keys.contains(pk) {
                continue;
            }
            let expected = mac(secret, &nullifier, &endorsement_context, challenge_digest);
            if constant_time_eq(&expected, &claimed_mac) {
                return Ok(VerifiedEndorsement {
                    nullifier,
                    endorsement_context,
                });
            }
        }
        Err(Error::VerificationFailed)
    }
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::DeterministicRng;

    #[test]
    fn mock_round_trip_verifies() {
        let anchor = InsecureAnchor::new([1u8; 32]);
        let verifier = InsecureVerifier::new(alloc::vec![[1u8; 32]]);
        let keys = verifier.accepted_keys();
        let digest = ChallengeDigest::new(b"challenge");

        let mut client = InsecureClient::new(DeterministicRng::new(42));
        let presentation = client
            .grant_and_present(&anchor, b"epoch-1", &keys, &digest)
            .unwrap();

        let endorsement = verifier.verify(&presentation, &keys, &digest).unwrap();
        assert_eq!(endorsement.endorsement_context, b"epoch-1".to_vec());
        assert_eq!(endorsement.nullifier.len(), 32);
    }

    #[test]
    fn mock_rejects_a_different_challenge_digest() {
        let anchor = InsecureAnchor::new([2u8; 32]);
        let verifier = InsecureVerifier::new(alloc::vec![[2u8; 32]]);
        let keys = verifier.accepted_keys();

        let mut client = InsecureClient::new(DeterministicRng::new(7));
        let presentation = client
            .grant_and_present(&anchor, b"epoch-1", &keys, &ChallengeDigest::new(b"first"))
            .unwrap();

        assert_eq!(
            verifier
                .verify(&presentation, &keys, &ChallengeDigest::new(b"second"))
                .err(),
            Some(Error::ChallengeMismatch)
        );
    }

    #[test]
    fn mock_rejects_an_anchor_outside_the_accepted_set() {
        let anchor = InsecureAnchor::new([3u8; 32]);
        // The verifier knows a different Anchor.
        let verifier = InsecureVerifier::new(alloc::vec![[4u8; 32]]);
        let digest = ChallengeDigest::new(b"c");
        let keys = alloc::vec![anchor.public_key()];

        let mut client = InsecureClient::new(DeterministicRng::new(9));
        let presentation = client
            .grant_and_present(&anchor, b"epoch-1", &keys, &digest)
            .unwrap();

        assert_eq!(
            verifier.verify(&presentation, &keys, &digest).err(),
            Some(Error::VerificationFailed)
        );
    }
}
