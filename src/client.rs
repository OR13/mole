//! Client-side policy: challenge selection and greasing (Section 3.2 of
//! `draft-jms-mole-protocols-00`).

use alloc::vec::Vec;

use crate::codec::Message;
use crate::crypto::RandomSource;
use crate::error::Result;
use crate::http::MoleChallenge;
use crate::registry::{CredentialType, GREASE_CREDENTIAL_TYPES};
use crate::transport::{CredentialChallenge, CredentialPresentation};

/// How often a Client takes each greasing action.
///
/// The draft says "with some non-trivial probability" without fixing a value.
/// These defaults are this crate's choice, not a specification requirement.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GreasePolicy {
    /// Probability of sending a greased presentation instead of a real one.
    pub greased_presentation: f32,
    /// Probability of declining to answer a challenge when no credential is
    /// required.
    pub skip_optional_challenge: f32,
}

impl Default for GreasePolicy {
    fn default() -> Self {
        Self {
            greased_presentation: 0.05,
            skip_optional_challenge: 0.05,
        }
    }
}

impl GreasePolicy {
    /// Greasing disabled. Useful in tests that need deterministic behaviour, but
    /// note that a Client which never greases contributes to the ossification the
    /// mechanism exists to prevent.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            greased_presentation: 0.0,
            skip_optional_challenge: 0.0,
        }
    }
}

/// Draws a uniform `f32` in `[0, 1)` from `rng`.
// The value is masked to 24 bits before the cast, which is exactly f32's mantissa
// width, so the conversion is lossless.
#[allow(clippy::cast_precision_loss)]
fn uniform(rng: &mut impl RandomSource) -> f32 {
    let mut b = [0u8; 4];
    rng.fill_bytes(&mut b);
    let v = u32::from_be_bytes(b) >> 8;
    v as f32 / 16_777_216.0
}

/// Builds a greased presentation: a reserved `0x?A?A` credential type with a
/// random body.
///
/// "Clients SHOULD send presentations whose `credential_type` is a random value
/// from the reserved greased values, with some non-trivial probability. The body
/// of a greased presentation is random bytes."
pub fn grease_presentation(rng: &mut impl RandomSource, body_len: usize) -> CredentialPresentation {
    let mut idx = [0u8; 1];
    rng.fill_bytes(&mut idx);
    let credential_type =
        GREASE_CREDENTIAL_TYPES[usize::from(idx[0]) % GREASE_CREDENTIAL_TYPES.len()];

    let mut body = alloc::vec![0u8; body_len];
    rng.fill_bytes(&mut body);

    CredentialPresentation {
        credential_type,
        presentation_and_update: body,
    }
}

/// Decides whether this presentation should be greased, and builds it either way.
///
/// Returns `None` when the policy says to decline the challenge entirely, which
/// is only permitted when a credential is not required.
pub fn choose_presentation(
    rng: &mut impl RandomSource,
    policy: GreasePolicy,
    credential_required: bool,
    real: impl FnOnce() -> CredentialPresentation,
) -> Option<CredentialPresentation> {
    if !credential_required && uniform(rng) < policy.skip_optional_challenge {
        // "when a credential is not required, Clients SHOULD randomly choose not
        // to answer a challenge with some non-trivial probability."
        return None;
    }
    if uniform(rng) < policy.greased_presentation {
        return Some(grease_presentation(rng, 32));
    }
    Some(real())
}

/// Picks the first challenge whose credential type the Client supports.
///
/// "A challenge names a single endorsement or credential type. To offer a choice,
/// a server sends multiple Mole challenges; the Client picks one it supports and
/// MUST ignore challenges whose type it does not recognize."
///
/// Challenges that fail to parse are skipped rather than fatal, for the same
/// reason.
#[must_use]
pub fn select_credential_challenge(
    challenges: &[MoleChallenge],
    supported: &[CredentialType],
) -> Option<(usize, CredentialChallenge, Vec<u8>)> {
    for (i, c) in challenges.iter().enumerate() {
        let Ok(octets) = c.challenge_octets() else {
            continue;
        };
        let Ok(parsed) = CredentialChallenge::from_wire(&octets) else {
            continue;
        };
        if supported.contains(&parsed.credential_type) {
            return Some((i, parsed, octets));
        }
    }
    None
}

/// A deterministic [`RandomSource`] for tests and reproducible vectors.
///
/// Not random. Never use outside tests.
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    /// Seeds the generator.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }
}

impl RandomSource for DeterministicRng {
    // Keeping one byte out of each 64-bit SplitMix64 output is the intent, so the
    // narrowing cast is deliberate.
    #[allow(clippy::cast_possible_truncation)]
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            // SplitMix64.
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *byte = ((z ^ (z >> 31)) >> 24) as u8;
        }
    }
}

/// Convenience: does this challenge list contain a type we can answer?
#[must_use]
pub fn can_answer(challenges: &[MoleChallenge], supported: &[CredentialType]) -> bool {
    select_credential_challenge(challenges, supported).is_some()
}

/// Builds the `WWW-Authenticate` challenge list a Moderator would send for a set
/// of credential types, in order.
///
/// # Errors
/// Propagates encoding failures from the challenge structures.
pub fn build_challenges(
    entries: &[(CredentialType, Vec<u8>)],
    realm: Option<&str>,
) -> Result<Vec<MoleChallenge>> {
    let mut out = Vec::with_capacity(entries.len());
    for (ty, challenge) in entries {
        let wire = CredentialChallenge {
            credential_type: *ty,
            challenge: challenge.clone(),
        }
        .to_wire()?;
        out.push(MoleChallenge::new(&wire, realm));
    }
    Ok(out)
}

#[cfg(test)]
// The rate assertions divide small counts to check a probability; f32 precision is
// irrelevant at these magnitudes.
#[allow(clippy::cast_precision_loss)]
mod tests {
    use super::*;
    use crate::registry::is_grease;
    use alloc::vec;

    #[test]
    fn greased_presentation_uses_a_reserved_value_and_random_body() {
        let mut rng = DeterministicRng::new(7);
        for _ in 0..64 {
            let p = grease_presentation(&mut rng, 32);
            assert!(is_grease(p.credential_type), "{:#06x}", p.credential_type.0);
            assert_eq!(p.presentation_and_update.len(), 32);
            // A greased presentation is a well-formed CredentialPresentation.
            assert!(p.to_wire().is_ok());
        }
    }

    #[test]
    fn grease_selection_covers_the_whole_reserved_set() {
        let mut rng = DeterministicRng::new(1);
        let mut seen = alloc::collections::BTreeSet::new();
        for _ in 0..4096 {
            seen.insert(grease_presentation(&mut rng, 1).credential_type.0);
        }
        assert_eq!(seen.len(), GREASE_CREDENTIAL_TYPES.len());
    }

    #[test]
    fn client_selects_a_supported_challenge_and_ignores_the_rest() {
        let entries = vec![
            (CredentialType::ACT, vec![]),
            (
                CredentialType::BUDGET_PRIVACY_PASS,
                0u64.to_be_bytes().to_vec(),
            ),
        ];
        let challenges = build_challenges(&entries, Some("moderator")).unwrap();

        // A Client that only does Budget Privacy Pass skips the ACT challenge.
        let picked =
            select_credential_challenge(&challenges, &[CredentialType::BUDGET_PRIVACY_PASS])
                .unwrap();
        assert_eq!(picked.0, 1);
        assert_eq!(
            picked.1.credential_type,
            CredentialType::BUDGET_PRIVACY_PASS
        );

        // A Client that supports neither answers nothing.
        assert!(!can_answer(
            &challenges,
            &[CredentialType::PRIVACY_PASS_REVERSE_FLOW]
        ));
    }

    #[test]
    fn unparseable_challenges_are_skipped_not_fatal() {
        let mut challenges = vec![MoleChallenge::new(&[0xFF], None)]; // truncated
        challenges.extend(build_challenges(&[(CredentialType::ACT, vec![])], None).unwrap());
        let picked = select_credential_challenge(&challenges, &[CredentialType::ACT]).unwrap();
        assert_eq!(picked.0, 1);
    }

    #[test]
    fn disabled_policy_always_sends_the_real_presentation() {
        let mut rng = DeterministicRng::new(3);
        let real = CredentialPresentation {
            credential_type: CredentialType::ACT,
            presentation_and_update: vec![1],
        };
        for _ in 0..100 {
            let got =
                choose_presentation(&mut rng, GreasePolicy::disabled(), true, || real.clone())
                    .unwrap();
            assert_eq!(got, real);
        }
    }

    #[test]
    fn grease_policy_fires_at_roughly_the_configured_rate() {
        let mut rng = DeterministicRng::new(11);
        let policy = GreasePolicy {
            greased_presentation: 0.25,
            skip_optional_challenge: 0.0,
        };
        let real = CredentialPresentation {
            credential_type: CredentialType::ACT,
            presentation_and_update: vec![1],
        };
        let n = 4000;
        let greased = (0..n)
            .filter_map(|_| choose_presentation(&mut rng, policy, true, || real.clone()))
            .filter(|p| is_grease(p.credential_type))
            .count();
        let rate = greased as f32 / n as f32;
        assert!((0.20..0.30).contains(&rate), "greased rate was {rate}");
    }

    #[test]
    fn optional_challenges_are_sometimes_declined() {
        let mut rng = DeterministicRng::new(5);
        let policy = GreasePolicy {
            greased_presentation: 0.0,
            skip_optional_challenge: 0.5,
        };
        let real = CredentialPresentation {
            credential_type: CredentialType::ACT,
            presentation_and_update: vec![1],
        };
        let n = 2000;
        let declined = (0..n)
            .filter(|_| choose_presentation(&mut rng, policy, false, || real.clone()).is_none())
            .count();
        let rate = declined as f32 / n as f32;
        assert!((0.45..0.55).contains(&rate), "declined rate was {rate}");

        // When a credential IS required, the Client never declines.
        for _ in 0..200 {
            assert!(choose_presentation(&mut rng, policy, true, || real.clone()).is_some());
        }
    }
}
