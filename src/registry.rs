//! The endorsement and credential type registries (Section 9 of
//! `draft-jms-mole-protocols-00`).
//!
//! The values below are the draft's *candidate* assignments. Section 9 states
//! plainly that they "are candidate values for discussion in this -00 draft and
//! are not stable assignments", so treat them as such.

use crate::error::{Error, Result};

/// A two-byte endorsement type (Section 9.1 of `draft-jms-mole-protocols-00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndorsementType(pub u16);

impl EndorsementType {
    /// `0x0000` — reserved; MUST NOT appear on the wire.
    pub const RESERVED: Self = Self(0x0000);
    /// `0x0001` — the Moderator establishes trust on its own; no Endorsement is
    /// redeemed and `endorsement_presentation` is empty.
    pub const MODERATOR_TRUST_ESTABLISHMENT: Self = Self(0x0001);
    /// `0x0002` — Issuer-Hiding Anonymous Token (Section 4.1).
    pub const IHAT: Self = Self(0x0002);
    /// `0x0003` — Longfellow (Section 4.2).
    pub const LONGFELLOW: Self = Self(0x0003);

    /// True for `0x0000`.
    #[must_use]
    pub const fn is_reserved(self) -> bool {
        self.0 == 0x0000
    }

    /// True for the `0xFF00`–`0xFFFF` range reserved for testing.
    #[must_use]
    pub const fn is_reserved_for_testing(self) -> bool {
        self.0 >= 0xFF00
    }

    /// Rejects the reserved value when crossing the wire boundary.
    pub const fn check_wire(self) -> Result<()> {
        if self.is_reserved() {
            Err(Error::ReservedTypeOnWire)
        } else {
            Ok(())
        }
    }
}

/// A two-byte credential type (Section 9.2 of `draft-jms-mole-protocols-00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialType(pub u16);

impl CredentialType {
    /// `0x0000` — reserved; MUST NOT appear on the wire.
    pub const RESERVED: Self = Self(0x0000);
    /// `0x0001` — Anonymous Credit Tokens (Section 5.1).
    pub const ACT: Self = Self(0x0001);
    /// `0x0002` — Privacy Pass with a Reverse Flow (Section 5.2).
    pub const PRIVACY_PASS_REVERSE_FLOW: Self = Self(0x0002);
    /// `0x0003` — Budget Privacy Pass (Section 5.3).
    pub const BUDGET_PRIVACY_PASS: Self = Self(0x0003);

    /// True for `0x0000`.
    #[must_use]
    pub const fn is_reserved(self) -> bool {
        self.0 == 0x0000
    }

    /// True for the `0xFF00`–`0xFFFF` range reserved for testing.
    #[must_use]
    pub const fn is_reserved_for_testing(self) -> bool {
        self.0 >= 0xFF00
    }

    /// Rejects the reserved value when crossing the wire boundary.
    pub const fn check_wire(self) -> Result<()> {
        if self.is_reserved() {
            Err(Error::ReservedTypeOnWire)
        } else {
            Ok(())
        }
    }
}

/// The sixteen credential type values reserved for greasing (Section 9.2.4 of
/// `draft-jms-mole-protocols-00`).
///
/// They follow the pattern `0x?A?A`, spread uniformly across the registry space.
/// These values MUST NOT be assigned.
pub const GREASE_CREDENTIAL_TYPES: [CredentialType; 16] = [
    CredentialType(0x0A0A),
    CredentialType(0x1A1A),
    CredentialType(0x2A2A),
    CredentialType(0x3A3A),
    CredentialType(0x4A4A),
    CredentialType(0x5A5A),
    CredentialType(0x6A6A),
    CredentialType(0x7A7A),
    CredentialType(0x8A8A),
    CredentialType(0x9A9A),
    CredentialType(0xAAAA),
    CredentialType(0xBABA),
    CredentialType(0xCACA),
    CredentialType(0xDADA),
    CredentialType(0xEAEA),
    CredentialType(0xFAFA),
];

/// Whether `ty` is one of the reserved greasing values.
///
/// # This is for Clients and tests only
///
/// Section 3.2 of `draft-jms-mole-protocols-00` is explicit: a Moderator
/// "MUST NOT special-case the reserved list", because "a Moderator that
/// enumerates greased values defeats their purpose and will still receive
/// unknown types it did not enumerate."
///
/// Moderator code must therefore never call this. The dispatch in
/// [`crate::moderator`] is written as an exhaustive match over the *known* types
/// with a single catch-all, so it is structurally unable to treat a greased value
/// differently from any other unrecognized type.
#[must_use]
pub fn is_grease(ty: CredentialType) -> bool {
    // The pattern is 0x?A?A: low nibble of each byte is 0xA.
    ty.0 & 0x0F0F == 0x0A0A
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_predicate_matches_the_registry_table() {
        for ty in GREASE_CREDENTIAL_TYPES {
            assert!(is_grease(ty), "{:#06x} should be grease", ty.0);
        }
        for ty in [
            CredentialType::ACT,
            CredentialType::PRIVACY_PASS_REVERSE_FLOW,
            CredentialType::BUDGET_PRIVACY_PASS,
            CredentialType::RESERVED,
            CredentialType(0xFF00),
        ] {
            assert!(!is_grease(ty), "{:#06x} should not be grease", ty.0);
        }
    }

    #[test]
    fn grease_table_is_the_documented_pattern() {
        // 0x?A?A across all sixteen high nibbles, in order.
        let expected: [u16; 16] = core::array::from_fn(|i| {
            let n = u16::try_from(i).unwrap();
            (n << 12) | 0x0A00 | (n << 4) | 0x000A
        });
        let actual: [u16; 16] = core::array::from_fn(|i| GREASE_CREDENTIAL_TYPES[i].0);
        assert_eq!(actual, expected);
    }

    #[test]
    fn reserved_zero_is_rejected_in_both_registries() {
        assert_eq!(
            EndorsementType::RESERVED.check_wire(),
            Err(Error::ReservedTypeOnWire)
        );
        assert_eq!(
            CredentialType::RESERVED.check_wire(),
            Err(Error::ReservedTypeOnWire)
        );
        assert!(EndorsementType::IHAT.check_wire().is_ok());
        assert!(CredentialType::ACT.check_wire().is_ok());
    }

    #[test]
    fn testing_ranges() {
        assert!(EndorsementType(0xFF00).is_reserved_for_testing());
        assert!(CredentialType(0xFFFF).is_reserved_for_testing());
        assert!(!CredentialType(0xFEFF).is_reserved_for_testing());
    }
}
