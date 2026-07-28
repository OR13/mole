//! Error type for encoding, decoding, and verification failures.

use core::fmt;

/// Result alias used throughout the crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Everything that can go wrong parsing or validating MoLE messages.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The buffer ended before the structure was complete.
    UnexpectedEof {
        /// Bytes required to continue.
        needed: usize,
        /// Bytes actually left in the buffer.
        available: usize,
    },
    /// Bytes remained after a complete structure was decoded.
    ///
    /// TLS-presentation messages are decoded from an exactly-sized buffer, so
    /// trailing data is malformed rather than ignorable.
    TrailingBytes(usize),
    /// A variable-length integer was larger than the 62-bit encodable range.
    VarintTooLarge(u64),
    /// A variable-length integer was not encoded in the minimum number of bytes.
    ///
    /// Section 3.2 of `draft-jms-mole-http-transport-00` requires minimum-size
    /// encoding, which is where it differs from Section 16 of RFC 9000.
    NonMinimalVarint {
        /// The value that was decoded.
        value: u64,
        /// The number of bytes it was encoded in.
        encoded_len: usize,
    },
    /// An `optional<T>` presence octet was neither 0 nor 1.
    ///
    /// Section 3.1 of `draft-jms-mole-http-transport-00` requires rejecting these.
    InvalidPresenceOctet(u8),
    /// A vector of fixed-size elements had a byte length that is not a whole
    /// multiple of the element size.
    RaggedVector {
        /// Byte length read from the wire.
        len: usize,
        /// Size of a single element.
        element_size: usize,
    },
    /// The reserved type value `0x0000` appeared on the wire.
    ///
    /// Section 3.1 of `draft-jms-mole-protocols-00` forbids it in both registries.
    ReservedTypeOnWire,
    /// A field the drafts require to be non-empty was empty.
    EmptyField(&'static str),
    /// A length-prefixed field exceeded the maximum its length header can express.
    FieldTooLong {
        /// Field name.
        field: &'static str,
        /// Length that was attempted.
        len: usize,
        /// Largest length the header can encode.
        max: usize,
    },
    /// An HTTP header value could not be parsed.
    MalformedHeader(&'static str),
    /// A base64url value was not decodable.
    Base64,
    /// The presentation was bound to a different challenge than the one presented.
    ChallengeMismatch,
    /// The nullifier has already been spent in this epoch.
    NullifierAlreadySpent,
    /// The endorsement names an epoch other than the current one.
    WrongEpoch,
    /// Verification of a proof, signature, or MAC failed.
    VerificationFailed,
    /// A field that must encode a group element or scalar did not.
    ///
    /// Only produced by `crypto::exp_ihat`. The drafts define no group, so this
    /// variant is about that profile's guessed encoding, not a spec requirement.
    InvalidGroupElement,
    /// A presented Endorsement names an Anchor outside the accepted set.
    ///
    /// Only produced by `crypto::exp_ihat`, where the Client must locate its own
    /// Anchor's position to build the OR proof.
    UnknownAnchorKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { needed, available } => {
                write!(f, "unexpected end of input: needed {needed} bytes, {available} available")
            }
            Self::TrailingBytes(n) => write!(f, "{n} trailing bytes after complete structure"),
            Self::VarintTooLarge(v) => write!(f, "value {v} exceeds the 62-bit varint range"),
            Self::NonMinimalVarint { value, encoded_len } => write!(
                f,
                "varint {value} encoded in {encoded_len} bytes, but minimum-size encoding is required"
            ),
            Self::InvalidPresenceOctet(b) => {
                write!(f, "optional<T> presence octet must be 0 or 1, got {b}")
            }
            Self::RaggedVector { len, element_size } => write!(
                f,
                "vector length {len} is not a multiple of element size {element_size}"
            ),
            Self::ReservedTypeOnWire => {
                f.write_str("reserved type value 0x0000 MUST NOT appear on the wire")
            }
            Self::EmptyField(name) => write!(f, "field `{name}` MUST be non-empty"),
            Self::FieldTooLong { field, len, max } => {
                write!(f, "field `{field}` length {len} exceeds maximum {max}")
            }
            Self::MalformedHeader(what) => write!(f, "malformed header: {what}"),
            Self::Base64 => f.write_str("invalid base64url"),
            Self::ChallengeMismatch => f.write_str("presentation bound to a different challenge"),
            Self::NullifierAlreadySpent => f.write_str("nullifier already spent in this epoch"),
            Self::WrongEpoch => f.write_str("endorsement is not valid in the current epoch"),
            Self::VerificationFailed => f.write_str("verification failed"),
            Self::InvalidGroupElement => f.write_str("not a valid group element or scalar"),
            Self::UnknownAnchorKey => {
                f.write_str("endorsement names an Anchor outside the accepted set")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
