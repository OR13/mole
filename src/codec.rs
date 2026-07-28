//! TLS presentation language codec, with the two MoLE extensions.
//!
//! Messages are described in the TLS presentation language (Section 3 of
//! RFC 8446). `draft-jms-mole-http-transport-00` adds two features on top of the
//! base syntax:
//!
//! * `optional<T>` (Section 3.1) — a presence octet followed by the value.
//! * `<V>` (Section 3.2) — a vector whose length header is a variable-length
//!   integer, using the encoding of Section 16 of RFC 9000 **but requiring
//!   minimum-size encoding**.
//!
//! All integers are network byte order.

use alloc::vec::Vec;

use crate::error::{Error, Result};

/// Largest value the `<V>` length encoding can express (2^62 - 1).
pub const VARINT_MAX: u64 = (1 << 62) - 1;

/// Number of bytes the minimum-size encoding of `value` occupies.
///
/// # Errors
/// Returns [`Error::VarintTooLarge`] if `value` exceeds [`VARINT_MAX`].
pub fn varint_len(value: u64) -> Result<usize> {
    match value {
        0..=0x3F => Ok(1),
        0x40..=0x3FFF => Ok(2),
        0x4000..=0x3FFF_FFFF => Ok(4),
        _ if value <= VARINT_MAX => Ok(8),
        _ => Err(Error::VarintTooLarge(value)),
    }
}

/// Appends the minimum-size encoding of `value` to `out`.
///
/// # Errors
/// Returns [`Error::VarintTooLarge`] if `value` exceeds [`VARINT_MAX`].
// Each narrowing cast below is guarded by the `varint_len` arm that selected it:
// arm 1 implies value <= 0x3F, arm 2 implies value <= 0x3FFF, arm 4 implies
// value <= 0x3FFF_FFFF. No truncation is reachable.
#[allow(clippy::cast_possible_truncation)]
pub fn encode_varint(value: u64, out: &mut Vec<u8>) -> Result<()> {
    match varint_len(value)? {
        1 => out.push(value as u8),
        2 => out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes()),
    }
    Ok(())
}

/// Appends a `<V>`-prefixed byte string.
///
/// # Panics
/// Panics only if `bytes` is longer than [`VARINT_MAX`], which is unreachable for
/// any allocation a real process can hold.
pub fn write_opaque_v(bytes: &[u8], out: &mut Vec<u8>) {
    encode_varint(bytes.len() as u64, out).expect("length within varint range");
    out.extend_from_slice(bytes);
}

/// A cursor over a message being decoded.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Wraps a buffer.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not yet consumed.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// True when every byte has been consumed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Returns the unconsumed remainder without advancing.
    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    /// Consumes and returns the unconsumed remainder.
    pub fn take_rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }

    /// Asserts the buffer is fully consumed.
    ///
    /// # Errors
    /// Returns [`Error::TrailingBytes`] when bytes remain.
    pub fn expect_end(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingBytes(self.remaining()))
        }
    }

    /// Consumes exactly `n` bytes.
    ///
    /// # Errors
    /// Returns [`Error::UnexpectedEof`] if fewer than `n` bytes remain.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(Error::UnexpectedEof {
                needed: n,
                available: self.remaining(),
            });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// Reads a `uint8`.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// Reads a `uint16`.
    pub fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Reads a `uint64`.
    pub fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    /// Reads a fixed-size `opaque x[N]`.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(b);
        Ok(a)
    }

    /// Reads a variable-length integer, rejecting non-minimal encodings.
    ///
    /// # Errors
    /// Returns [`Error::NonMinimalVarint`] when the value would fit in a shorter
    /// encoding. Section 3.2 of `draft-jms-mole-http-transport-00` requires the
    /// minimum-size form, unlike RFC 9000.
    pub fn varint(&mut self) -> Result<u64> {
        let first = self.u8()?;
        let encoded_len = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3F);
        for &b in self.take(encoded_len - 1)? {
            value = (value << 8) | u64::from(b);
        }
        if varint_len(value)? != encoded_len {
            return Err(Error::NonMinimalVarint { value, encoded_len });
        }
        Ok(value)
    }

    /// Reads an `opaque x<V>`.
    pub fn opaque_v(&mut self) -> Result<&'a [u8]> {
        let len = self.varint()?;
        let len = usize::try_from(len).map_err(|_| Error::VarintTooLarge(len))?;
        self.take(len)
    }

    /// Reads an `opaque x<V>` as an owned vector.
    pub fn opaque_v_vec(&mut self) -> Result<Vec<u8>> {
        Ok(self.opaque_v()?.to_vec())
    }

    /// Reads a classic TLS `opaque x<1..2^16-1>` (two-byte length header).
    ///
    /// # Errors
    /// Returns [`Error::EmptyField`] when the length is zero, since the lower
    /// bound of the vector is 1.
    pub fn opaque_u16_nonempty(&mut self, field: &'static str) -> Result<&'a [u8]> {
        let len = usize::from(self.u16()?);
        if len == 0 {
            return Err(Error::EmptyField(field));
        }
        self.take(len)
    }

    /// Reads a `<V>` vector of fixed-size elements, returning them as chunks.
    ///
    /// The length header counts **bytes**, per the TLS convention, so the byte
    /// length must be a whole multiple of `N`.
    pub fn vector_of<const N: usize>(&mut self) -> Result<Vec<[u8; N]>> {
        let bytes = self.opaque_v()?;
        if bytes.len() % N != 0 {
            return Err(Error::RaggedVector {
                len: bytes.len(),
                element_size: N,
            });
        }
        Ok(bytes
            .chunks_exact(N)
            .map(|c| {
                let mut a = [0u8; N];
                a.copy_from_slice(c);
                a
            })
            .collect())
    }
}

/// A structure that can be serialized to its TLS-presentation octets.
pub trait Encode {
    /// Appends this structure's encoding to `out`.
    fn encode(&self, out: &mut Vec<u8>);
}

/// A structure that can be parsed from TLS-presentation octets.
pub trait Decode: Sized {
    /// Reads one instance from `r`, consuming exactly its own bytes.
    fn decode(r: &mut Reader<'_>) -> Result<Self>;
}

/// A complete protocol message, carried as a self-delimiting byte string.
///
/// [`Message::from_wire`] rejects trailing bytes, so a message must account for
/// every octet it is given.
pub trait Message: Encode + Decode {
    /// Wire-level constraints the drafts impose beyond the grammar, such as
    /// "type `0x0000` MUST NOT appear on the wire".
    ///
    /// The default is no additional constraints.
    fn validate(&self) -> Result<()> {
        Ok(())
    }

    /// Validates, then encodes.
    fn to_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::new();
        self.encode(&mut out);
        Ok(out)
    }

    /// Decodes from an exactly-sized buffer, then validates.
    fn from_wire(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let msg = Self::decode(&mut r)?;
        r.expect_end()?;
        msg.validate()?;
        Ok(msg)
    }
}

/// Encodes an `optional<T>`: presence octet, then the value when present.
pub fn encode_optional<T: Encode>(value: Option<&T>, out: &mut Vec<u8>) {
    match value {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            v.encode(out);
        }
    }
}

/// Decodes an `optional<T>`.
///
/// # Errors
/// Returns [`Error::InvalidPresenceOctet`] for any presence octet other than
/// 0 or 1, as Section 3.1 of `draft-jms-mole-http-transport-00` requires.
pub fn decode_optional<T: Decode>(r: &mut Reader<'_>) -> Result<Option<T>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(T::decode(r)?)),
        other => Err(Error::InvalidPresenceOctet(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn varint_round_trips_at_class_boundaries() {
        for v in [
            0u64,
            63,
            64,
            16_383,
            16_384,
            0x3FFF_FFFF,
            0x4000_0000,
            VARINT_MAX,
        ] {
            let mut out = Vec::new();
            encode_varint(v, &mut out).unwrap();
            assert_eq!(out.len(), varint_len(v).unwrap(), "value {v}");
            let mut r = Reader::new(&out);
            assert_eq!(r.varint().unwrap(), v);
            assert!(r.is_empty());
        }
    }

    #[test]
    fn varint_uses_minimum_size() {
        let mut out = Vec::new();
        encode_varint(63, &mut out).unwrap();
        assert_eq!(out, vec![0x3F]);
        out.clear();
        encode_varint(64, &mut out).unwrap();
        assert_eq!(out, vec![0x40, 0x40]);
    }

    #[test]
    fn non_minimal_varint_is_rejected() {
        // 0 encoded in two bytes: legal in RFC 9000, malformed here.
        let mut r = Reader::new(&[0x40, 0x00]);
        assert_eq!(
            r.varint(),
            Err(Error::NonMinimalVarint {
                value: 0,
                encoded_len: 2
            })
        );
        // 1 encoded in four and eight bytes.
        assert!(matches!(
            Reader::new(&[0x80, 0, 0, 1]).varint(),
            Err(Error::NonMinimalVarint {
                value: 1,
                encoded_len: 4
            })
        ));
        assert!(matches!(
            Reader::new(&[0xC0, 0, 0, 0, 0, 0, 0, 1]).varint(),
            Err(Error::NonMinimalVarint {
                value: 1,
                encoded_len: 8
            })
        ));
    }

    #[test]
    fn varint_too_large_is_rejected() {
        assert_eq!(
            encode_varint(VARINT_MAX + 1, &mut Vec::new()),
            Err(Error::VarintTooLarge(VARINT_MAX + 1))
        );
    }

    #[test]
    fn optional_rejects_bad_presence_octet() {
        struct Unit;
        impl Decode for Unit {
            fn decode(_: &mut Reader<'_>) -> Result<Self> {
                Ok(Self)
            }
        }
        let mut r = Reader::new(&[2]);
        assert_eq!(
            decode_optional::<Unit>(&mut r).err(),
            Some(Error::InvalidPresenceOctet(2))
        );
    }

    #[test]
    fn ragged_fixed_size_vector_is_rejected() {
        // Length header says 5 bytes, elements are 33 bytes.
        let mut buf = vec![0x05];
        buf.extend_from_slice(&[0u8; 5]);
        let mut r = Reader::new(&buf);
        assert_eq!(
            r.vector_of::<33>().err(),
            Some(Error::RaggedVector {
                len: 5,
                element_size: 33
            })
        );
    }

    #[test]
    fn opaque_u16_rejects_zero_length() {
        let mut r = Reader::new(&[0x00, 0x00]);
        assert_eq!(
            r.opaque_u16_nonempty("moderator_uri").err(),
            Some(Error::EmptyField("moderator_uri"))
        );
    }
}
