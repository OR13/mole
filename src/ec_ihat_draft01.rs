//! EC-IHAT P256-SHA256 grant framing from [MOLE Protocols -01, §4.4.2].
//!
//! These types check lengths and counts, not cryptographic encodings. The
//! separate `ec-ihat/` package uses the current upstream primitive and handles
//! the grant transitions. The draft-00 code does not use these types.
//!
//! [MOLE Protocols -01, §4.4.2]: https://www.ietf.org/archive/id/draft-jms-mole-protocols-01.html#section-4.4.2

use alloc::vec::Vec;

use crate::codec::{write_opaque_v, Reader};
use crate::{Error, Result};

/// The grant session identifier.
pub type SessionId = [u8; 32];
/// Encoded P256-SHA256 `CommitMessage` size.
pub const COMMITMENT_LEN: usize = 66;
/// Encoded P256-SHA256 `ChallengeMessage` size.
pub const CHALLENGE_LEN: usize = 32;
/// Encoded P256-SHA256 `ResponseMessage` size.
pub const RESPONSE_LEN: usize = 96;

/// The requested number of endorsements (at least one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantRequest(core::num::NonZeroU16);

impl GrantRequest {
    /// Constructs a request, rejecting a zero count.
    pub fn new(count: u16) -> Result<Self> {
        core::num::NonZeroU16::new(count)
            .map(Self)
            .ok_or(Error::EmptyField("grant count"))
    }

    /// Returns the requested count.
    #[must_use]
    pub const fn count(self) -> u16 {
        self.0.get()
    }

    /// Reads an exact two-byte grant request.
    pub fn from_wire(input: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(input);
        let count = reader.u16()?;
        reader.expect_end()?;
        Self::new(count)
    }

    /// Encodes the requested count in network byte order.
    #[must_use]
    pub const fn to_wire(self) -> [u8; 2] {
        self.count().to_be_bytes()
    }
}

/// First response: one fresh session identifier and an ordered commitment batch.
#[derive(Debug, PartialEq, Eq)]
pub struct GrantCommitments {
    /// Opaque identifier supplied by the Anchor.
    pub session_id: SessionId,
    /// One or more P256-SHA256 commitments.
    pub messages: Vec<[u8; COMMITMENT_LEN]>,
}

impl GrantCommitments {
    /// Parses one complete grant commitment body.
    pub fn from_wire(input: &[u8]) -> Result<Self> {
        let (session_id, messages) = parse_session_batch(input)?;
        Ok(Self {
            session_id,
            messages,
        })
    }

    /// Encodes one complete grant commitment body.
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        render_session_batch(&self.session_id, &self.messages)
    }
}

/// Second request: the same session identifier and ordered issuance challenges.
#[derive(Debug, PartialEq, Eq)]
pub struct GrantChallenges {
    /// Identifier from the first response.
    pub session_id: SessionId,
    /// Exactly one challenge per commitment.
    pub messages: Vec<[u8; CHALLENGE_LEN]>,
}

impl GrantChallenges {
    /// Parses one complete grant challenge body.
    pub fn from_wire(input: &[u8]) -> Result<Self> {
        let (session_id, messages) = parse_session_batch(input)?;
        Ok(Self {
            session_id,
            messages,
        })
    }

    /// Encodes one complete grant challenge body.
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        render_session_batch(&self.session_id, &self.messages)
    }
}

/// Second response: an ordered response batch, without a session identifier.
#[derive(Debug, PartialEq, Eq)]
pub struct GrantResponses {
    /// Exactly one response per issuance challenge.
    pub messages: Vec<[u8; RESPONSE_LEN]>,
}

impl GrantResponses {
    /// Parses one complete grant response body.
    pub fn from_wire(input: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(input);
        let messages = parse_batch(&mut reader)?;
        reader.expect_end()?;
        Ok(Self { messages })
    }

    /// Encodes one complete grant response body.
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        render_batch(&self.messages, &mut out)?;
        Ok(out)
    }
}

fn parse_session_batch<const N: usize>(input: &[u8]) -> Result<(SessionId, Vec<[u8; N]>)> {
    let mut reader = Reader::new(input);
    let session_id = reader.array()?;
    let messages = parse_batch(&mut reader)?;
    reader.expect_end()?;
    Ok((session_id, messages))
}

fn render_session_batch<const N: usize>(
    session_id: &SessionId,
    batch: &[[u8; N]],
) -> Result<Vec<u8>> {
    let mut out = session_id.to_vec();
    render_batch(batch, &mut out)?;
    Ok(out)
}

fn validate_count(count: usize) -> Result<()> {
    if count == 0 {
        return Err(Error::EmptyField("grant batch"));
    }
    if u16::try_from(count).is_err() {
        return Err(Error::FieldTooLong {
            field: "grant batch entries",
            len: count,
            max: usize::from(u16::MAX),
        });
    }
    Ok(())
}

fn parse_batch<const N: usize>(reader: &mut Reader<'_>) -> Result<Vec<[u8; N]>> {
    let bytes = reader.opaque_v()?;
    let chunks = bytes.chunks_exact(N);
    if !chunks.remainder().is_empty() {
        return Err(Error::RaggedVector {
            len: bytes.len(),
            element_size: N,
        });
    }
    validate_count(chunks.len())?;
    chunks
        .map(|chunk| {
            chunk.try_into().map_err(|_| Error::RaggedVector {
                len: bytes.len(),
                element_size: N,
            })
        })
        .collect()
}

fn render_batch<const N: usize>(messages: &[[u8; N]], out: &mut Vec<u8>) -> Result<()> {
    validate_count(messages.len())?;
    // The count was bounded before allocation. Each element is fixed-size.
    let bytes: Vec<u8> = messages.iter().flatten().copied().collect();
    write_opaque_v(&bytes, out);
    Ok(())
}
