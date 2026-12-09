//! Opt-in HTTP framing for [draft-jms-mole-http-transport-01] §§2–4 and 6.1.
//!
//! This module does not negotiate draft versions. It does not use the draft-00
//! wrappers, registry dispatch, or state machine. Payloads remain opaque: callers
//! must select a supported type and validate its complete payload before acting.
//! A parsed field alone proves neither authentication nor an operation outcome.
//!
//! [draft-jms-mole-http-transport-01]: https://www.ietf.org/archive/id/draft-jms-mole-http-transport-01.html

use alloc::{collections::BTreeSet, format, string::String, vec::Vec};
use core::num::NonZeroU16;

use crate::http::{b64url_decode, b64url_encode, SCHEME};
use crate::{Error, Result};

/// A nonzero draft-01 wire type. Its registry is determined by the field,
/// not by the numeric value or the draft-00 registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeId(NonZeroU16);

impl TypeId {
    /// Rejects the reserved value zero; otherwise preserves the wire code.
    pub fn new(value: u16) -> Result<Self> {
        NonZeroU16::new(value)
            .map(Self)
            .ok_or(Error::ReservedTypeOnWire)
    }

    /// Returns the unmodified numeric wire code.
    #[must_use]
    pub fn get(self) -> u16 {
        self.0.get()
    }
}

/// Untouched, type-specific payload bytes, without an outer envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedPayload {
    /// Wire code from the registry selected by the field.
    pub type_id: TypeId,
    /// Decoded payload. The transport parser does not validate its inner format.
    pub bytes: Vec<u8>,
}

/// The one operation a Mole challenge advertises (§3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    /// Anchor context in the endorsement registry.
    Endorse(TypedPayload),
    /// Redemption challenge in the endorsement registry.
    Redeem(TypedPayload),
    /// Presentation challenge in the credential registry.
    Credential(TypedPayload),
}

impl Challenge {
    /// Renders one `WWW-Authenticate` field value.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        let (op, message) = match self {
            Self::Endorse(message) => (Op::Endorse, message),
            Self::Redeem(message) => (Op::Redeem, message),
            Self::Credential(message) => (Op::Challenge, message),
        };
        format!(
            "{SCHEME} {}",
            render_payload(op, message.type_id, &message.bytes)
        )
    }

    /// Parses one `WWW-Authenticate` field value, retaining valid Mole
    /// challenges in order. Independently delimited malformed challenges and
    /// other schemes are ignored. Unclosed quotes can obscure later boundaries;
    /// parse separately received field values separately.
    ///
    /// Valid but unsupported type codes are retained as opaque values. Filter
    /// against the configured registry before attempting any payload decoding.
    #[must_use]
    pub fn parse_list(value: &str) -> Vec<Self> {
        if !valid_field(value) {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut parts = Vec::new();
        let mut is_mole = false;
        for part in split_quoted(value, b',').into_iter().map(ows) {
            if part.is_empty() {
                continue;
            }
            let token = token_head(part);
            let tail = &part[token.len()..];
            if !token.is_empty()
                && (tail.is_empty() || tail.starts_with([' ', '\t']))
                && !ows(tail).starts_with('=')
            {
                if is_mole {
                    out.extend(parse_challenge(&parts).ok());
                }
                parts.clear();
                // A malformed tab separator can still delimit a new challenge;
                // don't absorb it into, or invalidate, the previous challenge.
                let body = tail.trim_start_matches(' ');
                is_mole = token.eq_ignore_ascii_case(SCHEME)
                    && tail.starts_with(' ')
                    && !body.starts_with('\t');
                if is_mole && !body.is_empty() {
                    parts.push(body);
                }
            } else if is_mole {
                parts.push(part);
            }
        }
        if is_mole {
            out.extend(parse_challenge(&parts).ok());
        }
        out
    }
}

fn parse_challenge(parts: &[&str]) -> Result<Challenge> {
    let mut payloads = typed_params(parts.iter().copied())?;
    let [(op, _)] = payloads.as_slice() else {
        return Err(Error::MalformedHeader(
            "expected exactly one challenge payload",
        ));
    };
    let op = *op;
    let (_, payload) = payloads.pop().expect("one payload");
    match op {
        Op::Endorse => Ok(Challenge::Endorse(payload)),
        Op::Redeem => Ok(Challenge::Redeem(payload)),
        Op::Challenge => Ok(Challenge::Credential(payload)),
        _ => Err(Error::MalformedHeader("unexpected challenge operation")),
    }
}

/// Typed operations carried in a single `Authorization` field (§3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorization {
    /// Redeem an endorsement and request a credential, with independent type codes.
    RedeemIssue {
        /// Endorsement registry payload; type 0001 has an empty redemption.
        redemption: TypedPayload,
        /// Credential registry payload.
        credential_request: TypedPayload,
    },
    /// Credential presentation and update request.
    Presentation(TypedPayload),
    /// Opaque recovery handle. Parsing does not recover state or run an operation.
    Recovery(TypedPayload),
}

impl Authorization {
    /// Parses a complete Mole authorization value. It neither checks nor consumes
    /// an endorsement, credential, or recovery handle.
    pub fn parse(value: &str) -> Result<Self> {
        if !valid_field(value) {
            return Err(Error::MalformedHeader("invalid field octet"));
        }
        let value = ows(value);
        let scheme = token_head(value);
        let tail = &value[scheme.len()..];
        let body = tail.trim_start_matches(' ');
        if !scheme.eq_ignore_ascii_case(SCHEME) || !tail.starts_with(' ') || body.starts_with('\t')
        {
            return Err(Error::MalformedHeader("expected Mole authorization"));
        }
        let mut params = typed_params(
            split_quoted(body, b',')
                .into_iter()
                .map(ows)
                .filter(|part| !part.is_empty()),
        )?;
        let first = params
            .pop()
            .ok_or(Error::MalformedHeader("missing authorization payload"))?;
        let parsed = match (first, params.pop(), params.is_empty()) {
            ((Op::Presentation, p), None, true) => Self::Presentation(p),
            ((Op::Recovery, p), None, true) => Self::Recovery(p),
            ((Op::Redeem, redemption), Some((Op::CredentialRequest, credential_request)), true)
            | ((Op::CredentialRequest, credential_request), Some((Op::Redeem, redemption)), true) => {
                Self::RedeemIssue {
                    redemption,
                    credential_request,
                }
            }
            _ => {
                return Err(Error::MalformedHeader(
                    "invalid authorization operation parameters",
                ))
            }
        };
        parsed.validate()?;
        Ok(parsed)
    }

    /// Renders one Mole authorization value, in canonical operation/type spelling.
    pub fn to_header_value(&self) -> Result<String> {
        self.validate()?;
        Ok(match self {
            Self::RedeemIssue {
                redemption,
                credential_request,
            } => format!(
                "{SCHEME} {}, {}",
                render_payload(Op::Redeem, redemption.type_id, &redemption.bytes),
                render_payload(
                    Op::CredentialRequest,
                    credential_request.type_id,
                    &credential_request.bytes
                ),
            ),
            Self::Presentation(p) => format!(
                "{SCHEME} {}",
                render_payload(Op::Presentation, p.type_id, &p.bytes)
            ),
            Self::Recovery(p) => format!(
                "{SCHEME} {}",
                render_payload(Op::Recovery, p.type_id, &p.bytes)
            ),
        })
    }

    fn validate(&self) -> Result<()> {
        if let Self::RedeemIssue { redemption, .. } = self {
            // protocols-01 §4.3 specifies the distinguished empty redemption.
            if redemption.type_id.get() == 1 && !redemption.bytes.is_empty() {
                return Err(Error::MalformedHeader("type 0001 redemption must be empty"));
            }
        }
        Ok(())
    }
}

/// A single `Mole-Credential` response field (§4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialField {
    /// Issuance returned a type-specific response.
    Issuance(TypedPayload),
    /// A recorded presentation or recovery result.
    Update {
        /// Credential type from the pending exchange.
        type_id: TypeId,
        /// A nonempty replacement, or `None` for recorded consumption without one.
        replacement: Option<Vec<u8>>,
    },
}

impl CredentialField {
    /// Parses all received field values together. No values means no recorded
    /// result; repeated fields are an error. The received type must match the
    /// pending exchange. The caller still checks the expected response variant.
    /// Process independently of the HTTP status.
    pub fn parse(values: &[&str], expected: TypeId) -> Result<Option<Self>> {
        let value = match *values {
            [] => return Ok(None),
            [value] if valid_field(value) => value,
            _ => return Err(Error::MalformedHeader("expected one Mole-Credential field")),
        };
        let (name, value) = parameter(value)?;
        let (op, type_id) = typed_name(&name)?.ok_or(Error::MalformedHeader(
            "unrecognized Mole-Credential parameter",
        ))?;
        if type_id != expected {
            return Err(Error::MalformedHeader(
                "credential type does not match pending exchange",
            ));
        }
        let bytes = b64url_decode(&value)?;
        match op {
            Op::Response => Ok(Some(Self::Issuance(TypedPayload { type_id, bytes }))),
            Op::Update => Ok(Some(Self::Update {
                type_id,
                replacement: (!bytes.is_empty()).then_some(bytes),
            })),
            _ => Err(Error::MalformedHeader(
                "unexpected Mole-Credential operation",
            )),
        }
    }

    /// Renders the field as returned by the Moderator. The HTTP server is
    /// responsible for the required no-store and cross-origin response headers.
    pub fn to_header_value(&self) -> Result<String> {
        match self {
            Self::Issuance(p) => Ok(render_payload(Op::Response, p.type_id, &p.bytes)),
            Self::Update {
                type_id,
                replacement,
            } => match replacement.as_deref() {
                Some([]) => Err(Error::EmptyField("replacement credential")),
                value => Ok(render_payload(
                    Op::Update,
                    *type_id,
                    value.unwrap_or_default(),
                )),
            },
        }
    }
}

/// The request and response grant media types are distinct (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    /// Client-to-Anchor grant POST.
    Request,
    /// Anchor's successful grant response.
    Response,
}

impl GrantKind {
    fn media_type(self) -> &'static str {
        match self {
            Self::Request => "application/mole-endorsement-request",
            Self::Response => "application/mole-endorsement-response",
        }
    }
}

/// The media type and required endorsement type of a grant exchange. Its
/// body is already the type-specific message: do not prepend a wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantContentType {
    kind: GrantKind,
    type_id: TypeId,
}

impl GrantContentType {
    /// Creates a content type for a grant; type 0001 never has a grant.
    pub fn new(kind: GrantKind, type_id: TypeId) -> Result<Self> {
        if type_id.get() == 1 {
            return Err(Error::MalformedHeader("type 0001 has no grant"));
        }
        Ok(Self { kind, type_id })
    }

    /// Returns whether the media type is for a request or a response.
    #[must_use]
    pub fn kind(self) -> GrantKind {
        self.kind
    }

    /// Returns the type from the endorsement registry.
    #[must_use]
    pub fn type_id(self) -> TypeId {
        self.type_id
    }

    /// Parses one `Content-Type` field's media type and required type parameter.
    /// Callers compare both attributes with the pending exchange, and validate
    /// response status and the opaque type-specific body before using it.
    pub fn parse(value: &str) -> Result<Self> {
        if !valid_field(value) {
            return Err(Error::MalformedHeader("invalid field octet"));
        }
        let mut parts = split_quoted(value, b';').into_iter().map(ows);
        let media = parts.next().unwrap_or_default();
        let kind = if media.eq_ignore_ascii_case(GrantKind::Request.media_type()) {
            GrantKind::Request
        } else if media.eq_ignore_ascii_case(GrantKind::Response.media_type()) {
            GrantKind::Response
        } else {
            return Err(Error::MalformedHeader("unexpected grant media type"));
        };
        let mut type_id = None;
        let mut seen = BTreeSet::new();
        for part in parts.filter(|s| !s.is_empty()) {
            let (name, value) = parameter(part)?;
            if name == "type" {
                type_id = Some(parse_type(&value)?);
            }
            if !seen.insert(name) {
                return Err(Error::MalformedHeader("duplicate media type parameter"));
            }
        }
        Self::new(
            kind,
            type_id.ok_or(Error::MalformedHeader("missing grant type"))?,
        )
    }

    /// Renders the grant `Content-Type`. It does not alter the body.
    #[must_use]
    pub fn to_header_value(self) -> String {
        format!(
            "{}; type={:04x}",
            self.kind.media_type(),
            self.type_id.get()
        )
    }
}

#[derive(Clone, Copy)]
enum Op {
    Endorse,
    Redeem,
    Challenge,
    CredentialRequest,
    Presentation,
    Recovery,
    Response,
    Update,
}

impl Op {
    const ALL: [Self; 8] = [
        Self::Endorse,
        Self::Redeem,
        Self::Challenge,
        Self::CredentialRequest,
        Self::Presentation,
        Self::Recovery,
        Self::Response,
        Self::Update,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Endorse => "endorse",
            Self::Redeem => "redeem",
            Self::Challenge => "challenge",
            Self::CredentialRequest => "credential-request",
            Self::Presentation => "presentation",
            Self::Recovery => "recovery",
            Self::Response => "response",
            Self::Update => "update",
        }
    }
}

fn parse_type(s: &str) -> Result<TypeId> {
    if s.len() != 4 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::MalformedHeader(
            "expected four hexadecimal type digits",
        ));
    }
    TypeId::new(u16::from_str_radix(s, 16).expect("four checked hexadecimal digits"))
}

fn typed_name(name: &str) -> Result<Option<(Op, TypeId)>> {
    for op in Op::ALL {
        if let Some(suffix) = name.strip_prefix(op.name()) {
            if let Some(suffix) = suffix.strip_prefix('-') {
                return Ok(Some((op, parse_type(suffix)?)));
            }
            if suffix.is_empty() {
                return Err(Error::MalformedHeader("missing operation type suffix"));
            }
        }
    }
    Ok(None)
}

fn typed_params<'a>(parts: impl IntoIterator<Item = &'a str>) -> Result<Vec<(Op, TypedPayload)>> {
    let mut seen = BTreeSet::new();
    let mut list = Vec::new();
    for part in parts {
        let (name, value) = parameter(part)?;
        if let Some((op, type_id)) = typed_name(&name)? {
            list.push((
                op,
                TypedPayload {
                    type_id,
                    bytes: b64url_decode(&value)?,
                },
            ));
        }
        if !seen.insert(name) {
            return Err(Error::MalformedHeader(
                "duplicate operation or extension parameter",
            ));
        }
    }
    Ok(list)
}

fn render_payload(op: Op, type_id: TypeId, bytes: &[u8]) -> String {
    format!(
        "{}-{:04x}=\"{}\"",
        op.name(),
        type_id.get(),
        b64url_encode(bytes)
    )
}

fn ows(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

fn valid_field(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (b >= b' ' && b != 0x7f))
}

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn token_head(s: &str) -> &str {
    let len = s.bytes().take_while(|b| tchar(*b)).count();
    &s[..len]
}

fn parameter(s: &str) -> Result<(String, String)> {
    let (name, value) = s
        .split_once('=')
        .ok_or(Error::MalformedHeader("expected name=value parameter"))?;
    let name = ows(name);
    let value = ows(value);
    if name.is_empty() || !name.bytes().all(tchar) {
        return Err(Error::MalformedHeader("invalid parameter name"));
    }
    let decoded = if let Some(quoted) = value.strip_prefix('"') {
        let inner = quoted
            .strip_suffix('"')
            .ok_or(Error::MalformedHeader("unterminated quoted string"))?;
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => out.push(
                    chars
                        .next()
                        .ok_or(Error::MalformedHeader("incomplete quoted pair"))?,
                ),
                '"' => return Err(Error::MalformedHeader("unescaped quote")),
                ch => out.push(ch),
            }
        }
        out
    } else if !value.is_empty() && value.bytes().all(tchar) {
        String::from(value)
    } else {
        return Err(Error::MalformedHeader("expected token or quoted string"));
    };
    Ok((name.to_ascii_lowercase(), decoded))
}

// Preserve quotes for strict parameter parsing. Delimiters in quoted strings
// (including escaped quotes) never start a new parameter or challenge.
fn split_quoted(s: &str, delimiter: u8) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (i, b) in s.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            _ if !quoted && b == delimiter => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}
