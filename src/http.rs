//! The `Mole` HTTP authentication scheme (Section 4 of
//! `draft-jms-mole-http-transport-00`).
//!
//! Three header fields carry MoLE:
//!
//! ```text
//! WWW-Authenticate: Mole challenge="<base64url>", realm="moderator"
//! Authorization:    Mole credential-request="<base64url>"
//! Authorization:    Mole presentation="<base64url>"
//! Mole-Credential:  response="<base64url>"
//! Mole-Credential:  update="<base64url>"
//! ```
//!
//! "All base64url values in this document are encoded without padding."
//!
//! A challenge names a single endorsement or credential type. "To offer a choice,
//! a server sends multiple Mole challenges; the Client picks one it supports and
//! MUST ignore challenges whose type it does not recognize."

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::error::{Error, Result};

/// The authentication scheme name.
pub const SCHEME: &str = "Mole";
/// The response header field carrying issuance and update material.
pub const MOLE_CREDENTIAL_HEADER: &str = "Mole-Credential";

/// Encodes bytes as unpadded base64url.
#[must_use]
pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes unpadded base64url.
///
/// # Errors
/// Returns [`Error::Base64`] if `value` is not valid unpadded base64url.
pub fn b64url_decode(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| Error::Base64)
}

/// One `Mole` challenge parsed out of a `WWW-Authenticate` field value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MoleChallenge {
    /// The challenge's auth-params, in the order they appeared.
    pub params: Vec<(String, String)>,
}

impl MoleChallenge {
    /// Builds a challenge from the base64url-encoded challenge octets and an
    /// optional realm.
    #[must_use]
    pub fn new(challenge_octets: &[u8], realm: Option<&str>) -> Self {
        let mut params = alloc::vec![("challenge".to_owned(), b64url_encode(challenge_octets))];
        if let Some(r) = realm {
            params.push(("realm".to_owned(), r.to_owned()));
        }
        Self { params }
    }

    /// Looks up a parameter, matching the name case-insensitively.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The `realm` parameter, if present.
    #[must_use]
    pub fn realm(&self) -> Option<&str> {
        self.param("realm")
    }

    /// Decodes the `challenge` parameter into its octets.
    ///
    /// # Errors
    /// Returns [`Error::MalformedHeader`] when the parameter is absent, or
    /// [`Error::Base64`] when it is not valid base64url.
    pub fn challenge_octets(&self) -> Result<Vec<u8>> {
        let v = self
            .param("challenge")
            .ok_or(Error::MalformedHeader("missing challenge param"))?;
        b64url_decode(v)
    }

    /// Renders this challenge as a `WWW-Authenticate` field value.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        let mut s = String::from(SCHEME);
        for (i, (k, v)) in self.params.iter().enumerate() {
            s.push(if i == 0 { ' ' } else { ',' });
            if i > 0 {
                s.push(' ');
            }
            s.push_str(k);
            s.push_str("=\"");
            s.push_str(v);
            s.push('"');
        }
        s
    }
}

/// Renders several challenges into one `WWW-Authenticate` field value.
#[must_use]
pub fn challenges_to_header_value(challenges: &[MoleChallenge]) -> String {
    let mut parts = Vec::with_capacity(challenges.len());
    for c in challenges {
        parts.push(c.to_header_value());
    }
    parts.join(", ")
}

/// Splits a header value on commas that are not inside a quoted string.
fn split_commas(value: &str) -> Vec<&str> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let (mut start, mut in_quotes, mut escaped) = (0usize, false, false);
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if in_quotes && b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b',' && !in_quotes {
            out.push(&value[start..i]);
            start = i + 1;
        }
    }
    out.push(&value[start..]);
    out
}

/// Unquotes a quoted-string, undoing backslash escapes.
fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        trimmed.to_owned()
    }
}

/// Splits `"<scheme> <rest>"` when the item begins a new challenge.
///
/// An item that is an auth-param (`k=v`) has no space before its `=`, so
/// requiring the head to be `=`-free and the tail not to start with `=`
/// distinguishes the two forms.
fn split_scheme(item: &str) -> Option<(&str, &str)> {
    let item = item.trim();
    let (head, rest) = match item.find(char::is_whitespace) {
        Some(i) => (&item[..i], item[i..].trim_start()),
        None => (item, ""),
    };
    if head.is_empty() || head.contains('=') || rest.starts_with('=') {
        return None;
    }
    // A bare token with no params is only a scheme if it looks like a token.
    if rest.is_empty() && item.contains('=') {
        return None;
    }
    Some((head, rest))
}

fn parse_param(item: &str) -> Option<(String, String)> {
    let (k, v) = item.split_once('=')?;
    let k = k.trim();
    if k.is_empty() {
        return None;
    }
    Some((k.to_owned(), unquote(v)))
}

/// Extracts every `Mole` challenge from a `WWW-Authenticate` field value.
///
/// Challenges belonging to other authentication schemes are skipped, along with
/// their parameters. Malformed parameters are dropped rather than failing the
/// whole header, since a Client "MUST ignore challenges whose type it does not
/// recognize" and a server may legitimately offer schemes this crate knows
/// nothing about.
#[must_use]
pub fn parse_www_authenticate(value: &str) -> Vec<MoleChallenge> {
    let mut out = Vec::new();
    let mut current: Option<MoleChallenge> = None;

    for item in split_commas(value) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if let Some((scheme, rest)) = split_scheme(item) {
            if let Some(c) = current.take() {
                out.push(c);
            }
            if scheme.eq_ignore_ascii_case(SCHEME) {
                let mut c = MoleChallenge::default();
                if !rest.is_empty() {
                    if let Some(p) = parse_param(rest) {
                        c.params.push(p);
                    }
                }
                current = Some(c);
            }
            continue;
        }
        if let Some(c) = current.as_mut() {
            if let Some(p) = parse_param(item) {
                c.params.push(p);
            }
        }
    }
    if let Some(c) = current.take() {
        out.push(c);
    }
    out
}

/// The two forms a `Mole` `Authorization` value can take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorization {
    /// `Mole credential-request="..."` — Redeem & Issue.
    CredentialRequest(Vec<u8>),
    /// `Mole presentation="..."` — presentation and update.
    Presentation(Vec<u8>),
}

impl Authorization {
    /// Renders this value as an `Authorization` field value.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        let (name, bytes) = match self {
            Self::CredentialRequest(b) => ("credential-request", b),
            Self::Presentation(b) => ("presentation", b),
        };
        alloc::format!("{SCHEME} {name}=\"{}\"", b64url_encode(bytes))
    }

    /// Parses an `Authorization` field value.
    ///
    /// # Errors
    /// Returns [`Error::MalformedHeader`] if the scheme is not `Mole` or no
    /// recognized parameter is present.
    pub fn parse(value: &str) -> Result<Self> {
        let (scheme, rest) =
            split_scheme(value).ok_or(Error::MalformedHeader("not an auth scheme"))?;
        if !scheme.eq_ignore_ascii_case(SCHEME) {
            return Err(Error::MalformedHeader("not the Mole scheme"));
        }
        for item in split_commas(rest) {
            if let Some((k, v)) = parse_param(item.trim()) {
                if k.eq_ignore_ascii_case("credential-request") {
                    return Ok(Self::CredentialRequest(b64url_decode(&v)?));
                }
                if k.eq_ignore_ascii_case("presentation") {
                    return Ok(Self::Presentation(b64url_decode(&v)?));
                }
            }
        }
        Err(Error::MalformedHeader(
            "no credential-request or presentation param",
        ))
    }
}

/// The two forms a `Mole-Credential` response header can take.
///
/// "Updates use the same `Mole-Credential` header as issuance: both return
/// credential material from the Moderator. The parameter distinguishes them,
/// `response` for issuance and `update` after a presentation."
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoleCredential {
    /// `response="..."` — a `CredentialResponse` after Redeem & Issue.
    Response(Vec<u8>),
    /// `update="..."` — an `OptionalCredentialUpdate` after a presentation.
    Update(Vec<u8>),
}

impl MoleCredential {
    /// Renders this value as a `Mole-Credential` field value.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        let (name, bytes) = match self {
            Self::Response(b) => ("response", b),
            Self::Update(b) => ("update", b),
        };
        alloc::format!("{name}=\"{}\"", b64url_encode(bytes))
    }

    /// Parses a `Mole-Credential` field value.
    ///
    /// # Errors
    /// Returns [`Error::MalformedHeader`] when neither parameter is present.
    pub fn parse(value: &str) -> Result<Self> {
        for item in split_commas(value) {
            if let Some((k, v)) = parse_param(item.trim()) {
                if k.eq_ignore_ascii_case("response") {
                    return Ok(Self::Response(b64url_decode(&v)?));
                }
                if k.eq_ignore_ascii_case("update") {
                    return Ok(Self::Update(b64url_decode(&v)?));
                }
            }
        }
        Err(Error::MalformedHeader("no response or update param"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_is_unpadded() {
        // 1 byte would need "==" padding in standard base64.
        assert_eq!(b64url_encode(&[0xFF]), "_w");
        assert_eq!(b64url_decode("_w").unwrap(), alloc::vec![0xFF]);
        // Padded input is not accepted by the no-pad engine.
        assert_eq!(b64url_decode("_w==").err(), Some(Error::Base64));
    }

    #[test]
    fn round_trips_a_challenge_header() {
        let c = MoleChallenge::new(&[0x00, 0x02, 0x00], Some("moderator"));
        let header = c.to_header_value();
        assert_eq!(header, "Mole challenge=\"AAIA\", realm=\"moderator\"");
        let parsed = parse_www_authenticate(&header);
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].challenge_octets().unwrap(),
            alloc::vec![0x00, 0x02, 0x00]
        );
        assert_eq!(parsed[0].realm(), Some("moderator"));
    }

    #[test]
    fn parses_multiple_mole_challenges() {
        let header = "Mole challenge=\"AAEA\", realm=\"moderator\", \
                      Mole challenge=\"AAIA\", realm=\"moderator\"";
        let parsed = parse_www_authenticate(header);
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed[0].challenge_octets().unwrap(),
            alloc::vec![0x00, 0x01, 0x00]
        );
        assert_eq!(
            parsed[1].challenge_octets().unwrap(),
            alloc::vec![0x00, 0x02, 0x00]
        );
    }

    #[test]
    fn skips_other_schemes_and_their_params() {
        let header = "Basic realm=\"legacy\", Mole challenge=\"AAIA\", Bearer error=\"x\"";
        let parsed = parse_www_authenticate(header);
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].challenge_octets().unwrap(),
            alloc::vec![0x00, 0x02, 0x00]
        );
        assert_eq!(parsed[0].realm(), None);
    }

    #[test]
    fn scheme_match_is_case_insensitive() {
        assert_eq!(parse_www_authenticate("mole challenge=\"AA\"").len(), 1);
        assert_eq!(parse_www_authenticate("MOLE challenge=\"AA\"").len(), 1);
    }

    #[test]
    fn commas_inside_quoted_strings_do_not_split() {
        let parsed = parse_www_authenticate("Mole realm=\"a,b\", challenge=\"AA\"");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].realm(), Some("a,b"));
        assert_eq!(parsed[0].challenge_octets().unwrap(), alloc::vec![0x00]);
    }

    #[test]
    fn no_mole_challenge_yields_empty() {
        assert_eq!(
            parse_www_authenticate("Basic realm=\"x\""),
            [] as [MoleChallenge; 0]
        );
        assert_eq!(parse_www_authenticate(""), [] as [MoleChallenge; 0]);
    }

    #[test]
    fn authorization_round_trips_both_forms() {
        let a = Authorization::CredentialRequest(alloc::vec![1, 2, 3]);
        assert_eq!(a.to_header_value(), "Mole credential-request=\"AQID\"");
        assert_eq!(Authorization::parse(&a.to_header_value()).unwrap(), a);

        let p = Authorization::Presentation(alloc::vec![4, 5]);
        assert_eq!(p.to_header_value(), "Mole presentation=\"BAU\"");
        assert_eq!(Authorization::parse(&p.to_header_value()).unwrap(), p);
    }

    #[test]
    fn authorization_rejects_other_schemes() {
        assert!(Authorization::parse("Basic dXNlcjpwYXNz").is_err());
    }

    #[test]
    fn mole_credential_round_trips_both_forms() {
        let r = MoleCredential::Response(alloc::vec![9]);
        assert_eq!(r.to_header_value(), "response=\"CQ\"");
        assert_eq!(MoleCredential::parse(&r.to_header_value()).unwrap(), r);

        let u = MoleCredential::Update(alloc::vec![0]);
        assert_eq!(u.to_header_value(), "update=\"AA\"");
        assert_eq!(MoleCredential::parse(&u.to_header_value()).unwrap(), u);
    }
}
