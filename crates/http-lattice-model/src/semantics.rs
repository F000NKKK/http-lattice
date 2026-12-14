//! Shared message semantics across HTTP wire versions.

use std::{io, net::Ipv6Addr};

use crate::{Headers, StatusCode};

/// Removes optional HTTP whitespace (SP and HTAB only).
pub fn trim_ows(value: &[u8]) -> &[u8] {
    let start = value.iter().position(|&b| !matches!(b, b' ' | b'\t'));
    let end = value.iter().rposition(|&b| !matches!(b, b' ' | b'\t'));
    match (start, end) {
        (Some(start), Some(end)) => &value[start..=end],
        _ => &[],
    }
}

/// Validates the supported host[:port] or bracketed IPv6 authority subset.
/// User information and empty authorities are not accepted.
pub fn valid_authority(value: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let valid_port = |port: &str| {
        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
    };
    if let Some(rest) = value.strip_prefix('[') {
        let Some((address, suffix)) = rest.split_once(']') else {
            return false;
        };
        return address.parse::<Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port));
    }
    let host = if let Some((host, port)) = value.split_once(':') {
        if !valid_port(port) {
            return false;
        }
        host
    } else {
        value
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Strict single Content-Length, rejecting duplicates and comma lists.
pub fn content_length(headers: &Headers) -> io::Result<Option<usize>> {
    let mut lengths = headers.values("content-length");
    let length = lengths
        .next()
        .map(|value| {
            let value = trim_ows(value);
            if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Err(invalid("invalid Content-Length"));
            }
            std::str::from_utf8(value)
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| invalid("Content-Length overflow"))
        })
        .transpose()?;
    if lengths.next().is_some() {
        return Err(invalid("duplicate Content-Length"));
    }
    Ok(length)
}

/// Requires a single valid Host field, used as HTTP/2 :authority too.
pub fn authority(headers: &Headers) -> io::Result<&[u8]> {
    let mut hosts = headers.values("host");
    let host = hosts.next().ok_or_else(|| invalid("missing Host"))?;
    if !valid_authority(host) || hosts.next().is_some() {
        return Err(invalid("invalid or duplicate Host"));
    }
    Ok(host)
}

/// Response content semantics shared by HTTP/1, HTTP/2 and HTTP/3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyRule {
    /// Content and Content-Length are forbidden.
    Forbidden,
    /// No content; Content-Length may describe a hypothetical response.
    MetadataOnly,
    /// Content is permitted.
    Allowed,
}

/// Determines whether response content is permitted. Upgrade and CONNECT
/// tunnel handling are separate protocol capabilities.
pub fn response_body_rule(method: &str, status: StatusCode) -> BodyRule {
    let code = status.as_u16();
    if code < 200 || code == 204 {
        BodyRule::Forbidden
    } else if method == "HEAD" || code == 304 {
        BodyRule::MetadataOnly
    } else {
        BodyRule::Allowed
    }
}

/// Checks trailers against the SDK's conservative framing and metadata
/// policy. Version-specific forbidden fields require additional checks.
pub fn validate_trailers(headers: &Headers) -> io::Result<()> {
    if headers.iter().any(|field| {
        matches!(
            field.name(),
            "transfer-encoding"
                | "content-length"
                | "host"
                | "connection"
                | "trailer"
                | "upgrade"
                | "content-encoding"
                | "content-type"
        )
    }) {
        return Err(invalid("forbidden HTTP trailer"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_authority_and_single_length() {
        let mut headers = Headers::default();
        headers.insert("Host", b"[::1]:443".as_slice()).unwrap();
        assert_eq!(authority(&headers).unwrap(), b"[::1]:443");
        assert!(!valid_authority(b"example.com:65536"));
        assert!(!valid_authority(b"user@example.com"));
        headers
            .insert("Content-Length", b" 42\t".as_slice())
            .unwrap();
        assert_eq!(content_length(&headers).unwrap(), Some(42));
        headers.insert("content-length", b"42".as_slice()).unwrap();
        assert!(content_length(&headers).is_err());
    }
}
