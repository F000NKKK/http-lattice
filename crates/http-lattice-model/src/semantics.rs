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

/// Checks common HTTP/2 and HTTP/3 rules for a regular field, before syntax validation.
/// Connection-specific fields and surrounding whitespace are forbidden. Only
/// requests may carry TE, and only with the value "trailers".
pub fn valid_multiplexed_field(name: &[u8], value: &[u8], request: bool) -> bool {
    !matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"transfer-encoding" | b"upgrade"
    ) && (name != b"te" || (request && value.eq_ignore_ascii_case(b"trailers")))
        && value == trim_ows(value)
}

/// Validates the supported `host[:port]` or bracketed IPv6 authority subset.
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

/// Validates the body size of an outgoing fixed-boundary HTTP response,
/// returning the canonical length field (or its absence). A HEAD or 304
/// response may describe a hypothetical body but may not carry one.
pub fn fixed_response_length(
    method: &str,
    status: StatusCode,
    headers: &Headers,
    actual: usize,
) -> io::Result<Option<usize>> {
    let supplied = content_length(headers)?;
    match response_body_rule(method, status) {
        BodyRule::Forbidden => {
            if actual != 0 || supplied.is_some() {
                return Err(invalid("response status forbids content and length"));
            }
            Ok(None)
        }
        BodyRule::MetadataOnly => {
            if actual != 0 {
                return Err(invalid("response permits length metadata but no content"));
            }
            Ok(supplied)
        }
        BodyRule::Allowed => {
            if supplied.is_some_and(|length| length != actual)
                || (status.as_u16() == 205 && actual != 0)
            {
                return Err(invalid("response content does not match framing"));
            }
            Ok(Some(actual))
        }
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
    fn fixed_response_length_is_shared_across_versions() {
        let mut headers = Headers::default();
        for (method, code, size, expected) in [
            ("GET", 200, 3, Some(3)),
            ("GET", 205, 0, Some(0)),
            ("GET", 204, 0, None),
        ] {
            let status = StatusCode::new(code).unwrap();
            assert_eq!(
                fixed_response_length(method, status, &headers, size).unwrap(),
                expected
            );
        }
        let ok = StatusCode::new(200).unwrap();
        headers.insert("content-length", b"42".as_slice()).unwrap();
        assert_eq!(
            fixed_response_length("HEAD", ok, &headers, 0).unwrap(),
            Some(42)
        );
        assert_eq!(
            fixed_response_length("GET", StatusCode::new(304).unwrap(), &headers, 0).unwrap(),
            Some(42)
        );
        assert!(fixed_response_length("HEAD", ok, &headers, 42).is_err());
        assert!(fixed_response_length("GET", ok, &headers, 3).is_err());
        assert!(fixed_response_length("GET", StatusCode::new(204).unwrap(), &headers, 0).is_err());
        assert!(
            fixed_response_length("GET", StatusCode::new(205).unwrap(), &Headers::default(), 1)
                .is_err()
        );
    }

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
