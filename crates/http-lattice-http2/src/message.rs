//! HTTP/2 pseudo-fields and version-specific message constraints.

use http_lattice_model::{
    Header, Headers, Request, StatusCode,
    semantics::{authority, trim_ows, validate_trailers},
};

use crate::{
    SessionError,
    hpack::{self, Field, FieldRef},
};

/// Scheme for an explicitly configured HTTP/2 endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// Cleartext prior-knowledge HTTP/2.
    Http,
    /// Authenticated TLS with h2 ALPN.
    Https,
}

impl Scheme {
    pub(super) fn bytes(self) -> &'static [u8] {
        match self {
            Self::Http => b"http",
            Self::Https => b"https",
        }
    }
}

pub(super) fn forbidden(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"transfer-encoding" | b"upgrade"
    )
}

pub(super) fn borrowed<'a>(name: &'a [u8], value: &'a [u8]) -> FieldRef<'a> {
    FieldRef {
        name,
        value,
        never_index: false,
    }
}

pub(super) fn encode_request(
    request: &Request,
    scheme: Scheme,
    endpoint: &[u8],
    max_block: usize,
    max_list: usize,
) -> Result<Vec<u8>, SessionError> {
    let host = authority(&request.headers).map_err(|_| SessionError::Message)?;
    if !host.eq_ignore_ascii_case(endpoint) || request.method.as_str() == "CONNECT" {
        return Err(SessionError::Message);
    }
    for field in request.headers.iter() {
        let name = field.name().as_bytes();
        let value = field.value();
        if forbidden(name)
            || matches!(name, b"expect" | b"trailer")
            || (name == b"te" && !value.eq_ignore_ascii_case(b"trailers"))
            || value != trim_ows(value)
        {
            return Err(SessionError::Message);
        }
    }
    let length = request.body.len().to_string();
    let prefix = [
        borrowed(b":method", request.method.as_str().as_bytes()),
        borrowed(b":scheme", scheme.bytes()),
        borrowed(b":authority", host),
        borrowed(b":path", request.target.as_str().as_bytes()),
        borrowed(b"content-length", length.as_bytes()),
    ];
    let fields = || {
        prefix.into_iter().chain(
            request
                .headers
                .iter()
                .filter(|field| !matches!(field.name(), "host" | "content-length"))
                .map(|field| borrowed(field.name().as_bytes(), field.value())),
        )
    };
    encode_bounded(fields, max_block, max_list)
}

pub(super) fn encode_bounded<'a, I: Iterator<Item = FieldRef<'a>>>(
    fields: impl Fn() -> I,
    max_block: usize,
    mut remaining: usize,
) -> Result<Vec<u8>, SessionError> {
    for field in fields() {
        remaining = remaining
            .checked_sub(32)
            .and_then(|n| n.checked_sub(field.name.len()))
            .and_then(|n| n.checked_sub(field.value.len()))
            .ok_or(SessionError::Limit)?;
    }
    hpack::encode_fields(fields(), max_block).map_err(SessionError::Compression)
}

pub(super) fn decode_fields(
    fields: Vec<Field>,
    trailers: bool,
) -> Result<(Option<StatusCode>, Headers), SessionError> {
    let mut status = None;
    let mut headers = Headers::default();
    let mut regular = false;
    for field in fields {
        if field.name.starts_with(b":") {
            if trailers || regular || status.is_some() || field.name != b":status" {
                return Err(SessionError::Message);
            }
            status = Some(StatusCode::parse(&field.value).map_err(|_| SessionError::Message)?);
            continue;
        }
        regular = true;
        if forbidden(&field.name) || field.name == b"te" || field.value != trim_ows(&field.value) {
            return Err(SessionError::Message);
        }
        let name = String::from_utf8(field.name).map_err(|_| SessionError::Message)?;
        let header =
            Header::from_lowercase(name, field.value).map_err(|_| SessionError::Message)?;
        headers.append(header);
    }
    if trailers {
        validate_trailers(&headers).map_err(|_| SessionError::Message)?;
    } else if status.is_none() {
        return Err(SessionError::Message);
    }
    Ok((status, headers))
}
