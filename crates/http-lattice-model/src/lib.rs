//! Canonical HTTP values, with no external dependencies.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io;

pub mod compression;
mod headers;
pub mod semantics;
pub use headers::{Header, Headers};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTP value")
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte)
}

/// Validated, case-sensitive HTTP method token.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Method(String);

impl Method {
    /// Validates a standard or extension method.
    pub fn new(value: impl Into<String>) -> io::Result<Self> {
        let value = value.into();
        if value.is_empty() || !value.bytes().all(token_byte) {
            return Err(invalid());
        }
        Ok(Self(value))
    }

    /// The original method token.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated origin-form HTTP request target.
/// Absolute URI parsing is a separate, future capability.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct RequestTarget(String);

impl RequestTarget {
    /// Parses an ASCII path and optional query, without a fragment.
    pub fn new(value: impl Into<String>) -> io::Result<Self> {
        let value = value.into();
        if !value.starts_with('/') {
            return Err(invalid());
        }
        let mut bytes = value.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'%' {
                if !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                    || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                {
                    return Err(invalid());
                }
            } else if !byte.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&byte) {
                return Err(invalid());
            }
        }
        Ok(Self(value))
    }

    /// Borrowed origin-form target.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Supported HTTP wire version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// HTTP/1.0.
    Http10,
    /// HTTP/1.1.
    Http11,
    /// HTTP/2.
    Http2,
    /// HTTP/3.
    Http3,
}

/// Validated three-digit HTTP status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCode(u16);

impl StatusCode {
    /// Accepts codes from 100 through 599.
    pub fn new(code: u16) -> io::Result<Self> {
        if (100..=599).contains(&code) {
            Ok(Self(code))
        } else {
            Err(invalid())
        }
    }

    /// Parses exactly three ASCII decimal digits.
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(invalid());
        }
        let code = u16::from(bytes[0] - b'0') * 100
            + u16::from(bytes[1] - b'0') * 10
            + u16::from(bytes[2] - b'0');
        Self::new(code)
    }

    /// Numeric wire value.
    pub fn as_u16(self) -> u16 {
        self.0
    }

    /// True for a successful 2xx response.
    pub fn is_success(self) -> bool {
        (200..300).contains(&self.0)
    }
}

/// Owned request; body ownership passes directly to the client.
#[derive(Debug)]
pub struct Request {
    /// Method.
    pub method: Method,
    /// Origin-form target.
    pub target: RequestTarget,
    /// Ordered, duplicate-preserving fields.
    pub headers: Headers,
    /// Contiguous body.
    pub body: Vec<u8>,
}

impl Request {
    /// Creates a request without headers.
    pub fn new(method: Method, target: RequestTarget, body: Vec<u8>) -> Self {
        Self {
            method,
            target,
            headers: Headers::default(),
            body,
        }
    }
}

/// Owned, fully framed HTTP response.
#[derive(Debug)]
pub struct Response {
    /// Wire version.
    pub version: Version,
    /// Status.
    pub status: StatusCode,
    /// Ordered response headers.
    pub headers: Headers,
    /// Validated trailing fields, if present.
    pub trailers: Headers,
    /// Decoded transfer body; content encoding is not removed.
    pub body: Vec<u8>,
}
