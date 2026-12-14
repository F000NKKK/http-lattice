//! Shared HTTP message types independent of protocol engine or runtime.
#![forbid(unsafe_code)]

pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header, uri};

/// An owned HTTP request with a contiguous body.
pub type Request = http::Request<Vec<u8>>;
/// An owned HTTP response with a contiguous body.
pub type Response = http::Response<Vec<u8>>;
