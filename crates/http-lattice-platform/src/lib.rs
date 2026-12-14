//! HTTP request execution and explicit protocol-driver ownership.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::{
    future::{Future, Ready},
    io,
    time::Instant,
};

use async_lattice::io::{AsyncRead, AsyncWrite};
use http_lattice_model::{Request, Response};

#[cfg(feature = "tcp")]
mod provider;

#[cfg(feature = "tls")]
pub use provider::{HttpAlpn, TlsProvider};
#[cfg(feature = "tcp")]
pub use provider::TcpProvider;

/// HTTP client configured for a caller-selected endpoint and transport.
/// Implementations must bound the response body while receiving it and
/// enforce the absolute deadline across connection and response processing.
/// Cancellation must retire or safely abandon an incomplete exchange.
pub trait HttpClient: Send + Sync {
    /// Executes one owned request with an absolute monotonic deadline.
    fn execute(
        &self,
        request: Request,
        deadline: Instant,
        max_response_bytes: usize,
    ) -> impl Future<Output = io::Result<Response>> + Send;
}

/// Driver type for streams whose halves can operate directly.
pub type DirectDriver = Ready<io::Result<()>>;

/// Transport stream and its optional explicitly driven protocol engine.
pub struct OpenedStream<R, W, D> {
    /// Independent reader.
    pub reader: R,
    /// Independent writer.
    pub writer: W,
    /// Optional driver that must run concurrently with the two halves.
    pub driver: Option<D>,
}

impl<R, W> OpenedStream<R, W, DirectDriver> {
    /// Transfers a direct stream without scheduling another task.
    pub fn direct(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            driver: None,
        }
    }
}

/// Opens one connected stream for an HTTP engine. The configured provider
/// owns endpoint selection and any TLS trust policy. It must not start a
/// hidden runtime or detached protocol task.
pub trait StreamProvider: Send + Sync {
    /// Concrete read half.
    type Reader: AsyncRead + 'static;
    /// Concrete write half.
    type Writer: AsyncWrite + 'static;
    /// Concrete optional driver.
    type Driver: Future<Output = io::Result<()>> + Send + 'static;

    /// Connects to the configured endpoint.
    fn open(
        &self,
    ) -> impl Future<Output = io::Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>>> + Send;
}
