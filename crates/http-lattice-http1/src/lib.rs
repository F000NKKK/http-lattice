//! One-shot HTTP/1.1 exchanges over caller-owned Lattice transport providers.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod codec;
mod provider;

use std::{io, time::Instant};

use async_lattice::runtime::{
    race::{Either, race},
    timer::{Clock, TimeoutResult, timeout_at},
};
use http_lattice_model::{Request, Response};
use http_lattice_platform::{HttpClient, OpenedStream, StreamProvider};

pub use provider::TcpProvider;
#[cfg(feature = "tls")]
pub use provider::TlsProvider;

/// HTTP/1.1 client with a fixed transport endpoint and caller-owned clock.
/// Each exchange uses its own connection; no redirect, upgrade, retry or
/// automatic connection pooling is performed.
pub struct Http1Client<P, C> {
    provider: P,
    clock: C,
}

impl<P: StreamProvider, C: Clock> Http1Client<P, C> {
    /// Configures the client without connecting or spawning work.
    pub fn new(provider: P, clock: C) -> Self {
        Self { provider, clock }
    }

    /// Clock used by this client's absolute deadlines.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    async fn exchange(&self, request: Request, limit: usize) -> io::Result<Response> {
        let head = codec::encode_request(&request)?;
        let OpenedStream {
            reader,
            writer,
            driver,
        } = self.provider.open().await?;
        let exchange = codec::exchange(reader, writer, head, request, limit);
        if let Some(driver) = driver {
            match race(exchange, driver).await {
                Either::First(result) => result,
                Either::Second(Err(error)) => Err(error),
                Either::Second(Ok(())) => Err(io::ErrorKind::UnexpectedEof.into()),
            }
        } else {
            exchange.await
        }
    }
}

impl<P: StreamProvider, C: Clock> HttpClient for Http1Client<P, C> {
    async fn execute(
        &self,
        request: Request,
        deadline: Instant,
        max_response_bytes: usize,
    ) -> io::Result<Response> {
        match timeout_at(
            &self.clock,
            deadline,
            self.exchange(request, max_response_bytes),
        )
        .await
        {
            TimeoutResult::Value(result) => result,
            TimeoutResult::Elapsed => Err(io::ErrorKind::TimedOut.into()),
        }
    }
}
