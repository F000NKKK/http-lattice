//! HTTP/1.1 exchanges over caller-owned Lattice transport providers.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod codec;
mod pool;

use std::{
    io,
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use async_lattice::runtime::timer::{Clock, TimeoutResult, timeout_at};
use http_lattice_model::{Request, Response};
use http_lattice_platform::{HttpClient, StreamProvider};

pub use codec::request::{IncomingRequest, RequestReader, write_response_until};
pub use http_lattice_platform::TcpProvider;
#[cfg(feature = "tls")]
pub use http_lattice_platform::TlsProvider;

use pool::{Connection, Pool};

/// HTTP/1.1 client with a fixed transport endpoint and caller-owned clock.
/// Sequential reuse is opt-in. No redirect, upgrade or automatic retry.
pub struct Http1Client<P: StreamProvider, C> {
    provider: P,
    clock: C,
    pool: Option<Pool<P>>,
}

impl<P: StreamProvider, C: Clock> Http1Client<P, C> {
    /// Configures the client without connecting or spawning work.
    pub fn new(provider: P, clock: C) -> Self {
        Self {
            provider,
            clock,
            pool: None,
        }
    }

    /// Enables bounded exclusive connection reuse for one fixed authority.
    /// The caller must match this authority to the configured endpoint and
    /// TLS policy. Zero idle timeout or lifetime disables idle retention.
    /// No background maintenance or detached protocol task is created.
    #[must_use]
    pub fn with_pool(
        mut self,
        authority: impl Into<String>,
        limit: NonZeroUsize,
        idle_timeout: Duration,
        max_lifetime: Duration,
    ) -> Self {
        self.pool = Some(Pool::new(
            authority.into(),
            limit,
            idle_timeout,
            max_lifetime,
        ));
        self
    }

    /// Drops expired idle connections using the injected clock.
    pub fn purge_expired_connections(&self) -> usize {
        self.pool
            .as_ref()
            .map_or(0, |pool| pool.purge(self.clock.now()))
    }

    /// Clock used by this client's absolute deadlines.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    async fn exchange(
        &self,
        request: Request,
        deadline: Instant,
        limit: usize,
    ) -> io::Result<Response> {
        if let Some(pool) = &self.pool {
            if !request
                .headers
                .get("host")
                .is_some_and(|host| host.eq_ignore_ascii_case(pool.authority().as_bytes()))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "HTTP pool authority mismatch",
                ));
            }
            let head = codec::encode_request(&request, true)?;
            let _permit = pool.admission.acquire().await.map_err(io::Error::other)?;
            let mut connection = match pool.take(self.clock.now()) {
                Some(connection) => connection,
                None => Connection::<P>::new(self.provider.open().await?, self.clock.now()),
            };
            let (response, reusable) = connection.exchange(&head, &request, limit).await?;
            if reusable && self.clock.now() < deadline {
                pool.put(connection, self.clock.now());
            }
            Ok(response)
        } else {
            let head = codec::encode_request(&request, false)?;
            let mut connection =
                Connection::<P>::new(self.provider.open().await?, self.clock.now());
            let (response, _) = connection.exchange(&head, &request, limit).await?;
            Ok(response)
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
            self.exchange(request, deadline, max_response_bytes),
        )
        .await
        {
            TimeoutResult::Value(result) => result,
            TimeoutResult::Elapsed => Err(io::ErrorKind::TimedOut.into()),
        }
    }
}

#[cfg(test)]
mod tests;
