//! One-shot HTTP/1.1 exchanges over caller-owned Lattice transport providers.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bridge;
mod provider;

use std::{io, time::Instant};

use async_lattice::runtime::{
    race::{Either, race},
    timer::{Clock, TimeoutResult, timeout_at},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use http_lattice_model::{Method, Request, Response, Version, header};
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

    async fn exchange(&self, request: Request, limit: usize) -> io::Result<Response> {
        let request = prepare(request)?;
        let OpenedStream {
            reader,
            writer,
            driver,
        } = self.provider.open().await?;
        let exchange = exchange_http(bridge::Io::new(reader, writer), request, limit);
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

fn prepare(request: Request) -> io::Result<hyper::Request<Full<Bytes>>> {
    let (mut parts, body) = request.into_parts();
    // Require origin-form, a unique Host and no protocol upgrades. The
    // provider fixes the destination; this client does not resolve a URI.
    if parts.version != Version::HTTP_11
        || parts.uri.scheme().is_some()
        || parts.uri.authority().is_some()
        || !parts.uri.path().starts_with('/')
        || parts.method == Method::CONNECT
        || parts.headers.contains_key(header::UPGRADE)
        || parts.headers.contains_key(header::TRANSFER_ENCODING)
        || parts.headers.get_all(header::HOST).iter().count() != 1
        || parts.headers.get(header::HOST).is_none_or(|host| host.is_empty())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported HTTP request",
        ));
    }
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_LENGTH,
        body.len().to_string().parse().map_err(io::Error::other)?,
    );
    parts.headers.insert(
        header::CONNECTION,
        "close".parse().expect("static header"),
    );
    Ok(hyper::Request::from_parts(parts, Full::new(Bytes::from(body))))
}

async fn exchange_http<T: hyper::rt::Read + hyper::rt::Write + Unpin>(
    io: T,
    request: hyper::Request<Full<Bytes>>,
    limit: usize,
) -> io::Result<Response> {
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(32 * 1024)
        .handshake(io)
        .await
        .map_err(io::Error::other)?;
    let application = async move {
        let response = sender.send_request(request).await.map_err(io::Error::other)?;
        let (parts, mut incoming) = response.into_parts();
        let mut body = Vec::new();
        while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(io::Error::other)?;
            if let Ok(data) = frame.into_data() {
                if data.len() > limit - body.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP body exceeds limit",
                    ));
                }
                body.extend_from_slice(&data);
            }
        }
        Ok(Response::from_parts(parts, body))
    };
    let mut application = std::pin::pin!(application);
    match race(application.as_mut(), connection).await {
        Either::First(result) => result,
        Either::Second(Ok(())) => application.await,
        Either::Second(Err(error)) => Err(io::Error::other(error)),
    }
}
