use std::{future::Future, io, time::Instant};

use async_lattice::{
    io::{AsyncRead, AsyncWrite, write_all},
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use http_lattice_model::{Request, Response};

use super::ServerConnection;
use crate::{
    Config, DEFAULT_MAX_FRAME_SIZE, Scheme,
    wire::{Input, check_deadline, invalid_session, write_controls},
};

/// Resource and protocol settings for an accepted HTTP/2 stream.
pub struct ServeOptions {
    /// Scheme of the accepted stream. HTTPS requires previously verified h2 ALPN.
    pub scheme: Scheme,
    /// Header and connection limits.
    pub config: Config,
    /// Maximum application request body.
    pub max_request_bytes: usize,
    /// Maximum application response body.
    pub max_response_bytes: usize,
}

/// Serves one request on an accepted HTTP/2 stream before an absolute deadline.
///
/// The caller owns TLS/ALPN and must run any associated transport driver
/// concurrently. The deadline covers the preface, request, handler and
/// response. Discard the connection after return. This one-request driver
/// does not support multiplexing or concurrent handler execution.
pub async fn serve_one_until<F: Future<Output = io::Result<Response>>>(
    reader: impl AsyncRead,
    mut writer: impl AsyncWrite,
    clock: &impl Clock,
    deadline: Instant,
    options: ServeOptions,
    handle: impl FnOnce(Request) -> F,
) -> io::Result<()> {
    match timeout_at(clock, deadline, async {
        let mut input = Input::new(reader);
        let preface = input.preface(clock, deadline).await?;
        let (mut session, settings) = ServerConnection::new(
            preface,
            options.scheme,
            options.config,
            options.max_request_bytes,
        )
        .map_err(invalid_session)?;
        write_all(&mut writer, &settings).await?;
        writer.flush().await?;
        let (id, request) = loop {
            let effects = input
                .next(clock, deadline, |frame| session.observe(frame))
                .await?;
            write_controls(&mut writer, &effects.controls).await?;
            if let Some(request) = effects.request {
                break request;
            }
        };
        let response = handle(request).await?;
        if response.body.len() > options.max_response_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/2 response body exceeds limit",
            ));
        }
        check_deadline(clock, deadline)?;
        let head = session
            .start_response(id, &response)
            .map_err(invalid_session)?;
        write_all(&mut writer, &head).await?;
        writer.flush().await?;
        let mut offset = 0;
        while offset < response.body.len() {
            check_deadline(clock, deadline)?;
            let count = session
                .available(id)
                .map_err(invalid_session)?
                .min(DEFAULT_MAX_FRAME_SIZE);
            if count == 0 {
                let effects = input
                    .next(clock, deadline, |frame| session.observe(frame))
                    .await?;
                write_controls(&mut writer, &effects.controls).await?;
                if effects.reset == Some(id) {
                    return Err(io::ErrorKind::ConnectionReset.into());
                }
            } else {
                let head = session.data_header(id, count).map_err(invalid_session)?;
                let end = offset + count as usize;
                write_all(&mut writer, &head.encode()).await?;
                write_all(&mut writer, &response.body[offset..end]).await?;
                writer.flush().await?;
                offset = end;
            }
        }
        Ok(())
    })
    .await
    {
        TimeoutResult::Value(result) => result,
        TimeoutResult::Elapsed => Err(io::ErrorKind::TimedOut.into()),
    }
}
