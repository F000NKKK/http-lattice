use std::{future::Future, io, num::NonZeroUsize, time::Instant};

use async_lattice::{
    io::{AsyncRead, AsyncWrite, write_all},
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use http_lattice_model::{Request, Response};

use super::ServerConnection;
use crate::{
    Config, DEFAULT_MAX_FRAME_SIZE, Scheme, StreamId,
    wire::{Input, check_deadline, invalid_session, write_controls, write_data},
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
    writer: impl AsyncWrite,
    clock: &impl Clock,
    deadline: Instant,
    options: ServeOptions,
    handle: impl FnOnce(Request) -> F,
) -> io::Result<()> {
    let mut handle = Some(handle);
    serve_sequential_until(
        reader,
        writer,
        clock,
        deadline,
        options,
        NonZeroUsize::MIN,
        |request| {
            // A limit of one guarantees this closure can run at most once.
            handle.take().unwrap()(request)
        },
    )
    .await
}

/// Serves a bounded sequence of non-overlapping requests on one HTTP/2 connection.
///
/// The caller owns TLS/ALPN and drives the transport concurrently. The same
/// absolute deadline covers the preface and all requests, including idle
/// waits. After at least one reply, clean EOF between requests also ends the
/// sequence. Partial frames or an incomplete request still report failure.
/// The caller discards the connection on return; there is no multiplexing,
/// background task, automatic retry or replay.
pub async fn serve_sequential_until<F: Future<Output = io::Result<Response>>>(
    reader: impl AsyncRead,
    mut writer: impl AsyncWrite,
    clock: &impl Clock,
    deadline: Instant,
    options: ServeOptions,
    request_limit: NonZeroUsize,
    mut handle: impl FnMut(Request) -> F,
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
        for served in 0..request_limit.get() {
            let (id, request) = loop {
                let Some(effects) = input
                    .next_or_eof(clock, deadline, |frame| session.observe(frame))
                    .await?
                else {
                    return if served > 0 && session.idle() {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    };
                };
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
            write_response(
                &mut input,
                &mut writer,
                clock,
                deadline,
                &mut session,
                id,
                response,
            )
            .await?;
        }
        Ok(())
    })
    .await
    {
        TimeoutResult::Value(result) => result,
        TimeoutResult::Elapsed => Err(io::ErrorKind::TimedOut.into()),
    }
}

async fn write_response(
    input: &mut Input<impl AsyncRead>,
    writer: &mut impl AsyncWrite,
    clock: &impl Clock,
    deadline: Instant,
    session: &mut ServerConnection,
    id: StreamId,
    response: Response,
) -> io::Result<()> {
    check_deadline(clock, deadline)?;
    let head = session
        .start_response(id, &response)
        .map_err(invalid_session)?;
    write_all(writer, &head).await?;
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
            write_controls(writer, &effects.controls).await?;
            if effects.reset == Some(id) {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
        } else {
            let head = session.data_header(id, count).map_err(invalid_session)?;
            let end = offset + count as usize;
            write_data(writer, head, &response.body[offset..end]).await?;
            offset = end;
        }
    }
    Ok(())
}
