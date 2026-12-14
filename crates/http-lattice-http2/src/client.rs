//! One-shot asynchronous driver for the sans-I/O client session.

use std::{io, time::Instant};

use async_lattice::{
    io::{AsyncRead, AsyncWrite, write_all},
    runtime::{
        race::{Either, race},
        timer::{Clock, TimeoutResult, timeout_at},
    },
};
use http_lattice_model::{Request, Response, semantics::authority};
use http_lattice_platform::{HttpClient, StreamProvider};

use crate::{
    ClientConnection, Config, DEFAULT_MAX_FRAME_SIZE, Effects, Event, Scheme, SessionError,
};

const READ_CHUNK: usize = 8192;

/// HTTP/2 client using a caller-owned provider and monotonic clock.
///
/// Each exchange owns its transport and exactly one request. Cleartext
/// endpoints must support HTTP/2 prior knowledge; HTTPS providers must
/// authenticate the peer and enforce h2 ALPN. There is no implicit retry,
/// upgrade, connection reuse or detached task.
pub struct Http2Client<P, C> {
    provider: P,
    clock: C,
    authority: String,
    scheme: Scheme,
    config: Config,
}

impl<P: StreamProvider, C: Clock> Http2Client<P, C> {
    /// Configures a fixed endpoint without opening a connection.
    pub fn new(provider: P, clock: C, authority: impl Into<String>, scheme: Scheme) -> Self {
        Self {
            provider,
            clock,
            authority: authority.into(),
            scheme,
            config: Config::default(),
        }
    }

    /// Overrides header limits. The driver admits only one stream.
    #[must_use]
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// Clock used by the absolute request deadline.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    async fn exchange(
        &self,
        request: Request,
        deadline: Instant,
        limit: usize,
    ) -> io::Result<Response> {
        if !authority(&request.headers)?.eq_ignore_ascii_case(self.authority.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/2 endpoint authority mismatch",
            ));
        }
        let mut config = self.config.clone();
        config.max_streams = 1;
        let (session, preface) =
            ClientConnection::new(self.authority.clone(), self.scheme, config)
                .map_err(invalid_session)?;
        let opened = self.provider.open().await?;
        let exchange = exchange(
            opened.reader,
            opened.writer,
            (session, preface),
            request,
            limit,
            &self.clock,
            deadline,
        );
        if let Some(driver) = opened.driver {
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

impl<P: StreamProvider, C: Clock> HttpClient for Http2Client<P, C> {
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

fn invalid_session(error: SessionError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn check_deadline(clock: &impl Clock, deadline: Instant) -> io::Result<()> {
    if clock.now() >= deadline {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(())
    }
}

struct Input<R> {
    reader: R,
    bytes: Vec<u8>,
    consumed: usize,
}

impl<R: AsyncRead> Input<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            bytes: Vec::with_capacity(DEFAULT_MAX_FRAME_SIZE as usize + 9 + READ_CHUNK),
            consumed: 0,
        }
    }

    async fn next(
        &mut self,
        session: &mut ClientConnection,
        clock: &impl Clock,
        deadline: Instant,
    ) -> io::Result<Effects> {
        loop {
            check_deadline(clock, deadline)?;
            let remaining = &self.bytes[self.consumed..];
            if let Some((effects, suffix)) =
                session.observe_bytes(remaining).map_err(invalid_session)?
            {
                self.consumed += remaining.len() - suffix.len();
                return Ok(effects);
            }
            if self.consumed != 0 {
                self.bytes.drain(..self.consumed);
                self.consumed = 0;
            }
            let before = self.bytes.len();
            let count = match self.reader.read_append(&mut self.bytes).await {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if self.bytes.len().checked_sub(before) != Some(count) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

async fn controls(writer: &mut impl AsyncWrite, effects: &Effects) -> io::Result<()> {
    if !effects.controls.is_empty() {
        let mut bytes = Vec::new();
        for control in &effects.controls {
            control.encode(&mut bytes);
        }
        write_all(writer, &bytes).await?;
        writer.flush().await?;
    }
    Ok(())
}

async fn exchange(
    reader: impl AsyncRead,
    mut writer: impl AsyncWrite,
    (mut session, preface): (ClientConnection, Vec<u8>),
    request: Request,
    limit: usize,
    clock: &impl Clock,
    deadline: Instant,
) -> io::Result<Response> {
    let mut input = Input::new(reader);
    write_all(&mut writer, &preface).await?;
    writer.flush().await?;
    while !session.ready() {
        let effects = input.next(&mut session, clock, deadline).await?;
        controls(&mut writer, &effects).await?;
    }
    let opened = session.open(request, limit).map_err(invalid_session)?;
    write_all(&mut writer, &opened.headers).await?;
    writer.flush().await?;
    let mut offset = 0;
    loop {
        check_deadline(clock, deadline)?;
        if offset < opened.body.len() {
            let count = session
                .available(opened.stream)
                .map_err(invalid_session)?
                .min(DEFAULT_MAX_FRAME_SIZE);
            if count != 0 {
                let header = session
                    .data_header(opened.stream, count)
                    .map_err(invalid_session)?;
                let end = offset + count as usize;
                write_all(&mut writer, &header.encode()).await?;
                write_all(&mut writer, &opened.body[offset..end]).await?;
                writer.flush().await?;
                offset = end;
                continue;
            }
        }
        let effects = input.next(&mut session, clock, deadline).await?;
        controls(&mut writer, &effects).await?;
        for event in effects.events {
            match event {
                Event::Response { stream, response } if stream == opened.stream => {
                    return Ok(response);
                }
                Event::Reset { stream, code } if stream == opened.stream => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("HTTP/2 peer reset: {code}"),
                    ));
                }
                Event::Unprocessed { stream } if stream == opened.stream => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "HTTP/2 GOAWAY excluded request",
                    ));
                }
                Event::Goaway { code, .. } if code != 0 => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("HTTP/2 GOAWAY: {code}"),
                    ));
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
