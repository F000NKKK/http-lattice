//! One-shot HTTP/3 client over an authenticated QUIC provider.
//!
//! The provider owns packet progress, TLS and ALPN selection. This initial
//! profile requires the peer control stream to arrive first and uses zero
//! dynamic QPACK capacity. It never implicitly reuses a connection or retries.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod input;
mod request;

use std::{convert::Infallible, io, net::SocketAddr, time::Instant};

use async_lattice::{
    io::{AsyncRead, write_all},
    runtime::{
        race::{Either, race},
        timer::{Clock, TimeoutResult, timeout_at},
    },
};
use http_lattice_http3_wire::{
    ControlOpening, ControlSettings, FrameRef, SETTINGS_FRAME, UnidirectionalType,
    message::{self, Event, Limits, Receiver},
    qpack,
};
use http_lattice_model::{Headers, Request, Response, Version, semantics::valid_authority};
use http_lattice_platform::HttpClient;
use quic_lattice_model::{ApplicationErrorCode, Direction, EndpointRole, StreamId, VarInt};
use quic_lattice_platform::{ClientEndpoint, Connection, ReceiveStream, SendStream};

use input::Input;
use request::RequestHead;

const NO_ERROR: u64 = 0x100;
const GENERAL: u64 = 0x101;
const INTERNAL: u64 = 0x102;
const STREAM_CREATION: u64 = 0x103;
const CRITICAL_STREAM: u64 = 0x104;
const FRAME_UNEXPECTED: u64 = 0x105;
const FRAME_ERROR: u64 = 0x106;
const LOAD: u64 = 0x107;
const ID_ERROR: u64 = 0x108;
const SETTINGS_ERROR: u64 = 0x109;
const MISSING_SETTINGS: u64 = 0x10a;
const REQUEST_CANCELLED: u64 = 0x10c;
const REQUEST_INCOMPLETE: u64 = 0x10d;
const MESSAGE_ERROR: u64 = 0x10e;
const QPACK_ERROR: u64 = 0x200;
const GOAWAY: u64 = 7;

#[derive(Debug)]
struct Failure {
    reason: io::Error,
    code: u64,
}

impl From<io::Error> for Failure {
    fn from(reason: io::Error) -> Self {
        Self {
            reason,
            code: INTERNAL,
        }
    }
}

impl From<io::ErrorKind> for Failure {
    fn from(kind: io::ErrorKind) -> Self {
        io::Error::from(kind).into()
    }
}

fn rejected(code: u64, message: &'static str) -> Failure {
    Failure {
        reason: io::Error::new(io::ErrorKind::InvalidData, message),
        code,
    }
}

fn too_large(message: &'static str) -> Failure {
    rejected(LOAD, message)
}

fn wire_error(error: http_lattice_http3_wire::WireError) -> Failure {
    use http_lattice_http3_wire::WireError as W;
    let code = match error {
        W::FrameTooLarge => LOAD,
        W::MissingSettings => MISSING_SETTINGS,
        W::UnexpectedSettings => FRAME_UNEXPECTED,
        _ => SETTINGS_ERROR,
    };
    Failure {
        reason: io::Error::new(io::ErrorKind::InvalidData, error),
        code,
    }
}

fn invalid_message(error: message::Error) -> Failure {
    use message::Error as M;
    let code = match error {
        M::Frame(error) => return wire_error(error),
        M::Qpack(_) => QPACK_ERROR,
        M::UnexpectedFrame(_) => FRAME_UNEXPECTED,
        M::MalformedMessage => MESSAGE_ERROR,
        M::BodyLimit => LOAD,
        M::Incomplete => REQUEST_INCOMPLETE,
        M::Closed => GENERAL,
    };
    Failure {
        reason: io::Error::new(io::ErrorKind::InvalidData, error),
        code,
    }
}

/// Limits for the one-shot driver. The caller separately sets the response
/// body limit on each execution.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Maximum frame payload buffered at once in either direction.
    pub frame: usize,
    /// Maximum encoded and decoded header size in either direction.
    pub fields: qpack::Limits,
    /// Maximum outgoing request content bytes.
    pub max_request_body: usize,
    /// Maximum entries accepted in the initial peer SETTINGS frame.
    pub peer_settings: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            frame: 32 * 1024,
            fields: qpack::Limits {
                encoded: 32 * 1024,
                decoded: 32 * 1024,
            },
            max_request_body: 1024 * 1024,
            peer_settings: 32,
        }
    }
}

/// One fixed HTTPS endpoint. `endpoint` must authenticate the server name
/// and enforce `h3` ALPN. There is no native endpoint selection here.
pub struct Http3Client<E, C> {
    endpoint: E,
    clock: C,
    remote: SocketAddr,
    server_name: String,
    authority: String,
    config: Config,
}

impl<E, C> Http3Client<E, C> {
    /// Configures the endpoint without making any connection.
    pub fn new(
        endpoint: E,
        clock: C,
        remote: SocketAddr,
        server_name: impl Into<String>,
        authority: impl Into<String>,
    ) -> Self {
        Self {
            endpoint,
            clock,
            remote,
            server_name: server_name.into(),
            authority: authority.into(),
            config: Config::default(),
        }
    }

    /// Overrides transport-neutral HTTP limits.
    #[must_use]
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }
}

impl<E: ClientEndpoint, C: Clock> HttpClient for Http3Client<E, C> {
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
            TimeoutResult::Value(value) => value,
            TimeoutResult::Elapsed => Err(io::ErrorKind::TimedOut.into()),
        }
    }
}

impl<E: ClientEndpoint, C: Clock> Http3Client<E, C> {
    async fn exchange(
        &self,
        request: Request,
        deadline: Instant,
        body: usize,
    ) -> io::Result<Response> {
        let config = self.config;
        if !valid_authority(self.authority.as_bytes())
            || self.server_name.is_empty()
            || config.frame == 0
            || config.fields.encoded == 0
            || config.fields.decoded == 0
            || config.peer_settings == 0
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let buffer_limit = config
            .frame
            .checked_add(16)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let opening = ControlOpening::new(Some(config.fields.decoded as u64))
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let head = RequestHead::new(&request, self.authority.as_bytes(), config)?;
        let connection = self
            .endpoint
            .connect(self.remote, &self.server_name, deadline)
            .await?;
        let mut connection = ConnectionUse::new(connection);
        let scope = RequestScope {
            config,
            deadline,
            buffer_limit,
            response_bytes: body,
        };
        let response = exchange_on(
            &mut connection,
            &self.clock,
            opening,
            head,
            &request.method,
            &request.body,
            scope,
        )
        .await;
        let code = response
            .as_ref()
            .map_or_else(|error| error.code, |_| NO_ERROR);
        // Keep the critical stream handles alive until after close is signalled.
        let close = connection.close(code);
        let response = response.map_err(|error| error.reason)?;
        close?;
        Ok(response)
    }
}

struct ConnectionUse<C: Connection> {
    connection: C,
    sent_control: Option<C::Send>,
    peer_control: Option<Input<C::Receive>>,
    closed: bool,
}

impl<C: Connection> ConnectionUse<C> {
    fn new(connection: C) -> Self {
        Self {
            connection,
            sent_control: None,
            peer_control: None,
            closed: false,
        }
    }

    fn close(&mut self, code: u64) -> io::Result<()> {
        self.closed = true;
        self.connection
            .close(ApplicationErrorCode::new(code).expect("known HTTP/3 error code"))
    }
}

impl<C: Connection> Drop for ConnectionUse<C> {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.close(REQUEST_CANCELLED);
        }
    }
}

#[derive(Clone, Copy)]
struct RequestScope {
    config: Config,
    deadline: Instant,
    buffer_limit: usize,
    response_bytes: usize,
}

fn expected_stream(id: StreamId, role: EndpointRole, direction: Direction) -> bool {
    id.initiator() == role && id.direction() == direction
}

async fn exchange_on<C: Connection>(
    owned: &mut ConnectionUse<C>,
    clock: &impl Clock,
    opening: ControlOpening,
    head: RequestHead<'_>,
    method: &http_lattice_model::Method,
    body: &[u8],
    scope: RequestScope,
) -> Result<Response, Failure> {
    let c = &owned.connection;
    owned.sent_control = Some(c.open_uni(scope.deadline).await?);
    let send = owned
        .sent_control
        .as_mut()
        .expect("control stream admitted");
    if !expected_stream(send.id(), EndpointRole::Client, Direction::Unidirectional) {
        return Err(rejected(
            STREAM_CREATION,
            "invalid local HTTP/3 control stream ID",
        ));
    }
    write_all(send, opening.as_bytes()).await?;
    use async_lattice::io::AsyncWrite as _;
    send.flush().await?;

    let peer = c
        .accept_uni(scope.deadline)
        .await?
        .ok_or_else(|| rejected(MISSING_SETTINGS, "no peer HTTP/3 control stream"))?;
    let peer_id = peer.id();
    owned.peer_control = Some(Input::new(peer, scope.buffer_limit));
    let peer = owned
        .peer_control
        .as_mut()
        .expect("peer control stream admitted");
    if !expected_stream(peer_id, EndpointRole::Server, Direction::Unidirectional) {
        return Err(rejected(
            STREAM_CREATION,
            "invalid peer HTTP/3 control stream ID",
        ));
    }
    let peer_limit = read_peer_settings(peer, clock, scope).await?;
    let mut goaway = None;
    // Control bytes may have arrived in the same read as SETTINGS. Process
    // them before opening any request, without waiting for more frames.
    drain_control(peer, scope.config.frame, None, &mut goaway)?;

    let head = head.encode(
        qpack::Limits {
            encoded: scope.config.fields.encoded.min(scope.config.frame),
            decoded: scope.config.fields.decoded,
        },
        peer_limit,
    )?;
    let (writer, reader) = c.open_bi(scope.deadline).await?;
    let stream = writer.id();
    if reader.id() != stream
        || !expected_stream(stream, EndpointRole::Client, Direction::Bidirectional)
    {
        return Err(rejected(
            STREAM_CREATION,
            "mismatched HTTP/3 request stream handles",
        ));
    }
    let operation = async {
        let mut upload = std::pin::pin!(request::send(writer, &head, body, scope.config.frame));
        let mut response = std::pin::pin!(read_response(
            Input::new(reader, scope.buffer_limit),
            clock,
            method,
            scope,
        ));
        // QUIC halves progress independently. An early complete response
        // is usable even if the peer is not granting more upload credit.
        match race(upload.as_mut(), response.as_mut()).await {
            Either::First(sent) => {
                sent?;
                response.await
            }
            Either::Second(response) => response,
        }
    };
    // Observe already-readable control first so a rejection cannot be
    // ignored simply because the upload can make progress on this poll.
    match race(watch_control(peer, clock, scope, stream, goaway), operation).await {
        Either::First(Err(error)) => Err(error),
        Either::First(Ok(never)) => match never {},
        Either::Second(result) => result,
    }
}

async fn read_peer_settings(
    peer: &mut Input<impl AsyncRead>,
    clock: &impl Clock,
    scope: RequestScope,
) -> Result<Option<u64>, Failure> {
    loop {
        if let Some((kind, suffix)) = UnidirectionalType::parse(peer.bytes()) {
            if kind != UnidirectionalType::Control {
                return Err(rejected(
                    STREAM_CREATION,
                    "one-shot HTTP/3 profile requires the control stream first",
                ));
            }
            peer.consume(peer.bytes().len() - suffix.len());
            break;
        }
        if !peer.more(clock, scope.deadline).await? {
            return Err(rejected(
                CRITICAL_STREAM,
                "truncated HTTP/3 control stream type",
            ));
        }
    }
    loop {
        if let Some((frame, suffix)) =
            FrameRef::parse(peer.bytes(), scope.config.frame).map_err(wire_error)?
        {
            let consumed = peer.bytes().len() - suffix.len();
            let mut state = ControlSettings::default();
            state
                .accept(frame, scope.config.peer_settings)
                .map_err(wire_error)?;
            peer.consume(consumed);
            return Ok(state
                .peer()
                .expect("accepted peer settings")
                .max_field_section_size());
        }
        if !peer.more(clock, scope.deadline).await? {
            return Err(rejected(
                CRITICAL_STREAM,
                "HTTP/3 control stream ended before SETTINGS",
            ));
        }
    }
}

fn drain_control(
    peer: &mut Input<impl AsyncRead>,
    frame_limit: usize,
    stream: Option<StreamId>,
    prior: &mut Option<u64>,
) -> Result<(), Failure> {
    while let Some((frame, suffix)) =
        FrameRef::parse(peer.bytes(), frame_limit).map_err(wire_error)?
    {
        match frame.kind() {
            GOAWAY => {
                let (id, _, tail) = VarInt::decode(frame.payload())
                    .map_err(|_| rejected(FRAME_ERROR, "invalid HTTP/3 GOAWAY payload"))?;
                if !tail.is_empty() {
                    return Err(rejected(FRAME_ERROR, "extra bytes in HTTP/3 GOAWAY"));
                }
                let id = StreamId::new(id.get()).expect("validated QUIC integer");
                if !expected_stream(id, EndpointRole::Client, Direction::Bidirectional)
                    || prior.is_some_and(|prior| id.get() > prior)
                {
                    return Err(rejected(ID_ERROR, "invalid HTTP/3 GOAWAY request ID"));
                }
                if stream.is_none_or(|stream| id.get() <= stream.get()) {
                    return Err(Failure {
                        reason: io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "HTTP/3 GOAWAY rejected the request",
                        ),
                        code: NO_ERROR,
                    });
                }
                *prior = Some(id.get());
            }
            0x0 | 0x1 | 0x2 | 0x3 | SETTINGS_FRAME | 0x5 | 0x6 | 0x8 | 0x9 | 0x0d => {
                return Err(rejected(
                    FRAME_UNEXPECTED,
                    "unexpected frame on HTTP/3 control stream",
                ));
            }
            _ => {}
        }
        peer.consume(peer.bytes().len() - suffix.len());
    }
    Ok(())
}

async fn watch_control(
    peer: &mut Input<impl AsyncRead>,
    clock: &impl Clock,
    scope: RequestScope,
    stream: StreamId,
    mut prior: Option<u64>,
) -> Result<Infallible, Failure> {
    loop {
        if clock.now() >= scope.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        drain_control(peer, scope.config.frame, Some(stream), &mut prior)?;
        if !peer.more(clock, scope.deadline).await? {
            return Err(rejected(
                CRITICAL_STREAM,
                "HTTP/3 control stream closed during exchange",
            ));
        }
    }
}

async fn read_response(
    mut input: Input<impl AsyncRead>,
    clock: &impl Clock,
    method: &http_lattice_model::Method,
    scope: RequestScope,
) -> Result<Response, Failure> {
    let mut decoder = Receiver::response(
        method,
        Limits {
            frame: scope.config.frame,
            fields: scope.config.fields,
            body: scope.response_bytes,
        },
    );
    let mut head = None;
    let mut trailers = Headers::default();
    let mut body = Vec::new();
    loop {
        if clock.now() >= scope.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some((event, suffix)) = decoder.receive(input.bytes()).map_err(invalid_message)? {
            match event {
                Event::Response { status, headers } if status.as_u16() >= 200 => {
                    head = Some((status, headers))
                }
                Event::Data(bytes) => {
                    body.try_reserve(bytes.len())
                        .map_err(|_| too_large("HTTP/3 response allocation"))?;
                    body.extend_from_slice(bytes);
                }
                Event::Trailers(fields) => trailers = fields,
                _ => {}
            }
            input.consume(input.bytes().len() - suffix.len());
        } else if !input.more(clock, scope.deadline).await? {
            decoder.finish(input.bytes()).map_err(invalid_message)?;
            let (status, headers) =
                head.ok_or_else(|| rejected(REQUEST_INCOMPLETE, "missing final HTTP/3 response"))?;
            return Ok(Response {
                version: Version::Http3,
                status,
                headers,
                trailers,
                body,
            });
        }
    }
}

#[cfg(test)]
mod tests;
