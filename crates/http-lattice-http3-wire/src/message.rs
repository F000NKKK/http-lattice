//! Incremental HTTP/3 message receive state for a bidirectional request stream.
//!
//! The QUIC driver keeps incomplete frame bytes and calls `finish` on clean
//! FIN, never on a reset. Headers are decoded with zero dynamic QPACK capacity.
//! Only origin-form HTTPS requests are supported; no CONNECT or server push.
//! This endpoint API does not retain per-field QPACK indexing flags for relays.

use core::fmt;
use http_lattice_model::{
    Header, Headers, Method, RequestTarget, StatusCode,
    semantics::{self, BodyRule},
};

use crate::{DATA_FRAME, FrameRef, HEADERS_FRAME, SETTINGS_FRAME, WireError, qpack};

mod fields;

/// Receive limits per frame, field section and complete message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum advertised payload on any frame, including extensions.
    pub frame: usize,
    /// Maximum encoded and decoded size of each field section.
    pub fields: qpack::Limits,
    /// Maximum sum of DATA frame sizes.
    pub body: usize,
}

/// One received HTTP/3 message part.
#[derive(Debug)]
pub enum Event<'a> {
    /// An initial request field section.
    Request {
        /// Validated method, excluding CONNECT.
        method: Method,
        /// Validated origin-form path and query.
        target: RequestTarget,
        /// Regular fields in wire order, with a synthesized Host if needed.
        headers: Headers,
    },
    /// A response field section, informational when its status is below 200.
    Response {
        /// Validated status code.
        status: StatusCode,
        /// Regular response fields.
        headers: Headers,
    },
    /// A slice of message content, borrowed from the input frame.
    Data(&'a [u8]),
    /// A trailing field section.
    Trailers(Headers),
    /// An unknown extension frame, ignored without changing message state.
    Unknown,
}

/// Receive failure; the driver decides the corresponding wire action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Frame header or declared frame size was rejected.
    Frame(WireError),
    /// QPACK could not decode a complete field section.
    Qpack(qpack::Error),
    /// A known frame is not allowed here or request-stream order is invalid.
    UnexpectedFrame(u64),
    /// HTTP message semantics or field syntax were invalid for this profile.
    MalformedMessage,
    /// The configured total DATA size was exceeded.
    BodyLimit,
    /// Clean FIN arrived before a final field section or inside a frame.
    Incomplete,
    /// The receive half already finished or failed.
    Closed,
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "HTTP/3 message: {self:?}")
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy)]
enum Direction {
    Request,
    Response { head: bool },
}

#[derive(Clone, Copy)]
enum State {
    Initial,
    Body { expected: Option<usize> },
    Bodyless,
    Trailers,
    Closed,
}

/// A single inbound request or response. No socket or task is owned here.
pub struct Receiver {
    direction: Direction,
    state: State,
    limits: Limits,
    bytes: usize,
}

impl Receiver {
    /// Reads the incoming request on a client-initiated bidirectional stream.
    pub const fn request(limits: Limits) -> Self {
        Self::new(Direction::Request, limits)
    }

    /// Reads the response to a request. HEAD permits length metadata but no body.
    pub fn response(request_method: &Method, limits: Limits) -> Self {
        Self::new(
            Direction::Response {
                head: request_method.as_str() == "HEAD",
            },
            limits,
        )
    }

    const fn new(direction: Direction, limits: Limits) -> Self {
        Self {
            direction,
            state: State::Initial,
            limits,
            bytes: 0,
        }
    }

    /// Reads at most one frame. `None` means the input must be retained for
    /// another read. An error permanently closes this message receiver.
    pub fn receive<'a>(&mut self, input: &'a [u8]) -> Result<Option<(Event<'a>, &'a [u8])>, Error> {
        if matches!(self.state, State::Closed) {
            return Err(Error::Closed);
        }
        let result = self.receive_frame(input);
        if result.is_err() {
            self.state = State::Closed;
        }
        result
    }

    fn receive_frame<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<Option<(Event<'a>, &'a [u8])>, Error> {
        let Some((frame, suffix)) =
            FrameRef::parse(input, self.limits.frame).map_err(Error::Frame)?
        else {
            return Ok(None);
        };
        let kind = frame.kind();
        let event = match kind {
            DATA_FRAME => self.data(frame.payload())?,
            HEADERS_FRAME => self.headers(frame.payload())?,
            // Control-only, disabled push, and frame types forbidden in HTTP/3.
            0x02 | 0x03 | SETTINGS_FRAME | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0d => {
                return Err(Error::UnexpectedFrame(kind));
            }
            _ => Event::Unknown,
        };
        Ok(Some((event, suffix)))
    }

    fn data<'a>(&mut self, data: &'a [u8]) -> Result<Event<'a>, Error> {
        let expected = match self.state {
            State::Body { expected } => expected,
            State::Bodyless => return Err(Error::MalformedMessage),
            _ => return Err(Error::UnexpectedFrame(DATA_FRAME)),
        };
        let bytes = self.bytes.checked_add(data.len()).ok_or(Error::BodyLimit)?;
        if bytes > self.limits.body {
            return Err(Error::BodyLimit);
        }
        if expected.is_some_and(|length| bytes > length) {
            return Err(Error::MalformedMessage);
        }
        self.bytes = bytes;
        Ok(Event::Data(data))
    }

    fn headers<'a>(&mut self, input: &[u8]) -> Result<Event<'a>, Error> {
        if matches!(self.state, State::Trailers) {
            return Err(Error::UnexpectedFrame(HEADERS_FRAME));
        }
        if matches!(self.state, State::Bodyless) {
            return Err(Error::MalformedMessage);
        }
        let fields = qpack::decode(input, self.limits.fields).map_err(Error::Qpack)?;
        if let State::Body { expected } = self.state {
            self.verify_length(expected)?;
            let trailers = fields::trailers(fields)?;
            self.state = State::Trailers;
            return Ok(Event::Trailers(trailers));
        }
        match self.direction {
            Direction::Request => {
                let (method, target, headers) = fields::request(fields)?;
                let expected = semantics::content_length(&headers).map_err(malformed)?;
                self.begin_body(expected)?;
                Ok(Event::Request {
                    method,
                    target,
                    headers,
                })
            }
            Direction::Response { head } => {
                let (status, headers) = fields::response(fields)?;
                let supplied = semantics::content_length(&headers).map_err(malformed)?;
                let body = semantics::response_body_rule(if head { "HEAD" } else { "" }, status);
                if body == BodyRule::Forbidden && supplied.is_some() {
                    return Err(Error::MalformedMessage);
                }
                if status.as_u16() >= 200 {
                    if body == BodyRule::Allowed && status.as_u16() != 205 {
                        self.begin_body(supplied)?;
                    } else {
                        if body == BodyRule::Allowed && supplied.is_some_and(|value| value != 0) {
                            return Err(Error::MalformedMessage);
                        }
                        self.state = State::Bodyless;
                    }
                }
                Ok(Event::Response { status, headers })
            }
        }
    }

    fn begin_body(&mut self, expected: Option<usize>) -> Result<(), Error> {
        if expected.is_some_and(|size| size > self.limits.body) {
            return Err(Error::BodyLimit);
        }
        self.state = State::Body { expected };
        Ok(())
    }

    fn verify_length(&self, expected: Option<usize>) -> Result<(), Error> {
        if expected.is_some_and(|length| self.bytes != length) {
            return Err(Error::MalformedMessage);
        }
        Ok(())
    }

    /// Finishes on a clean QUIC FIN after all complete frames were consumed.
    /// Pass the unfinished input suffix, which must be empty for success.
    pub fn finish(&mut self, remaining: &[u8]) -> Result<(), Error> {
        let state = core::mem::replace(&mut self.state, State::Closed);
        match state {
            State::Closed => Err(Error::Closed),
            _ if !remaining.is_empty() => Err(Error::Incomplete),
            State::Initial => Err(Error::Incomplete),
            State::Body { expected } => self.verify_length(expected),
            State::Bodyless | State::Trailers => Ok(()),
        }
    }
}

fn malformed(_: std::io::Error) -> Error {
    Error::MalformedMessage
}

#[cfg(test)]
mod tests;
