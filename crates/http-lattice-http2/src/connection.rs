//! Client connection engine, independent of transport and task scheduling.

use std::{collections::HashMap, fmt};

use http_lattice_model::{Request, semantics::valid_authority};

use crate::{
    CLIENT_PREFACE, ClientStreams, DEFAULT_MAX_FRAME_SIZE, DEFAULT_WINDOW, Error, Frame, Header,
    HeaderSequence, Kind, ReceiveWindows, Scheme, SendWindows, Setting, SettingsAction,
    SettingsExchange, StreamError, StreamId, StreamState, hpack, message,
};

mod control;
mod response;

pub use control::{Control, Effects, Event, OpenedRequest};
use response::Pending;

/// Session failure. Inbound failures are terminal in this initial engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// Invalid frame or flow-control state.
    Wire(Error),
    /// Invalid compression block.
    Compression(hpack::Error),
    /// Stream admission or lifecycle failure.
    Stream(StreamError),
    /// Invalid HTTP message semantics.
    Message,
    /// Configured memory or frame limit exceeded.
    Limit,
    /// The connection is not usable.
    Closed,
    /// Initial server SETTINGS has not arrived.
    NotReady,
}

impl From<Error> for SessionError {
    fn from(error: Error) -> Self {
        Self::Wire(error)
    }
}

impl From<StreamError> for SessionError {
    fn from(error: StreamError) -> Self {
        Self::Stream(error)
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP/2 session {self:?}")
    }
}

impl std::error::Error for SessionError {}

/// Local resource limits. The caller also bounds outstanding output bytes.
#[derive(Debug, Clone)]
pub struct Config {
    /// Maximum simultaneously active client streams.
    pub max_streams: usize,
    /// Maximum compressed header block in either direction.
    pub max_header_block: usize,
    /// Maximum decoded header list in either direction.
    pub max_header_list: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_streams: 32,
            max_header_block: 32 * 1024,
            max_header_list: 32 * 1024,
        }
    }
}

/// Sans-I/O client session. Feed complete validated frames in wire order;
/// emit returned control frames and request fragments in order before
/// processing further input. Any inbound error retires the connection.
/// Server push, CONNECT and automatic request replay are not supported.
pub struct ClientConnection {
    authority: String,
    scheme: Scheme,
    config: Config,
    settings: SettingsExchange,
    streams: ClientStreams,
    send: SendWindows,
    receive: ReceiveWindows,
    sequence: HeaderSequence,
    decoder: hpack::Decoder,
    partial: Vec<u8>,
    partial_end: bool,
    pending: HashMap<StreamId, Pending>,
    sending: HashMap<StreamId, usize>,
    failed: bool,
}

impl ClientConnection {
    /// Creates a session and its client magic plus initial SETTINGS.
    /// No socket is opened. The caller must send the returned preface first.
    pub fn new(
        authority: String,
        scheme: Scheme,
        config: Config,
    ) -> Result<(Self, Vec<u8>), SessionError> {
        if !valid_authority(authority.as_bytes()) || config.max_streams == 0 {
            return Err(SessionError::Message);
        }
        let mut settings = SettingsExchange::default();
        settings.sent()?;
        let mut preface = CLIENT_PREFACE.to_vec();
        let parameters = [
            Setting { id: 2, value: 0 },
            Setting {
                id: 6,
                value: config.max_header_list,
            },
        ];
        preface.extend_from_slice(
            &Header::new(12, Kind::SETTINGS, 0, StreamId::new(0).unwrap())?.encode(),
        );
        for parameter in parameters {
            preface.extend_from_slice(&parameter.encode());
        }
        let session = Self {
            authority,
            scheme,
            settings,
            streams: ClientStreams::new(config.max_streams),
            send: SendWindows::new(config.max_streams),
            receive: ReceiveWindows::new(config.max_streams, DEFAULT_WINDOW)?,
            sequence: HeaderSequence::default(),
            decoder: hpack::Decoder::new(
                4096,
                config.max_header_block,
                config.max_header_list as usize,
            ),
            partial: Vec::new(),
            partial_end: false,
            pending: HashMap::new(),
            sending: HashMap::new(),
            config,
            failed: false,
        };
        Ok((session, preface))
    }

    /// True after an inbound error has made this connection unusable.
    pub const fn failed(&self) -> bool {
        self.failed
    }

    /// True after the initial server SETTINGS has arrived.
    pub const fn ready(&self) -> bool {
        !self.failed && self.settings.received_initial()
    }

    /// Opens a request, returning encoded header frames and the original
    /// owned body. The caller sends these frames before any DATA.
    pub fn open(
        &mut self,
        request: Request,
        max_response: usize,
    ) -> Result<OpenedRequest, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        if !self.ready() {
            return Err(SessionError::NotReady);
        }
        let peer = self.settings.peer();
        let limit = peer
            .max_header_list_size
            .unwrap_or(u32::MAX)
            .min(self.config.max_header_list) as usize;
        let block = message::encode_request(
            &request,
            self.scheme,
            self.authority.as_bytes(),
            self.config.max_header_block,
            limit,
        )?;
        let end = request.body.is_empty();
        let id = self.streams.open(end, peer.max_concurrent_streams)?;
        self.send.open(id)?;
        self.receive.open(id)?;
        let max_frame = peer.max_frame_size as usize;
        let mut frames = Vec::new();
        // The request encoder always emits pseudo-fields, so block is nonempty.
        for (index, fragment) in block.chunks(max_frame).enumerate() {
            let last = (index + 1) * max_frame >= block.len();
            let kind = if index == 0 {
                Kind::HEADERS
            } else {
                Kind::CONTINUATION
            };
            let flags = (u8::from(last) * 4) | u8::from(index == 0 && end);
            frames
                .extend_from_slice(&Header::new(fragment.len() as u32, kind, flags, id)?.encode());
            frames.extend_from_slice(fragment);
        }
        self.pending
            .insert(id, Pending::new(request.method, max_response));
        if !end {
            self.sending.insert(id, request.body.len());
        }
        Ok(OpenedRequest {
            stream: id,
            headers: frames,
            body: request.body,
        })
    }

    /// Maximum DATA bytes currently permitted, including request remainder.
    pub fn available(&self, id: StreamId) -> Result<u32, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        let remaining = *self.sending.get(&id).ok_or(StreamError::State)?;
        let credit = self
            .send
            .available(id, self.settings.peer().max_frame_size)?;
        Ok(credit.min(u32::try_from(remaining).unwrap_or(u32::MAX)))
    }

    /// Reserves DATA credit and returns its wire header. The caller must
    /// send exactly count bytes from the request body after this header.
    /// END_STREAM is set automatically on the last bytes.
    pub fn data_header(&mut self, id: StreamId, count: u32) -> Result<Header, SessionError> {
        if count == 0 || count > self.available(id)? {
            return Err(SessionError::Wire(Error::FlowControl));
        }
        let remaining = self.sending.get_mut(&id).expect("checked request");
        *remaining -= count as usize;
        let end = *remaining == 0;
        self.send.consume(id, count)?;
        let state = self.streams.sent(id, end)?;
        if end {
            self.sending.remove(&id);
        }
        if state == StreamState::Closed {
            self.send.close(id);
            let update = self.receive.close(id)?;
            debug_assert!(update.is_none());
        }
        Ok(Header::new(count, Kind::DATA, u8::from(end), id)?)
    }

    /// Parses and observes one frame from a caller-owned input buffer.
    /// Incomplete input returns None without advancing session state. The
    /// returned suffix must be retained for the next call. Invalid wire
    /// input poisons the session, even before a complete payload arrives.
    pub fn observe_bytes<'a>(
        &mut self,
        bytes: &'a [u8],
    ) -> Result<Option<(Effects, &'a [u8])>, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        match Frame::parse(bytes, DEFAULT_MAX_FRAME_SIZE) {
            Ok(Some((frame, suffix))) => Ok(Some((self.observe(frame)?, suffix))),
            Ok(None) => Ok(None),
            Err(error) => {
                self.failed = true;
                Err(error.into())
            }
        }
    }

    /// Observes a complete frame and returns bounded per-frame effects.
    /// On any failure, the session is poisoned; the transport must close.
    pub fn observe(&mut self, frame: Frame<'_>) -> Result<Effects, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        let result = self.observe_inner(frame);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn observe_inner(&mut self, frame: Frame<'_>) -> Result<Effects, SessionError> {
        let header = frame.header();
        if header.length() > DEFAULT_MAX_FRAME_SIZE {
            return Err(Error::FrameSize.into());
        }
        let id = header.stream();
        self.sequence.observe(header)?;
        let mut effects = Effects::default();
        match self.settings.observe(frame, &mut self.send)? {
            SettingsAction::Acknowledge => effects.controls.push(Control::SettingsAck),
            SettingsAction::Acknowledged => return Ok(effects),
            SettingsAction::None => {}
        }
        match header.kind() {
            Kind::SETTINGS => {}
            Kind::PING if !header.has(1) => {
                effects
                    .controls
                    .push(Control::PingAck(frame.payload().try_into().unwrap()));
            }
            Kind::WINDOW_UPDATE => {
                if id.is_connection() || self.streams.state(id)? != StreamState::Closed {
                    self.send.update(id, frame.window_increment()?)?;
                }
            }
            Kind::PUSH_PROMISE => return Err(SessionError::Wire(Error::Protocol)),
            Kind::HEADERS | Kind::CONTINUATION => {
                self.fields(frame, &mut effects)?;
            }
            Kind::DATA => self.data(frame, &mut effects)?,
            Kind::RST_STREAM => {
                let state = self.streams.state(id)?;
                self.streams.reset(id)?;
                if state != StreamState::Closed {
                    self.retire(id, &mut effects)?;
                    let code = u32::from_be_bytes(frame.payload().try_into().unwrap());
                    effects.events.push(Event::Reset { stream: id, code });
                }
            }
            Kind::GOAWAY => {
                let payload = frame.payload();
                let last = u32::from_be_bytes(payload[..4].try_into().unwrap()) & 0x7fff_ffff;
                let last = StreamId::new(last).unwrap();
                let code = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                for stream in self.streams.goaway(last)? {
                    self.retire(stream, &mut effects)?;
                    effects.events.push(Event::Unprocessed { stream });
                }
                effects.events.push(Event::Goaway { last, code });
            }
            _ => {}
        }
        Ok(effects)
    }

    fn fields(&mut self, frame: Frame<'_>, effects: &mut Effects) -> Result<(), SessionError> {
        let header = frame.header();
        let id = header.stream();
        let fragment = frame.field_fragment()?;
        let first = header.kind() == Kind::HEADERS;
        if first {
            self.partial_end = header.has(1);
        }
        let end = self.partial_end;
        let fields = if first && header.has(4) {
            self.decoder.decode(fragment)
        } else {
            if fragment.len() > self.config.max_header_block - self.partial.len() {
                return Err(SessionError::Limit);
            }
            self.partial.extend_from_slice(fragment);
            if !header.has(4) {
                return Ok(());
            }
            let result = self.decoder.decode(&self.partial);
            self.partial.clear();
            result
        }
        .map_err(SessionError::Compression)?;
        match self.streams.state(id)? {
            StreamState::Closed => return Ok(()),
            StreamState::Open | StreamState::HalfClosedLocal => {}
            _ => return Err(SessionError::Stream(StreamError::State)),
        }
        let pending = self.pending.get_mut(&id).ok_or(StreamError::State)?;
        pending.fields(fields, end)?;
        if end {
            self.complete(id, effects)?;
        }
        Ok(())
    }

    fn data(&mut self, frame: Frame<'_>, effects: &mut Effects) -> Result<(), SessionError> {
        let header = frame.header();
        let id = header.stream();
        let count = header.length();
        match self.streams.state(id)? {
            StreamState::Closed => {
                effects.update(self.receive.discard_closed(count)?);
                return Ok(());
            }
            StreamState::Open | StreamState::HalfClosedLocal => {}
            _ => return Err(SessionError::Stream(StreamError::State)),
        }
        self.receive.receive(id, count)?;
        let pending = self.pending.get_mut(&id).ok_or(StreamError::State)?;
        pending.data(frame.data()?)?;
        // Bytes have been consumed into a bounded owned response, including
        // discarded padding; no unbounded application queue holds credit.
        let updates = self.receive.release(id, count)?;
        effects.update(updates[0]);
        if !header.has(1) {
            effects.update(updates[1]);
        }
        if header.has(1) {
            self.complete(id, effects)?;
        }
        Ok(())
    }

    fn complete(&mut self, id: StreamId, effects: &mut Effects) -> Result<(), SessionError> {
        let pending = self.pending.remove(&id).ok_or(StreamError::State)?;
        let response = pending.finish()?;
        if self.streams.received(id, true)? == StreamState::Closed {
            self.retire(id, effects)?;
        }
        effects.events.push(Event::Response {
            stream: id,
            response,
        });
        Ok(())
    }

    fn retire(&mut self, id: StreamId, effects: &mut Effects) -> Result<(), SessionError> {
        self.pending.remove(&id);
        self.sending.remove(&id);
        self.send.close(id);
        effects.update(self.receive.close(id)?);
        Ok(())
    }

    /// Cancels an active stream and returns its RST_STREAM and credit updates.
    pub fn cancel(&mut self, id: StreamId) -> Result<Effects, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        let state = self.streams.state(id)?;
        self.streams.reset(id)?;
        let mut effects = Effects::default();
        if state != StreamState::Closed {
            self.retire(id, &mut effects)?;
            effects.controls.push(Control::Reset {
                stream: id,
                code: 8,
            });
        }
        Ok(effects)
    }
}

#[cfg(test)]
mod tests;
