use http_lattice_model::{Method, Request, Response};

use super::{RequestHead, ServerMessageCodec};
use crate::{
    CLIENT_PREFACE, Config, Control, DEFAULT_WINDOW, Error, Frame, Header, HeaderSequence, Kind,
    ReceiveWindows, Scheme, SendWindows, SessionError, Setting, SettingsAction, SettingsExchange,
    StreamId, frame::encode_header_frames,
};

/// Events and control frames from one received frame.
#[derive(Debug, Default)]
pub struct ServerEffects {
    /// Control frames to send in order before further input.
    pub controls: Vec<Control>,
    /// A complete request delivered once to the application.
    pub request: Option<(StreamId, Request)>,
    /// The peer reset the active stream; discard its application work.
    pub reset: Option<StreamId>,
}

enum Phase {
    Headers { block: Vec<u8>, end: bool },
    Body { head: RequestHead, bytes: Vec<u8> },
    AwaitingResponse(Method),
    Responding { remaining: usize },
}

struct Active {
    id: StreamId,
    phase: Phase,
}

/// Sans-I/O protocol state for sequential HTTP/2 server exchanges.
/// Supports one active stream at a time; opening an overlapping stream,
/// trailers and push are not supported. The caller owns sockets and deadlines.
/// After an inbound protocol failure the connection must be closed.
pub struct ServerConnection {
    codec: ServerMessageCodec,
    scheme: Scheme,
    body_limit: usize,
    max_header_block: usize,
    settings: SettingsExchange,
    send: SendWindows,
    receive: ReceiveWindows,
    sequence: HeaderSequence,
    active: Option<Active>,
    last_opened: u32,
    draining: bool,
    failed: bool,
}

impl ServerConnection {
    /// Accepts the complete HTTP/2 connection magic and returns initial SETTINGS.
    /// The first subsequent peer frame must be non-ACK SETTINGS.
    pub fn new(
        preface: &[u8],
        scheme: Scheme,
        config: Config,
        body_limit: usize,
    ) -> Result<(Self, Vec<u8>), SessionError> {
        if preface != CLIENT_PREFACE || config.max_streams == 0 {
            return Err(Error::Protocol.into());
        }
        let mut settings = SettingsExchange::for_server();
        settings.sent()?;
        let mut wire = Header::new(12, Kind::SETTINGS, 0, StreamId::new(0).unwrap())?
            .encode()
            .to_vec();
        wire.extend_from_slice(&Setting { id: 3, value: 1 }.encode());
        wire.extend_from_slice(
            &Setting {
                id: 6,
                value: config.max_header_list,
            }
            .encode(),
        );
        let max_header_block = config.max_header_block;
        Ok((
            Self {
                codec: ServerMessageCodec::new(config),
                scheme,
                body_limit,
                max_header_block,
                settings,
                send: SendWindows::new(1),
                receive: ReceiveWindows::new(1, DEFAULT_WINDOW)?,
                sequence: HeaderSequence::default(),
                active: None,
                last_opened: 0,
                draining: false,
                failed: false,
            },
            wire,
        ))
    }

    #[cfg(feature = "server")]
    pub(super) fn idle(&self) -> bool {
        self.active.is_none()
    }

    /// Processes one complete frame.
    pub fn observe(&mut self, frame: Frame<'_>) -> Result<ServerEffects, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        let result = self.observe_frame(frame);
        self.failed = result.is_err();
        result
    }

    fn observe_frame(&mut self, frame: Frame<'_>) -> Result<ServerEffects, SessionError> {
        let header = frame.header();
        let id = header.stream();
        self.sequence.observe(header)?;
        let mut effects = ServerEffects::default();
        match self.settings.observe(frame, &mut self.send)? {
            SettingsAction::Acknowledge => {
                effects.controls.push(Control::SettingsAck);
                return Ok(effects);
            }
            SettingsAction::Acknowledged => return Ok(effects),
            SettingsAction::None => {}
        }
        match header.kind() {
            Kind::HEADERS => {
                if self.draining
                    || self.active.is_some()
                    || id.get() <= self.last_opened
                    || id.get().is_multiple_of(2)
                {
                    return Err(Error::Protocol.into());
                }
                self.send.open(id)?;
                self.receive.open(id)?;
                self.last_opened = id.get();
                self.active = Some(Active {
                    id,
                    phase: Phase::Headers {
                        block: Vec::new(),
                        end: header.has(1),
                    },
                });
                self.add_head(frame, &mut effects)?;
            }
            Kind::CONTINUATION => self.add_head(frame, &mut effects)?,
            Kind::DATA => {
                if self.active.as_ref().is_none_or(|active| active.id != id) {
                    if id.get() <= self.last_opened && !id.get().is_multiple_of(2) {
                        if let Some(update) = self.receive.discard_closed(header.length())? {
                            effects.controls.push(Control::Window(update));
                        }
                        return Ok(effects);
                    }
                    return Err(Error::Protocol.into());
                }
                self.receive.receive(id, header.length())?;
                let data = frame.data()?;
                let Phase::Body { head, bytes } = &mut self.active.as_mut().unwrap().phase else {
                    return Err(Error::Protocol.into());
                };
                if data.len() > self.body_limit - bytes.len() {
                    return Err(SessionError::Limit);
                }
                if head
                    .content_length()
                    .is_some_and(|limit| data.len() > limit - bytes.len())
                {
                    return Err(SessionError::Message);
                }
                bytes.extend_from_slice(data);
                // The connection copies into a strictly bounded message buffer;
                // padding and the consumed input frame no longer occupy I/O credit.
                effects.controls.extend(
                    self.receive
                        .release(id, header.length())?
                        .into_iter()
                        .flatten()
                        .map(Control::Window),
                );
                if header.has(1) {
                    let Active {
                        phase: Phase::Body { head, bytes },
                        ..
                    } = self.active.take().unwrap()
                    else {
                        unreachable!()
                    };
                    self.complete(id, head, bytes, &mut effects)?;
                }
            }
            Kind::WINDOW_UPDATE => {
                if id.is_connection() || self.active.as_ref().is_some_and(|active| active.id == id)
                {
                    self.send.update(id, frame.window_increment()?)?;
                } else if id.get() > self.last_opened || id.get().is_multiple_of(2) {
                    return Err(Error::Protocol.into());
                }
            }
            Kind::RST_STREAM => {
                if self.active.as_ref().is_some_and(|active| active.id == id) {
                    self.retire(id)?;
                    effects.reset = Some(id);
                } else if id.get() > self.last_opened || id.get().is_multiple_of(2) {
                    return Err(Error::Protocol.into());
                }
            }
            Kind::PING if !header.has(1) => effects
                .controls
                .push(Control::PingAck(frame.payload().try_into().unwrap())),
            Kind::GOAWAY => self.draining = true,
            Kind::PUSH_PROMISE => return Err(Error::Protocol.into()),
            _ => {}
        }
        Ok(effects)
    }

    fn add_head(
        &mut self,
        frame: Frame<'_>,
        effects: &mut ServerEffects,
    ) -> Result<(), SessionError> {
        let fragment = frame.field_fragment()?;
        let Some(Active {
            id,
            phase: Phase::Headers { block, .. },
        }) = &mut self.active
        else {
            return Err(Error::Protocol.into());
        };
        if *id != frame.header().stream() {
            return Err(Error::Protocol.into());
        }
        if fragment.len() > self.max_header_block - block.len() {
            return Err(SessionError::Limit);
        }
        if !frame.header().has(4) {
            block.extend_from_slice(fragment);
            return Ok(());
        }
        let Active {
            id,
            phase: Phase::Headers { mut block, end },
        } = self.active.take().unwrap()
        else {
            unreachable!()
        };
        // A nonfragmented request can pass the received field block by borrow.
        let fields = if block.is_empty() {
            fragment
        } else {
            block.extend_from_slice(fragment);
            &block
        };
        let head = self
            .codec
            .decode_request_head(fields, self.scheme, self.body_limit)?;
        if end {
            self.complete(id, head, Vec::new(), effects)
        } else {
            self.active = Some(Active {
                id,
                phase: Phase::Body {
                    head,
                    bytes: Vec::new(),
                },
            });
            Ok(())
        }
    }

    fn complete(
        &mut self,
        id: StreamId,
        head: RequestHead,
        bytes: Vec<u8>,
        effects: &mut ServerEffects,
    ) -> Result<(), SessionError> {
        let request = head.finish(bytes)?;
        let method = Method::new(request.method.as_str()).map_err(|_| SessionError::Message)?;
        self.active = Some(Active {
            id,
            phase: Phase::AwaitingResponse(method),
        });
        effects.request = Some((id, request));
        Ok(())
    }

    /// Encodes the response header block for the active request. When the
    /// operation succeeds, the caller sends these bytes before response DATA.
    pub fn start_response(
        &mut self,
        id: StreamId,
        response: &Response,
    ) -> Result<Vec<u8>, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        let Some(Active {
            id: active_id,
            phase: Phase::AwaitingResponse(method),
        }) = &self.active
        else {
            return Err(SessionError::NotReady);
        };
        if *active_id != id {
            return Err(SessionError::NotReady);
        }
        let peer = self.settings.peer();
        let limit = peer.max_header_list_size.unwrap_or(u32::MAX) as usize;
        let block = self
            .codec
            .encode_response_head_up_to(method, response, limit)?;
        let end = response.body.is_empty();
        let encoded = encode_header_frames(&block, peer.max_frame_size, id, end)?;
        if end {
            self.retire(id)?;
        } else {
            self.active = Some(Active {
                id,
                phase: Phase::Responding {
                    remaining: response.body.len(),
                },
            });
        }
        Ok(encoded)
    }

    /// Available credit for the next response DATA frame.
    pub fn available(&self, id: StreamId) -> Result<u32, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        let Some(Active {
            id: active_id,
            phase: Phase::Responding { remaining },
        }) = self.active
        else {
            return Err(SessionError::NotReady);
        };
        if active_id != id {
            return Err(SessionError::NotReady);
        }
        Ok(self
            .send
            .available(id, self.settings.peer().max_frame_size)?
            .min(u32::try_from(remaining).unwrap_or(u32::MAX)))
    }

    /// Consumes DATA credit and returns the header for the next fragment.
    /// The final nonempty fragment carries END_STREAM.
    pub fn data_header(&mut self, id: StreamId, count: u32) -> Result<Header, SessionError> {
        if count == 0 || count > self.available(id)? {
            return Err(Error::FlowControl.into());
        }
        let Phase::Responding { remaining } = &mut self.active.as_mut().unwrap().phase else {
            unreachable!()
        };
        let end = *remaining == count as usize;
        let header = Header::new(count, Kind::DATA, u8::from(end), id)?;
        self.send.consume(id, count)?;
        *remaining -= count as usize;
        if end {
            self.retire(id)?;
        }
        Ok(header)
    }

    fn retire(&mut self, id: StreamId) -> Result<(), SessionError> {
        // No held credit: DATA was either copied into the bounded body, or
        // an error made the connection terminal without further use.
        let _ = self.receive.close(id)?;
        self.send.close(id);
        self.active = None;
        Ok(())
    }
}
