use http_lattice_model::Response;

use crate::{Header, Kind, StreamId, WindowUpdate};

/// Opening frames and original body allocation for one request.
#[derive(Debug)]
pub struct OpenedRequest {
    /// Allocated stream identifier.
    pub stream: StreamId,
    /// Encoded HEADERS and any CONTINUATION frames in wire order.
    pub headers: Vec<u8>,
    /// Original request body; send using the session's DATA credit.
    pub body: Vec<u8>,
}

/// A control frame to emit before processing more input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Acknowledge peer SETTINGS.
    SettingsAck,
    /// Acknowledge peer PING.
    PingAck([u8; 8]),
    /// Return inbound credit.
    Window(WindowUpdate),
    /// Reset an active stream.
    Reset {
        /// Stream identifier.
        stream: StreamId,
        /// HTTP/2 wire error code.
        code: u32,
    },
}

impl Control {
    /// Appends the complete small control frame to an existing buffer.
    pub fn encode(self, output: &mut Vec<u8>) {
        let zero = StreamId::new(0).unwrap();
        let (kind, flags, stream, bytes, length) = match self {
            Self::SettingsAck => (Kind::SETTINGS, 1, zero, [0; 8], 0),
            Self::PingAck(bytes) => (Kind::PING, 1, zero, bytes, 8),
            Self::Window(update) => {
                let mut bytes = [0; 8];
                bytes[..4].copy_from_slice(&update.increment.to_be_bytes());
                (Kind::WINDOW_UPDATE, 0, update.stream, bytes, 4)
            }
            Self::Reset { stream, code } => {
                let mut bytes = [0; 8];
                bytes[..4].copy_from_slice(&code.to_be_bytes());
                (Kind::RST_STREAM, 0, stream, bytes, 4)
            }
        };
        output.extend_from_slice(
            &Header::new(length as u32, kind, flags, stream)
                .unwrap()
                .encode(),
        );
        output.extend_from_slice(&bytes[..length]);
    }
}

/// Application notification; responses transfer ownership of the body.
#[derive(Debug)]
pub enum Event {
    /// Complete HTTP response.
    Response {
        /// Stream identifier.
        stream: StreamId,
        /// Validated response.
        response: Response,
    },
    /// Peer reset the stream.
    Reset {
        /// Stream identifier.
        stream: StreamId,
        /// Peer error code.
        code: u32,
    },
    /// GOAWAY excluded this stream. No automatic replay.
    Unprocessed {
        /// Stream identifier.
        stream: StreamId,
    },
    /// Peer is draining the connection.
    Goaway {
        /// Last processed stream.
        last: StreamId,
        /// Peer error code.
        code: u32,
    },
}

/// Per-frame control output and events. GOAWAY is bounded by active streams.
#[derive(Debug, Default)]
pub struct Effects {
    /// Control frames to emit in order.
    pub controls: Vec<Control>,
    /// Application events.
    pub events: Vec<Event>,
}

impl Effects {
    pub(super) fn update(&mut self, update: Option<WindowUpdate>) {
        if let Some(update) = update {
            self.controls.push(Control::Window(update));
        }
    }
}
