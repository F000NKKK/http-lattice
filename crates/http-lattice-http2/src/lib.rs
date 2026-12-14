//! HTTP/2 wire primitives. Connection and stream state are separate layers.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "client")]
mod client;
mod connection;
mod flow;
mod frame;
mod message;
mod receive;
mod sequence;
pub mod server;
mod settings;
mod stream;
#[cfg(any(feature = "client", feature = "server"))]
mod wire;

#[cfg(feature = "client")]
pub use client::Http2Client;
#[cfg(feature = "client")]
pub use http_lattice_platform::TcpProvider;

pub use connection::{
    ClientConnection, Config, Control, Effects, Event, OpenedRequest, SessionError,
};
pub use flow::{DEFAULT_WINDOW, MAX_WINDOW, SendWindows};
pub use frame::{Error, Frame, Header, Kind, Setting, Settings, StreamId};
pub use http_lattice_hpack as hpack;
pub use message::Scheme;
pub use receive::{ReceiveWindows, WindowUpdate};
pub use sequence::HeaderSequence;
pub use settings::{PeerSettings, SettingsAction, SettingsExchange};
pub use stream::{ClientStreams, StreamError, StreamState};

/// Initial HTTP/2 client connection preface.
pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Initial maximum frame payload, before SETTINGS negotiation.
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;
/// Largest representable frame payload.
pub const MAX_FRAME_SIZE: u32 = 16_777_215;

#[cfg(test)]
mod tests;
