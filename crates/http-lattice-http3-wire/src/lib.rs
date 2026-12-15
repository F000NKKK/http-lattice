//! HTTP/3 frame layout and initial peer settings, independent of transport.
//!
//! Frame payloads borrow the input. The caller retains stream bytes until a
//! complete frame arrives and applies its own size limit. This crate does not
//! implement a QUIC connection, dynamic QPACK or transport I/O.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod control;
pub mod message;
pub mod qpack;
mod qpack_table;
mod settings;

use core::fmt;
use quic_lattice_model::VarInt;

pub use control::{ControlOpening, UnidirectionalType};
pub use settings::{ControlSettings, Settings};

/// DATA frame type, carrying HTTP body bytes.
pub const DATA_FRAME: u64 = 0;

/// HEADERS frame type, carrying a compressed QPACK field section.
pub const HEADERS_FRAME: u64 = 1;

/// SETTINGS frame type, on an HTTP/3 control stream.
pub const SETTINGS_FRAME: u64 = 4;

/// Failure in the supported HTTP/3 framing and SETTINGS contracts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    /// An outgoing value is outside the QUIC integer range.
    ValueOutOfRange,
    /// The advertised payload exceeds the caller's receive limit.
    FrameTooLarge,
    /// The first frame on a control stream was not SETTINGS.
    MissingSettings,
    /// SETTINGS appeared again on the same control stream.
    UnexpectedSettings,
    /// A complete SETTINGS payload ended inside an identifier or value.
    IncompleteSetting,
    /// The same setting ID appeared more than once.
    DuplicateSetting(u64),
    /// The sender used an HTTP/2-only setting ID reserved in HTTP/3.
    ReservedSetting(u64),
    /// The SETTINGS frame contains more pairs than the caller permits.
    TooManySettings,
}

impl fmt::Display for WireError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValueOutOfRange => out.write_str("integer outside the HTTP/3 wire range"),
            Self::FrameTooLarge => out.write_str("HTTP/3 frame exceeds the configured limit"),
            Self::MissingSettings => {
                out.write_str("HTTP/3 control stream must start with SETTINGS")
            }
            Self::UnexpectedSettings => {
                out.write_str("second SETTINGS frame on HTTP/3 control stream")
            }
            Self::IncompleteSetting => out.write_str("incomplete HTTP/3 setting"),
            Self::DuplicateSetting(id) => write!(out, "duplicate HTTP/3 setting {id:#x}"),
            Self::ReservedSetting(id) => write!(out, "reserved HTTP/3 setting {id:#x}"),
            Self::TooManySettings => out.write_str("too many HTTP/3 settings"),
        }
    }
}

impl std::error::Error for WireError {}

/// A complete frame and its borrowed payload (RFC 9114 §7.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameRef<'a> {
    kind: u64,
    payload: &'a [u8],
}

impl<'a> FrameRef<'a> {
    /// Returns one frame and the untouched suffix, or `None` if incomplete.
    /// The payload limit is checked as soon as the length can be read.
    /// The caller treats incomplete input at a clean stream end as an error.
    /// The framing layer does not validate frame type placement or semantics.
    pub fn parse(
        input: &'a [u8],
        max_payload: usize,
    ) -> Result<Option<(Self, &'a [u8])>, WireError> {
        let Ok((kind, _, remaining)) = VarInt::decode(input) else {
            return Ok(None);
        };
        let Ok((length, _, remaining)) = VarInt::decode(remaining) else {
            return Ok(None);
        };
        let length = usize::try_from(length.get()).map_err(|_| WireError::FrameTooLarge)?;
        if length > max_payload {
            return Err(WireError::FrameTooLarge);
        }
        Ok(remaining.split_at_checked(length).map(|(payload, suffix)| {
            (
                Self {
                    kind: kind.get(),
                    payload,
                },
                suffix,
            )
        }))
    }

    /// The numerical frame type, including unknown extension types.
    pub const fn kind(self) -> u64 {
        self.kind
    }

    /// The exact payload bytes following the type and length fields.
    pub const fn payload(self) -> &'a [u8] {
        self.payload
    }
}

/// Encoded type and length; the HTTP/3 payload is kept separate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameHeader {
    bytes: [u8; 16],
    len: usize,
}

impl FrameHeader {
    /// Encodes the type and declared payload length into fixed inline storage.
    pub fn encode(kind: u64, payload_len: u64) -> Result<Self, WireError> {
        let kind = VarInt::new(kind).ok_or(WireError::ValueOutOfRange)?;
        let payload_len = VarInt::new(payload_len).ok_or(WireError::ValueOutOfRange)?;
        let mut bytes = [0; 16];
        let tail = kind
            .encode(&mut bytes)
            .and_then(|tail| payload_len.encode(tail))
            .expect("16 bytes accommodate two QUIC integers");
        let len = 16 - tail.len();
        Ok(Self { bytes, len })
    }

    /// The complete header without any payload bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
