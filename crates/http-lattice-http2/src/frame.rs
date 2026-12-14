use std::fmt;

use crate::MAX_FRAME_SIZE;

/// Wire validation failure. A connection engine must map it to the
/// appropriate HTTP/2 connection or stream error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Invalid frame payload length.
    FrameSize,
    /// Invalid stream identifier, settings value, padding or sequence.
    Protocol,
    /// Flow-control window outside the allowed range.
    FlowControl,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP/2 {self:?}")
    }
}

impl std::error::Error for Error {}

/// A 31-bit stream identifier; zero denotes the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamId(u32);

impl StreamId {
    /// Validates a stream identifier.
    pub const fn new(value: u32) -> Option<Self> {
        if value <= 0x7fff_ffff {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Numeric identifier.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// True for connection-level frames.
    pub const fn is_connection(self) -> bool {
        self.0 == 0
    }
}

/// HTTP/2 frame kind; unrecognized types are preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind(pub u8);

impl Kind {
    /// DATA.
    pub const DATA: Self = Self(0);
    /// HEADERS.
    pub const HEADERS: Self = Self(1);
    /// PRIORITY (deprecated).
    pub const PRIORITY: Self = Self(2);
    /// RST_STREAM.
    pub const RST_STREAM: Self = Self(3);
    /// SETTINGS.
    pub const SETTINGS: Self = Self(4);
    /// PUSH_PROMISE.
    pub const PUSH_PROMISE: Self = Self(5);
    /// PING.
    pub const PING: Self = Self(6);
    /// GOAWAY.
    pub const GOAWAY: Self = Self(7);
    /// WINDOW_UPDATE.
    pub const WINDOW_UPDATE: Self = Self(8);
    /// CONTINUATION.
    pub const CONTINUATION: Self = Self(9);
}

/// Validated nine-octet frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    length: u32,
    kind: Kind,
    flags: u8,
    stream: StreamId,
}

impl Header {
    /// Constructs a header with a representable payload length.
    pub fn new(length: u32, kind: Kind, flags: u8, stream: StreamId) -> Result<Self, Error> {
        if length > MAX_FRAME_SIZE {
            return Err(Error::FrameSize);
        }
        Ok(Self {
            length,
            kind,
            flags,
            stream,
        })
    }

    /// Parses a header, ignoring the reserved bit as required on receipt.
    pub fn decode(bytes: &[u8; 9]) -> Self {
        Self {
            length: u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]),
            kind: Kind(bytes[3]),
            flags: bytes[4],
            stream: StreamId(
                u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff,
            ),
        }
    }

    /// Encodes the fixed header with reserved bit cleared.
    pub fn encode(self) -> [u8; 9] {
        let length = self.length.to_be_bytes();
        let stream = self.stream.0.to_be_bytes();
        [
            length[1],
            length[2],
            length[3],
            self.kind.0,
            self.flags,
            stream[0],
            stream[1],
            stream[2],
            stream[3],
        ]
    }

    /// Payload length excluding the header.
    pub const fn length(self) -> u32 {
        self.length
    }

    /// Frame type.
    pub const fn kind(self) -> Kind {
        self.kind
    }

    /// Raw flags; unknown flags are ignored by known frame handlers.
    pub const fn flags(self) -> u8 {
        self.flags
    }

    /// Stream identifier.
    pub const fn stream(self) -> StreamId {
        self.stream
    }

    /// True if the requested flag bit is set.
    pub const fn has(self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    fn validate(self, max_size: u32) -> Result<(), Error> {
        if self.length > max_size {
            return Err(Error::FrameSize);
        }
        match self.kind {
            Kind::DATA
            | Kind::HEADERS
            | Kind::PRIORITY
            | Kind::RST_STREAM
            | Kind::PUSH_PROMISE
            | Kind::CONTINUATION
                if self.stream.is_connection() =>
            {
                return Err(Error::Protocol);
            }
            Kind::SETTINGS | Kind::PING | Kind::GOAWAY if !self.stream.is_connection() => {
                return Err(Error::Protocol);
            }
            _ => {}
        }
        let length = self.length;
        let valid = match self.kind {
            Kind::PRIORITY => length == 5,
            Kind::RST_STREAM | Kind::WINDOW_UPDATE => length == 4,
            Kind::SETTINGS if self.has(1) => length == 0,
            Kind::SETTINGS => length.is_multiple_of(6),
            Kind::PING => length == 8,
            Kind::GOAWAY => length >= 8,
            _ => true,
        };
        if !valid {
            return Err(Error::FrameSize);
        }
        Ok(())
    }
}

/// A borrowed complete frame. Parsing does not allocate or copy payloads.
#[derive(Debug, Clone, Copy)]
pub struct Frame<'a> {
    header: Header,
    payload: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Parses a single frame and returns the unconsumed suffix. Incomplete
    /// input returns None; a malformed header is rejected before buffering
    /// the advertised payload.
    pub fn parse(bytes: &'a [u8], max_size: u32) -> Result<Option<(Self, &'a [u8])>, Error> {
        let Some(raw) = bytes.first_chunk::<9>() else {
            return Ok(None);
        };
        let header = Header::decode(raw);
        header.validate(max_size.min(MAX_FRAME_SIZE))?;
        let end = 9 + header.length as usize;
        let Some(payload) = bytes.get(9..end) else {
            return Ok(None);
        };
        let frame = Self { header, payload };
        frame.validate_payload()?;
        Ok(Some((frame, &bytes[end..])))
    }

    /// Parsed frame header.
    pub const fn header(self) -> Header {
        self.header
    }

    /// Payload including frame-specific metadata.
    pub const fn payload(self) -> &'a [u8] {
        self.payload
    }

    fn unpadded(self) -> Result<&'a [u8], Error> {
        if !self.header.has(8) {
            return Ok(self.payload);
        }
        let (&padding, data) = self.payload.split_first().ok_or(Error::Protocol)?;
        let end = data
            .len()
            .checked_sub(usize::from(padding))
            .ok_or(Error::Protocol)?;
        Ok(&data[..end])
    }

    /// DATA bytes excluding padding.
    pub fn data(self) -> Result<&'a [u8], Error> {
        if self.header.kind != Kind::DATA {
            return Err(Error::Protocol);
        }
        self.unpadded()
    }

    /// Compressed field fragment, excluding padding and priority metadata.
    pub fn field_fragment(self) -> Result<&'a [u8], Error> {
        match self.header.kind {
            Kind::HEADERS => {
                let data = self.unpadded()?;
                if self.header.has(32) {
                    let priority = data.get(..5).ok_or(Error::FrameSize)?;
                    let dependency = u32::from_be_bytes(priority[..4].try_into().unwrap());
                    if dependency & 0x7fff_ffff == self.header.stream.0 {
                        return Err(Error::Protocol);
                    }
                    Ok(&data[5..])
                } else {
                    Ok(data)
                }
            }
            Kind::CONTINUATION => Ok(self.payload),
            Kind::PUSH_PROMISE => {
                let data = self.unpadded()?;
                let id = data.get(..4).ok_or(Error::FrameSize)?;
                if u32::from_be_bytes(id.try_into().unwrap()) & 0x7fff_ffff == 0 {
                    return Err(Error::Protocol);
                }
                Ok(&data[4..])
            }
            _ => Err(Error::Protocol),
        }
    }

    /// Iterates SETTINGS entries in wire order, preserving unknown IDs.
    pub fn settings(self) -> Result<Settings<'a>, Error> {
        if self.header.kind != Kind::SETTINGS {
            return Err(Error::Protocol);
        }
        Ok(Settings(self.payload.as_chunks::<6>().0.iter()))
    }

    /// The nonzero 31-bit WINDOW_UPDATE increment.
    pub fn window_increment(self) -> Result<u32, Error> {
        if self.header.kind != Kind::WINDOW_UPDATE {
            return Err(Error::Protocol);
        }
        let increment = u32::from_be_bytes(self.payload.try_into().unwrap()) & 0x7fff_ffff;
        if increment == 0 {
            return Err(Error::Protocol);
        }
        Ok(increment)
    }

    fn validate_payload(self) -> Result<(), Error> {
        match self.header.kind {
            Kind::DATA => {
                self.data()?;
            }
            Kind::HEADERS | Kind::PUSH_PROMISE | Kind::CONTINUATION => {
                self.field_fragment()?;
            }
            Kind::PRIORITY => {
                let dependency = u32::from_be_bytes(self.payload[..4].try_into().unwrap());
                if dependency & 0x7fff_ffff == self.header.stream.0 {
                    return Err(Error::Protocol);
                }
            }
            Kind::SETTINGS => {
                for setting in self.settings()? {
                    setting.validate()?;
                }
            }
            Kind::WINDOW_UPDATE => {
                self.window_increment()?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// One SETTINGS parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    /// Identifier, including extensions.
    pub id: u16,
    /// Raw unsigned value.
    pub value: u32,
}

impl Setting {
    /// Checks base protocol ranges without applying endpoint-role rules.
    pub fn validate(self) -> Result<(), Error> {
        match self.id {
            2 if self.value > 1 => Err(Error::Protocol),
            4 if self.value > 0x7fff_ffff => Err(Error::FlowControl),
            5 if !(16_384..=MAX_FRAME_SIZE).contains(&self.value) => Err(Error::Protocol),
            _ => Ok(()),
        }
    }

    /// Six-byte wire encoding.
    pub fn encode(self) -> [u8; 6] {
        let id = self.id.to_be_bytes();
        let value = self.value.to_be_bytes();
        [id[0], id[1], value[0], value[1], value[2], value[3]]
    }
}

/// Borrowed iterator over SETTINGS parameters.
pub struct Settings<'a>(std::slice::Iter<'a, [u8; 6]>);

impl Iterator for Settings<'_> {
    type Item = Setting;

    fn next(&mut self) -> Option<Self::Item> {
        let entry = self.0.next()?;
        Some(Setting {
            id: u16::from_be_bytes(entry[..2].try_into().unwrap()),
            value: u32::from_be_bytes(entry[2..].try_into().unwrap()),
        })
    }
}

pub(crate) fn encode_header_frames(
    block: &[u8],
    max_frame: u32,
    id: StreamId,
    end: bool,
) -> Result<Vec<u8>, Error> {
    let chunks = block.chunks(max_frame as usize);
    let count = chunks.len();
    let mut frames = Vec::new();
    for (index, fragment) in chunks.enumerate() {
        let kind = if index == 0 {
            Kind::HEADERS
        } else {
            Kind::CONTINUATION
        };
        let flags = (u8::from(index + 1 == count) * 4) | u8::from(index == 0 && end);
        frames.extend_from_slice(&Header::new(fragment.len() as u32, kind, flags, id)?.encode());
        frames.extend_from_slice(fragment);
    }
    Ok(frames)
}
