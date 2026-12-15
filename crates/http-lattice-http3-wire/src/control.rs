use quic_lattice_model::VarInt;

use crate::{FrameHeader, SETTINGS_FRAME, WireError, settings::MAX_FIELD_SECTION_SIZE};

const CONTROL_STREAM_TYPE: u8 = 0;
const GREASE_SETTING: [u8; 2] = [0x21, 0];
const MAX_SETTINGS_LENGTH: usize = 1 + 8 + GREASE_SETTING.len();
const MAX_OPENING_LENGTH: usize = 1 + 2 + MAX_SETTINGS_LENGTH;

/// Type prefix of a peer-initiated HTTP/3 unidirectional stream.
///
/// The connection layer still owns stream role, creation, and shutdown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnidirectionalType {
    /// HTTP/3 control frames.
    Control,
    /// Server push; the remainder begins with its push ID.
    Push,
    /// QPACK encoder instructions.
    QpackEncoder,
    /// QPACK decoder instructions.
    QpackDecoder,
    /// Extension or reserved type, not interpreted by this codec.
    Unknown(u64),
}

impl UnidirectionalType {
    /// Parses only the type prefix, leaving the following bytes untouched.
    /// Returns `None` if the complete prefix has not arrived.
    pub fn parse(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let (kind, _, remaining) = VarInt::decode(bytes).ok()?;
        let kind = match kind.get() {
            0 => Self::Control,
            1 => Self::Push,
            2 => Self::QpackEncoder,
            3 => Self::QpackDecoder,
            unknown => Self::Unknown(unknown),
        };
        Some((kind, remaining))
    }
}

/// Initial bytes for the local unidirectional control stream.
///
/// The output contains the stream type followed by exactly one SETTINGS
/// frame. It includes a reserved no-op setting and optionally advertises a
/// field section limit. Omitted QPACK settings leave the dynamic table and
/// blocked-stream limits at zero. This does not open or close any stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlOpening {
    bytes: [u8; MAX_OPENING_LENGTH],
    len: usize,
}

impl ControlOpening {
    /// Constructs the opening without waiting for any bytes from the peer.
    /// An absent limit omits SETTINGS_MAX_FIELD_SECTION_SIZE.
    pub fn new(max_field_section_size: Option<u64>) -> Result<Self, WireError> {
        let limit = max_field_section_size
            .map(|size| VarInt::new(size).ok_or(WireError::ValueOutOfRange))
            .transpose()?;
        let mut payload = [0; MAX_SETTINGS_LENGTH];
        let mut payload_len = 0;
        if let Some(size) = limit {
            payload[0] = MAX_FIELD_SECTION_SIZE as u8;
            let spare = size
                .encode(&mut payload[1..])
                .expect("payload storage fits the largest QUIC integer");
            payload_len = MAX_SETTINGS_LENGTH - spare.len();
        }
        let end = payload_len + GREASE_SETTING.len();
        payload[payload_len..end].copy_from_slice(&GREASE_SETTING);

        let header = FrameHeader::encode(SETTINGS_FRAME, end as u64)?;
        let header = header.as_bytes();
        let body_start = 1 + header.len();
        let len = body_start + end;
        let mut bytes = [0; MAX_OPENING_LENGTH];
        bytes[0] = CONTROL_STREAM_TYPE;
        bytes[1..body_start].copy_from_slice(header);
        bytes[body_start..len].copy_from_slice(&payload[..end]);
        Ok(Self { bytes, len })
    }

    /// Bytes to write at offset zero on the local control stream.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
