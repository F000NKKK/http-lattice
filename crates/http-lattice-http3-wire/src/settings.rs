use std::collections::BTreeSet;

use quic_lattice_model::VarInt;

use crate::{FrameRef, SETTINGS_FRAME, WireError};

pub(crate) const MAX_FIELD_SECTION_SIZE: u64 = 0x06;

/// Supported peer settings from RFC 9114 §7.2.4 and RFC 9204 §5.
/// Unknown setting IDs are not retained.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Settings {
    max_field_section_size: Option<u64>,
    qpack_max_table_capacity: u64,
    qpack_blocked_streams: u64,
}

impl Settings {
    /// Advertised field section size; absent means there is no peer limit.
    pub const fn max_field_section_size(self) -> Option<u64> {
        self.max_field_section_size
    }

    /// Advertised maximum dynamic table capacity in bytes, default zero.
    pub const fn qpack_max_table_capacity(self) -> u64 {
        self.qpack_max_table_capacity
    }

    /// Advertised maximum number of blocked streams, default zero.
    pub const fn qpack_blocked_streams(self) -> u64 {
        self.qpack_blocked_streams
    }

    fn decode(mut input: &[u8], max_entries: usize) -> Result<Self, WireError> {
        let mut settings = Self::default();
        let mut seen = BTreeSet::new();
        while !input.is_empty() {
            if seen.len() == max_entries {
                return Err(WireError::TooManySettings);
            }
            let (id, _, rest) = VarInt::decode(input).map_err(|_| WireError::IncompleteSetting)?;
            let (value, _, rest) =
                VarInt::decode(rest).map_err(|_| WireError::IncompleteSetting)?;
            let id = id.get();
            let value = value.get();
            if !seen.insert(id) {
                return Err(WireError::DuplicateSetting(id));
            }
            match id {
                0x01 => settings.qpack_max_table_capacity = value,
                0x02..=0x05 => return Err(WireError::ReservedSetting(id)),
                MAX_FIELD_SECTION_SIZE => settings.max_field_section_size = Some(value),
                0x07 => settings.qpack_blocked_streams = value,
                _ => {}
            }
            input = rest;
        }
        Ok(settings)
    }
}

/// Tracks the one SETTINGS frame on an already-identified peer control stream.
///
/// A connection owns one instance per peer control stream. Stream creation,
/// closure and the semantics of other control frame types belong to the
/// connection layer, not this decoder.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ControlSettings {
    peer: Option<Settings>,
}

impl ControlSettings {
    /// The complete peer settings, or `None` before the first frame is accepted.
    pub const fn peer(&self) -> Option<Settings> {
        self.peer
    }

    /// Requires SETTINGS first and rejects a second SETTINGS frame.
    /// Other subsequent frames are left to the caller. Invalid settings never
    /// replace the current values. The pair budget includes unknown IDs.
    pub fn accept(&mut self, frame: FrameRef<'_>, max_entries: usize) -> Result<(), WireError> {
        match (self.peer.is_some(), frame.kind() == SETTINGS_FRAME) {
            (true, true) => Err(WireError::UnexpectedSettings),
            (true, false) => Ok(()),
            (false, false) => Err(WireError::MissingSettings),
            (false, true) => {
                self.peer = Some(Settings::decode(frame.payload(), max_entries)?);
                Ok(())
            }
        }
    }
}
