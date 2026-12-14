//! Peer SETTINGS state and acknowledgement sequencing for either endpoint.

use crate::{DEFAULT_MAX_FRAME_SIZE, DEFAULT_WINDOW, Error, Frame, Kind, SendWindows};

/// Peer-advertised limits for outbound traffic. Unknown extension settings
/// are ignored by this base protocol state.
#[derive(Debug, PartialEq, Eq)]
pub struct PeerSettings {
    /// Maximum encoder dynamic table size.
    pub header_table_size: u32,
    /// Maximum concurrent streams, absent until advertised.
    pub max_concurrent_streams: Option<u32>,
    /// Initial outbound per-stream window.
    pub initial_window_size: u32,
    /// Maximum outbound frame payload.
    pub max_frame_size: u32,
    /// Advisory decoded field list size, absent until advertised.
    pub max_header_list_size: Option<u32>,
}

impl Default for PeerSettings {
    fn default() -> Self {
        Self {
            header_table_size: 4096,
            max_concurrent_streams: None,
            initial_window_size: DEFAULT_WINDOW,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: None,
        }
    }
}

/// Action the connection driver must take after observing a SETTINGS frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsAction {
    /// Not a SETTINGS frame.
    None,
    /// Peer settings applied; send an empty SETTINGS ACK.
    Acknowledge,
    /// Our outstanding settings were acknowledged.
    Acknowledged,
}

/// Connection preface and SETTINGS synchronization. The default is client-side.
/// The caller sends the magic preface and initial settings, and reports
/// each locally sent SETTINGS frame. Errors are connection-terminal;
/// the driver must not continue using partially applied settings.
#[derive(Default)]
pub struct SettingsExchange {
    peer: PeerSettings,
    received_initial: bool,
    awaiting_ack: usize,
    client_peer: bool,
}

impl SettingsExchange {
    /// Tracks SETTINGS received from clients at a server.
    pub fn for_server() -> Self {
        Self {
            client_peer: true,
            ..Self::default()
        }
    }

    /// Current peer limits.
    pub const fn peer(&self) -> &PeerSettings {
        &self.peer
    }

    /// Whether a non-ACK initial peer SETTINGS has arrived.
    pub const fn received_initial(&self) -> bool {
        self.received_initial
    }

    /// Number of outstanding locally sent SETTINGS frames.
    pub const fn awaiting_ack(&self) -> usize {
        self.awaiting_ack
    }

    /// Registers a locally sent non-ACK SETTINGS frame.
    pub fn sent(&mut self) -> Result<(), Error> {
        self.awaiting_ack = self.awaiting_ack.checked_add(1).ok_or(Error::Protocol)?;
        Ok(())
    }

    /// Validates the initial peer frame and applies peer SETTINGS in
    /// wire order, including per-stream flow-control changes. The first
    /// peer frame must be non-ACK SETTINGS.
    pub fn observe(
        &mut self,
        frame: Frame<'_>,
        windows: &mut SendWindows,
    ) -> Result<SettingsAction, Error> {
        let header = frame.header();
        if !self.received_initial && (header.kind() != Kind::SETTINGS || header.has(1)) {
            return Err(Error::Protocol);
        }
        if header.kind() != Kind::SETTINGS {
            return Ok(SettingsAction::None);
        }
        if header.has(1) {
            self.awaiting_ack = self.awaiting_ack.checked_sub(1).ok_or(Error::Protocol)?;
            return Ok(SettingsAction::Acknowledged);
        }
        for setting in frame.settings()? {
            match setting.id {
                1 => self.peer.header_table_size = setting.value,
                // A server must not send SETTINGS_ENABLE_PUSH.
                2 if !self.client_peer => return Err(Error::Protocol),
                3 => self.peer.max_concurrent_streams = Some(setting.value),
                4 => {
                    windows.set_initial(setting.value)?;
                    self.peer.initial_window_size = setting.value;
                }
                5 => self.peer.max_frame_size = setting.value,
                6 => self.peer.max_header_list_size = Some(setting.value),
                _ => {}
            }
        }
        self.received_initial = true;
        Ok(SettingsAction::Acknowledge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Header, Setting, StreamId};

    fn wire(kind: Kind, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut wire = Header::new(payload.len() as u32, kind, flags, StreamId::new(0).unwrap())
            .unwrap()
            .encode()
            .to_vec();
        wire.extend_from_slice(payload);
        wire
    }

    fn observe(
        state: &mut SettingsExchange,
        windows: &mut SendWindows,
        wire: &[u8],
    ) -> Result<SettingsAction, Error> {
        let (frame, _) = Frame::parse(wire, DEFAULT_MAX_FRAME_SIZE)?.unwrap();
        state.observe(frame, windows)
    }

    #[test]
    fn requires_initial_settings_and_tracks_ack() {
        let mut state = SettingsExchange::default();
        let mut windows = SendWindows::new(1);
        state.sent().unwrap();
        assert_eq!(
            observe(&mut state, &mut windows, &wire(Kind::PING, 0, &[0; 8])),
            Err(Error::Protocol)
        );
        let mut state = SettingsExchange::default();
        state.sent().unwrap();
        let settings = wire(Kind::SETTINGS, 0, &Setting { id: 4, value: 123 }.encode());
        assert_eq!(
            observe(&mut state, &mut windows, &settings),
            Ok(SettingsAction::Acknowledge)
        );
        assert_eq!(windows.initial(), 123);
        assert_eq!(state.peer().initial_window_size, 123);
        let ack = wire(Kind::SETTINGS, 1, &[]);
        assert_eq!(
            observe(&mut state, &mut windows, &ack),
            Ok(SettingsAction::Acknowledged)
        );
        assert_eq!(state.awaiting_ack(), 0);
        assert_eq!(
            observe(&mut state, &mut windows, &ack),
            Err(Error::Protocol)
        );
    }

    #[test]
    fn server_cannot_set_enable_push() {
        let mut state = SettingsExchange::default();
        let mut windows = SendWindows::new(1);
        let settings = wire(Kind::SETTINGS, 0, &Setting { id: 2, value: 0 }.encode());
        assert_eq!(
            observe(&mut state, &mut windows, &settings),
            Err(Error::Protocol)
        );
    }
}
