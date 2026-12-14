//! Outbound DATA credit, independent of I/O and stream lifecycle.

use std::collections::HashMap;

use crate::{Error, StreamId};

/// Default connection and stream window in bytes.
pub const DEFAULT_WINDOW: u32 = 65_535;
/// Maximum window advertised by the HTTP/2 protocol.
pub const MAX_WINDOW: u32 = 0x7fff_ffff;

/// Connection-owned outbound flow-control accounting. The stream state
/// machine decides which streams may be registered and when to remove them.
/// Signed stream windows retain debt after a SETTINGS reduction.
pub struct SendWindows {
    connection: u32,
    initial: u32,
    streams: HashMap<StreamId, i64>,
    limit: usize,
}

impl SendWindows {
    /// Creates default credit and bounds the number of registered streams.
    pub fn new(max_streams: usize) -> Self {
        Self {
            connection: DEFAULT_WINDOW,
            initial: DEFAULT_WINDOW,
            streams: HashMap::new(),
            limit: max_streams,
        }
    }

    /// Registers a new stream using the latest peer initial window.
    pub fn open(&mut self, stream: StreamId) -> Result<(), Error> {
        if stream.is_connection()
            || self.streams.len() >= self.limit
            || self.streams.contains_key(&stream)
        {
            return Err(Error::Protocol);
        }
        self.streams.insert(stream, i64::from(self.initial));
        Ok(())
    }

    /// Removes accounting for a closed stream.
    pub fn close(&mut self, stream: StreamId) {
        self.streams.remove(&stream);
    }

    /// Current connection credit.
    pub const fn connection(&self) -> u32 {
        self.connection
    }

    /// Current initial stream window for newly opened streams.
    pub const fn initial(&self) -> u32 {
        self.initial
    }

    /// Signed credit for a registered stream.
    pub fn stream(&self, stream: StreamId) -> Option<i64> {
        self.streams.get(&stream).copied()
    }

    /// Largest payload allowed by both windows and the peer frame limit.
    /// The caller includes padding and its length byte in DATA accounting.
    pub fn available(&self, stream: StreamId, max_frame: u32) -> Result<u32, Error> {
        let credit = self.stream(stream).ok_or(Error::Protocol)?;
        Ok(self.connection.min(credit.max(0) as u32).min(max_frame))
    }

    /// Debits the complete DATA payload atomically from both windows.
    /// Empty END_STREAM frames do not consume credit, even at zero window.
    pub fn consume(&mut self, stream: StreamId, bytes: u32) -> Result<(), Error> {
        let available = self.available(stream, MAX_WINDOW)?;
        if bytes > available {
            return Err(Error::FlowControl);
        }
        self.connection -= bytes;
        *self.streams.get_mut(&stream).expect("registered stream") -= i64::from(bytes);
        Ok(())
    }

    /// Applies a nonzero WINDOW_UPDATE to a connection or registered stream.
    /// Overflow leaves the previous window unchanged.
    pub fn update(&mut self, stream: StreamId, increment: u32) -> Result<(), Error> {
        if increment == 0 || increment > MAX_WINDOW {
            return Err(Error::Protocol);
        }
        if stream.is_connection() {
            self.connection = self
                .connection
                .checked_add(increment)
                .filter(|&value| value <= MAX_WINDOW)
                .ok_or(Error::FlowControl)?;
        } else {
            let credit = self.streams.get_mut(&stream).ok_or(Error::Protocol)?;
            let next = *credit + i64::from(increment);
            if next > i64::from(MAX_WINDOW) {
                return Err(Error::FlowControl);
            }
            *credit = next;
        }
        Ok(())
    }

    /// Applies SETTINGS_INITIAL_WINDOW_SIZE to every registered stream.
    /// Preflights all windows before mutating any of them. The connection
    /// credit is unaffected, including when a stream becomes negative.
    pub fn set_initial(&mut self, initial: u32) -> Result<(), Error> {
        if initial > MAX_WINDOW {
            return Err(Error::FlowControl);
        }
        let delta = i64::from(initial) - i64::from(self.initial);
        if self
            .streams
            .values()
            .any(|&credit| credit + delta > i64::from(MAX_WINDOW))
        {
            return Err(Error::FlowControl);
        }
        for credit in self.streams.values_mut() {
            *credit += delta;
        }
        self.initial = initial;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_reduction_preserves_debt_and_connection_credit() {
        let stream = StreamId::new(1).unwrap();
        let other = StreamId::new(3).unwrap();
        let mut windows = SendWindows::new(2);
        windows.open(stream).unwrap();
        windows.open(other).unwrap();
        windows.consume(stream, 60_000).unwrap();
        windows.set_initial(16_000).unwrap();
        assert_eq!(windows.stream(stream), Some(-44_000));
        assert_eq!(windows.stream(other), Some(16_000));
        assert_eq!(windows.connection(), 5535);
        assert_eq!(windows.available(stream, 16_384), Ok(0));
        assert_eq!(windows.consume(stream, 1), Err(Error::FlowControl));
        windows.consume(stream, 0).unwrap();
        windows.update(stream, 45_000).unwrap();
        assert_eq!(windows.available(stream, 16_384), Ok(1000));
        windows.consume(stream, 1000).unwrap();
        assert_eq!(windows.connection(), 4535);
    }

    #[test]
    fn overflow_and_failed_debit_do_not_change_windows() {
        let stream = StreamId::new(1).unwrap();
        let mut windows = SendWindows::new(1);
        windows.open(stream).unwrap();
        windows.update(stream, MAX_WINDOW - DEFAULT_WINDOW).unwrap();
        assert_eq!(
            windows.set_initial(DEFAULT_WINDOW + 1),
            Err(Error::FlowControl)
        );
        assert_eq!(windows.initial(), DEFAULT_WINDOW);
        assert_eq!(windows.stream(stream), Some(i64::from(MAX_WINDOW)));
        assert_eq!(windows.update(stream, 1), Err(Error::FlowControl));
        assert_eq!(
            windows.consume(stream, DEFAULT_WINDOW + 1),
            Err(Error::FlowControl)
        );
        assert_eq!(windows.connection(), DEFAULT_WINDOW);
        assert_eq!(windows.stream(stream), Some(i64::from(MAX_WINDOW)));
    }
}
