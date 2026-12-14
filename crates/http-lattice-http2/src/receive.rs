//! Receive-side DATA accounting. Credit is returned only after consumption.

use std::collections::HashMap;

use crate::{DEFAULT_WINDOW, Error, MAX_WINDOW, StreamId};

/// A nonzero WINDOW_UPDATE to emit on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowUpdate {
    /// Target stream; zero means connection.
    pub stream: StreamId,
    /// Credit increment.
    pub increment: u32,
}

#[derive(Debug)]
struct Window {
    credit: u32,
    held: u32,
}

impl Window {
    fn new(credit: u32) -> Self {
        Self { credit, held: 0 }
    }

    fn debit(&mut self, count: u32) {
        self.credit -= count;
        self.held += count;
    }

    fn release(&mut self, count: u32) {
        self.held -= count;
        self.credit += count;
    }
}

/// Bounded inbound windows with explicit consumed-byte accounting.
/// The initial stream window is fixed for this instance. The connection
/// window starts at 65,535; this primitive does not negotiate local
/// SETTINGS changes. The caller must emit returned updates exactly once
/// before permitting the peer to use the returned credit.
pub struct ReceiveWindows {
    connection: Window,
    initial: u32,
    streams: HashMap<StreamId, Window>,
    limit: usize,
}

impl ReceiveWindows {
    /// Creates inbound windows with the advertised initial stream size.
    pub fn new(max_streams: usize, initial: u32) -> Result<Self, Error> {
        if initial > MAX_WINDOW {
            return Err(Error::FlowControl);
        }
        Ok(Self {
            connection: Window::new(DEFAULT_WINDOW),
            initial,
            streams: HashMap::new(),
            limit: max_streams,
        })
    }

    /// Registers an opened stream.
    pub fn open(&mut self, stream: StreamId) -> Result<(), Error> {
        if stream.is_connection()
            || self.streams.len() >= self.limit
            || self.streams.contains_key(&stream)
        {
            return Err(Error::Protocol);
        }
        self.streams.insert(stream, Window::new(self.initial));
        Ok(())
    }

    /// Remaining connection receive credit.
    pub const fn connection(&self) -> u32 {
        self.connection.credit
    }

    /// Remaining stream receive credit.
    pub fn stream(&self, stream: StreamId) -> Option<u32> {
        self.streams.get(&stream).map(|window| window.credit)
    }

    /// Debits the entire DATA payload, including pad length and padding.
    /// On failure no state is changed. The driver determines error scope.
    pub fn receive(&mut self, stream: StreamId, count: u32) -> Result<(), Error> {
        let window = self.streams.get_mut(&stream).ok_or(Error::Protocol)?;
        if count > self.connection.credit || count > window.credit {
            return Err(Error::FlowControl);
        }
        self.connection.debit(count);
        window.debit(count);
        Ok(())
    }

    /// Returns consumed or discarded payload credit. Padding can be
    /// released immediately; application bytes must first be consumed.
    /// A zero release produces no update. Over-release is rejected.
    pub fn release(
        &mut self,
        stream: StreamId,
        count: u32,
    ) -> Result<[Option<WindowUpdate>; 2], Error> {
        let window = self.streams.get_mut(&stream).ok_or(Error::Protocol)?;
        if count > window.held {
            return Err(Error::FlowControl);
        }
        if count == 0 {
            return Ok([None, None]);
        }
        window.release(count);
        self.connection.release(count);
        Ok([
            Some(WindowUpdate {
                stream: StreamId::new(0).expect("connection id"),
                increment: count,
            }),
            Some(WindowUpdate {
                stream,
                increment: count,
            }),
        ])
    }

    /// Retires a stream and releases any discarded unread payload to the
    /// connection only. No stream WINDOW_UPDATE is emitted after retirement.
    /// The caller must have discarded all outstanding application bytes.
    pub fn close(&mut self, stream: StreamId) -> Result<Option<WindowUpdate>, Error> {
        let window = self.streams.remove(&stream).ok_or(Error::Protocol)?;
        if window.held == 0 {
            return Ok(None);
        }
        self.connection.release(window.held);
        Ok(Some(WindowUpdate {
            stream: StreamId::new(0).expect("connection id"),
            increment: window.held,
        }))
    }

    /// Accounts DATA discarded on a previously reset/closed stream.
    /// Such bytes still consume connection credit. The returned update
    /// restores it; stream credit is not restored or recreated.
    pub fn discard_closed(&mut self, count: u32) -> Result<Option<WindowUpdate>, Error> {
        if count > self.connection.credit {
            return Err(Error::FlowControl);
        }
        if count == 0 {
            return Ok(None);
        }
        Ok(Some(WindowUpdate {
            stream: StreamId::new(0).expect("connection id"),
            increment: count,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_is_bounded_and_close_restores_connection_only() {
        let id = StreamId::new(1).unwrap();
        let mut windows = ReceiveWindows::new(1, 100).unwrap();
        windows.open(id).unwrap();
        windows.receive(id, 80).unwrap();
        assert_eq!(windows.stream(id), Some(20));
        assert_eq!(windows.connection(), DEFAULT_WINDOW - 80);
        assert_eq!(windows.receive(id, 21), Err(Error::FlowControl));
        assert_eq!(windows.release(id, 81), Err(Error::FlowControl));
        let updates = windows.release(id, 30).unwrap();
        assert_eq!(updates[0].unwrap().increment, 30);
        assert_eq!(updates[1].unwrap().stream, id);
        assert_eq!(windows.stream(id), Some(50));
        assert_eq!(windows.close(id).unwrap().unwrap().increment, 50);
        assert_eq!(windows.connection(), DEFAULT_WINDOW);
        assert_eq!(windows.stream(id), None);
    }

    #[test]
    fn connection_limit_is_shared_between_streams() {
        let mut windows = ReceiveWindows::new(2, DEFAULT_WINDOW).unwrap();
        let a = StreamId::new(1).unwrap();
        let b = StreamId::new(3).unwrap();
        windows.open(a).unwrap();
        windows.open(b).unwrap();
        windows.receive(a, DEFAULT_WINDOW).unwrap();
        assert_eq!(windows.receive(b, 1), Err(Error::FlowControl));
        assert_eq!(windows.discard_closed(1), Err(Error::FlowControl));
        windows.receive(b, 0).unwrap();
        windows.close(a).unwrap();
        assert_eq!(windows.discard_closed(1).unwrap().unwrap().increment, 1);
        assert_eq!(windows.connection(), DEFAULT_WINDOW);
    }
}
