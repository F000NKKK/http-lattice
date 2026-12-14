//! Client-initiated stream lifecycle without server push.

use std::collections::HashMap;

use crate::StreamId;

/// Stream state for a client with server push disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// Identifier has not yet been opened.
    Idle,
    /// Both sides can send.
    Open,
    /// Client has sent END_STREAM.
    HalfClosedLocal,
    /// Peer has sent END_STREAM.
    HalfClosedRemote,
    /// Both directions ended or the stream was reset.
    Closed,
}

/// Stream lifecycle error, independent of HTTP/2 wire error mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// The identifier space is exhausted.
    Exhausted,
    /// The local or peer concurrency limit was reached.
    Capacity,
    /// GOAWAY prevents opening another stream.
    Draining,
    /// Illegal action for the current state or identifier.
    State,
    /// GOAWAY increased the last processed stream identifier.
    GoawayIncreased,
}

/// Bounded client stream registry. IDs are odd and monotonically allocated.
/// Closed streams do not require tombstones: any previously allocated odd
/// identifier not in the live map is closed. Push must be disabled through
/// SETTINGS. Header semantics and frame sequencing are separate concerns.
pub struct ClientStreams {
    last: u32,
    active: HashMap<StreamId, StreamState>,
    limit: usize,
    goaway: Option<StreamId>,
}

impl ClientStreams {
    /// Creates an empty registry with a local active-stream bound.
    pub fn new(max_streams: usize) -> Self {
        Self {
            last: 0,
            active: HashMap::new(),
            limit: max_streams,
            goaway: None,
        }
    }

    /// Number of live streams, including half-closed streams.
    pub fn len(&self) -> usize {
        self.active.len()
    }

    /// True if no live streams remain.
    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    /// State of a client stream ID. Connection zero and server-initiated
    /// even IDs are not valid client streams.
    pub fn state(&self, id: StreamId) -> Result<StreamState, StreamError> {
        let value = id.get();
        if value == 0 || value.is_multiple_of(2) {
            return Err(StreamError::State);
        }
        Ok(self
            .active
            .get(&id)
            .copied()
            .unwrap_or(if value <= self.last {
                StreamState::Closed
            } else {
                StreamState::Idle
            }))
    }

    /// Allocates the next client stream when sending its opening HEADERS.
    /// The caller must serialize allocation with frame emission and retire
    /// the connection if sending fails. IDs are never recycled.
    pub fn open(
        &mut self,
        end_stream: bool,
        peer_limit: Option<u32>,
    ) -> Result<StreamId, StreamError> {
        if self.goaway.is_some() {
            return Err(StreamError::Draining);
        }
        if self.active.len() >= self.limit
            || peer_limit.is_some_and(|limit| self.active.len() >= limit as usize)
        {
            return Err(StreamError::Capacity);
        }
        let next = if self.last == 0 { 1 } else { self.last + 2 };
        let id = StreamId::new(next).ok_or(StreamError::Exhausted)?;
        self.last = next;
        let state = if end_stream {
            StreamState::HalfClosedLocal
        } else {
            StreamState::Open
        };
        self.active.insert(id, state);
        Ok(id)
    }

    /// Checks that local DATA/HEADERS may be sent and applies END_STREAM.
    pub fn sent(&mut self, id: StreamId, end_stream: bool) -> Result<StreamState, StreamError> {
        self.advance(id, end_stream, true)
    }

    /// Checks that peer DATA/HEADERS may be received and applies END_STREAM.
    /// Call only after header-block completion and semantic validation.
    pub fn received(&mut self, id: StreamId, end_stream: bool) -> Result<StreamState, StreamError> {
        self.advance(id, end_stream, false)
    }

    fn advance(
        &mut self,
        id: StreamId,
        end_stream: bool,
        local: bool,
    ) -> Result<StreamState, StreamError> {
        let current = self.state(id)?;
        let next = match (current, local, end_stream) {
            (StreamState::Open, _, false)
            | (StreamState::HalfClosedRemote, true, false)
            | (StreamState::HalfClosedLocal, false, false) => current,
            (StreamState::Open, true, true) => StreamState::HalfClosedLocal,
            (StreamState::Open, false, true) => StreamState::HalfClosedRemote,
            (StreamState::HalfClosedRemote, true, true)
            | (StreamState::HalfClosedLocal, false, true) => StreamState::Closed,
            _ => return Err(StreamError::State),
        };
        if next == StreamState::Closed {
            self.active.remove(&id);
        } else {
            self.active.insert(id, next);
        }
        Ok(next)
    }

    /// Applies a local or remote reset. A reset on an idle stream is
    /// invalid; one on an already closed stream is harmless.
    pub fn reset(&mut self, id: StreamId) -> Result<(), StreamError> {
        if self.state(id)? == StreamState::Idle {
            return Err(StreamError::State);
        }
        self.active.remove(&id);
        Ok(())
    }

    /// Records GOAWAY, prevents new streams and retires active streams
    /// above the peer's last processed ID. The returned IDs may be eligible
    /// for a caller-controlled retry; no automatic replay is performed.
    pub fn goaway(&mut self, last: StreamId) -> Result<Vec<StreamId>, StreamError> {
        if last.get() != 0 && last.get().is_multiple_of(2) {
            return Err(StreamError::State);
        }
        if self
            .goaway
            .is_some_and(|previous| last.get() > previous.get())
        {
            return Err(StreamError::GoawayIncreased);
        }
        self.goaway = Some(last);
        let mut retired = Vec::new();
        self.active.retain(|id, _| {
            if id.get() > last.get() {
                retired.push(*id);
                false
            } else {
                true
            }
        });
        retired.sort_unstable_by_key(|id| id.get());
        Ok(retired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_close_reset_and_monotonic_ids() {
        let mut streams = ClientStreams::new(1);
        let id = streams.open(false, None).unwrap();
        assert_eq!(id.get(), 1);
        assert_eq!(streams.open(false, None), Err(StreamError::Capacity));
        assert_eq!(streams.sent(id, true), Ok(StreamState::HalfClosedLocal));
        assert_eq!(streams.sent(id, false), Err(StreamError::State));
        assert_eq!(streams.received(id, true), Ok(StreamState::Closed));
        assert!(streams.is_empty());
        assert_eq!(streams.state(id), Ok(StreamState::Closed));
        let next = streams.open(true, None).unwrap();
        assert_eq!(next.get(), 3);
        streams.reset(next).unwrap();
        assert_eq!(
            streams.reset(StreamId::new(5).unwrap()),
            Err(StreamError::State)
        );
        assert_eq!(streams.open(false, Some(0)), Err(StreamError::Capacity));
    }

    #[test]
    fn goaway_retires_unprocessed_streams_without_replay() {
        let mut streams = ClientStreams::new(3);
        let a = streams.open(true, None).unwrap();
        let b = streams.open(true, None).unwrap();
        let c = streams.open(true, None).unwrap();
        assert_eq!(streams.goaway(a).unwrap(), [b, c]);
        assert_eq!(streams.open(false, None), Err(StreamError::Draining));
        assert_eq!(streams.state(a), Ok(StreamState::HalfClosedLocal));
        assert_eq!(streams.goaway(b), Err(StreamError::GoawayIncreased));
        assert_eq!(streams.goaway(StreamId::new(0).unwrap()).unwrap(), [a]);
        assert!(streams.is_empty());
    }
}
