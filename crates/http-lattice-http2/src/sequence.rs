use crate::{Error, Header, Kind, StreamId};

/// Tracks the mandatory uninterrupted HEADERS/PUSH_PROMISE continuation
/// sequence. It does not own stream lifecycle or compressed bytes.
#[derive(Debug, Default)]
pub struct HeaderSequence {
    pending: Option<StreamId>,
}

impl HeaderSequence {
    /// Observes a validated frame header. Any interleaved or unexpected
    /// CONTINUATION is a connection-level protocol failure.
    pub fn observe(&mut self, header: Header) -> Result<(), Error> {
        if let Some(stream) = self.pending {
            if header.kind() != Kind::CONTINUATION || header.stream() != stream {
                return Err(Error::Protocol);
            }
            if header.has(4) {
                self.pending = None;
            }
        } else {
            match header.kind() {
                Kind::CONTINUATION => return Err(Error::Protocol),
                Kind::HEADERS | Kind::PUSH_PROMISE if !header.has(4) => {
                    self.pending = Some(header.stream());
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Stream whose field block is incomplete, if any.
    pub const fn pending(&self) -> Option<StreamId> {
        self.pending
    }
}
