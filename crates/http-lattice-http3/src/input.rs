//! Bounded contiguous ingress; preserve unread bytes across frame boundaries.

use std::{io, time::Instant};

use async_lattice::{io::AsyncRead, runtime::timer::Clock};

use crate::{Failure, too_large};

pub(super) struct Input<R> {
    stream: R,
    bytes: Vec<u8>,
    start: usize,
    limit: usize,
}

impl<R: AsyncRead> Input<R> {
    pub(super) fn new(stream: R, limit: usize) -> Self {
        Self {
            stream,
            bytes: Vec::new(),
            start: 0,
            limit,
        }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes[self.start..]
    }

    pub(super) fn consume(&mut self, count: usize) {
        self.start += count;
        if self.start == self.bytes.len() {
            self.bytes.clear();
            self.start = 0;
        }
    }

    pub(super) async fn more(
        &mut self,
        clock: &impl Clock,
        deadline: Instant,
    ) -> Result<bool, Failure> {
        if self.start != 0 {
            self.bytes.copy_within(self.start.., 0);
            self.bytes.truncate(self.bytes.len() - self.start);
            self.start = 0;
        }
        let existing = self.bytes.len();
        if existing == self.limit {
            return Err(too_large("HTTP/3 input buffer limit"));
        }
        if self.bytes.spare_capacity_mut().is_empty() {
            self.bytes
                .try_reserve_exact((self.limit - existing).min(4096))
                .map_err(|_| too_large("HTTP/3 input allocation"))?;
        }
        loop {
            if clock.now() >= deadline {
                return Err(io::Error::from(io::ErrorKind::TimedOut).into());
            }
            match self.stream.read_append(&mut self.bytes).await {
                Err(error)
                    if error.kind() == io::ErrorKind::Interrupted
                        && self.bytes.len() == existing =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
                Ok(read)
                    if self.bytes.len().checked_sub(existing) == Some(read)
                        && self.bytes.len() <= self.limit =>
                {
                    return Ok(read != 0);
                }
                Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}
