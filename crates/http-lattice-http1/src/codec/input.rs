use std::io;

use async_lattice::io::AsyncRead;

use super::invalid;

const CHUNK: usize = 8192;

pub(crate) struct Input<R> {
    reader: R,
    bytes: Vec<u8>,
    consumed: usize,
}

impl<R: AsyncRead> Input<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self {
            reader,
            bytes: Vec::new(),
            consumed: 0,
        }
    }

    async fn fill(&mut self) -> io::Result<bool> {
        if self.consumed != 0 {
            self.bytes.drain(..self.consumed);
            self.consumed = 0;
        }
        self.bytes.reserve(CHUNK);
        let before = self.bytes.len();
        let count = self.reader.read_append(&mut self.bytes).await?;
        if self.bytes.len().checked_sub(before) != Some(count) {
            return Err(invalid("invalid HTTP transport read"));
        }
        Ok(count != 0)
    }

    pub(super) async fn has_data(&mut self) -> io::Result<bool> {
        if self.consumed < self.bytes.len() {
            Ok(true)
        } else {
            self.fill().await
        }
    }

    /// Reads one CRLF-terminated line, including its delimiter in the limit.
    /// Search resumes at the incomplete suffix rather than rescanning the
    /// entire line on each partial read.
    pub(super) async fn line(&mut self, limit: usize) -> io::Result<&[u8]> {
        let mut searched = 0;
        loop {
            let rest = &self.bytes[self.consumed..];
            if let Some(index) = rest[searched..].windows(2).position(|w| w == b"\r\n") {
                let length = searched + index;
                if length + 2 > limit {
                    return Err(invalid("HTTP line exceeds limit"));
                }
                let start = self.consumed;
                self.consumed += length + 2;
                return Ok(&self.bytes[start..start + length]);
            }
            if rest.len() >= limit {
                return Err(invalid("HTTP line exceeds limit"));
            }
            searched = rest.len().saturating_sub(1);
            if !self.fill().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    pub(super) async fn exact(&mut self, mut count: usize, out: &mut Vec<u8>) -> io::Result<()> {
        while count != 0 {
            if self.consumed == self.bytes.len() && !self.fill().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let take = count.min(self.bytes.len() - self.consumed);
            out.extend_from_slice(&self.bytes[self.consumed..self.consumed + take]);
            self.consumed += take;
            count -= take;
        }
        Ok(())
    }

    pub(super) fn prepare_for_idle(&mut self) -> bool {
        if self.consumed != self.bytes.len() {
            return false;
        }
        self.bytes.clear();
        self.consumed = 0;
        if self.bytes.capacity() > CHUNK * 2 {
            self.bytes.shrink_to(CHUNK);
        }
        true
    }

    pub(super) async fn read_until_eof(
        &mut self,
        limit: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        loop {
            let rest = &self.bytes[self.consumed..];
            if rest.len() > limit - out.len() {
                return Err(invalid("HTTP body exceeds limit"));
            }
            out.extend_from_slice(rest);
            self.consumed = self.bytes.len();
            if !self.fill().await? {
                return Ok(());
            }
        }
    }
}
