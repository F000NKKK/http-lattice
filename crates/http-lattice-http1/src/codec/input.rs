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
            let available = self.bytes.len() - self.consumed;
            if available != 0 {
                let take = count.min(available);
                out.extend_from_slice(&self.bytes[self.consumed..self.consumed + take]);
                self.consumed += take;
                count -= take;
                continue;
            }

            // Read directly into the final body when the reader's entire
            // allowed append range fits within the remaining message.
            // Otherwise retain read-ahead in the input buffer.
            if out.len() == out.capacity() {
                out.reserve(count.min(CHUNK));
            }
            let spare = out.capacity() - out.len();
            if spare <= count {
                let before = out.len();
                let read = self.reader.read_append(out).await?;
                if read > spare || out.len().checked_sub(before) != Some(read) {
                    return Err(invalid("invalid HTTP transport read"));
                }
                if read == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                count -= read;
            } else if !self.fill().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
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
            let remaining = limit
                .checked_sub(out.len())
                .ok_or_else(|| invalid("HTTP body exceeds limit"))?;
            if rest.len() > remaining {
                return Err(invalid("HTTP body exceeds limit"));
            }
            out.extend_from_slice(rest);
            self.consumed = self.bytes.len();

            // Reuse spare capacity in the final body when the entire
            // allowed append fits the limit. Otherwise use bounded input
            // read-ahead, including the EOF check at the exact limit.
            let spare = out.capacity() - out.len();
            if spare != 0 && spare <= limit - out.len() {
                let before = out.len();
                let read = self.reader.read_append(out).await?;
                if read > spare || out.len().checked_sub(before) != Some(read) {
                    return Err(invalid("invalid HTTP transport read"));
                }
                if read == 0 {
                    return Ok(());
                }
            } else if !self.fill().await? {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    struct Reader<'a> {
        remaining: &'a [u8],
        destination: Option<usize>,
    }

    impl AsyncRead for Reader<'_> {
        async fn read_append(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
            self.destination = Some(out.as_ptr() as usize);
            let count = self.remaining.len().min(out.capacity() - out.len());
            out.extend_from_slice(&self.remaining[..count]);
            self.remaining = &self.remaining[count..];
            Ok(count)
        }
    }

    fn immediate<T>(future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("in-memory read unexpectedly pending"),
        }
    }

    #[test]
    fn exact_reads_into_the_final_allocation() {
        let mut body = Vec::with_capacity(CHUNK);
        let capacity = body.capacity();
        let data = vec![42; capacity];
        let mut input = Input::new(Reader {
            remaining: &data,
            destination: None,
        });
        let ptr = body.as_ptr() as usize;
        immediate(input.exact(capacity, &mut body)).unwrap();
        assert_eq!(input.reader.destination, Some(ptr));
        assert_eq!(body.as_ptr() as usize, ptr);
        assert_eq!(body, data);
        assert!(input.bytes.is_empty());
    }

    #[test]
    fn exact_preserves_read_ahead_at_message_boundary() {
        let mut input = Input::new(Reader {
            remaining: b"abcNEXT\r\n",
            destination: None,
        });
        let mut body = Vec::with_capacity(CHUNK);
        immediate(input.exact(3, &mut body)).unwrap();
        assert_eq!(body, b"abc");
        assert_eq!(immediate(input.line(16)).unwrap(), b"NEXT");
    }

    #[test]
    fn close_body_reuses_final_allocation() {
        let mut body = Vec::with_capacity(CHUNK);
        let capacity = body.capacity();
        let data = vec![42; capacity / 2];
        let mut input = Input::new(Reader {
            remaining: &data,
            destination: None,
        });
        let ptr = body.as_ptr() as usize;
        immediate(input.read_until_eof(capacity, &mut body)).unwrap();
        assert_eq!(input.reader.destination, Some(ptr));
        assert_eq!(body.as_ptr() as usize, ptr);
        assert_eq!(body, data);
        assert!(input.bytes.is_empty());
    }

    #[test]
    fn close_body_checks_eof_at_exact_limit() {
        for suffix in [b"".as_slice(), b"x".as_slice()] {
            let mut body = Vec::with_capacity(3);
            body.extend_from_slice(b"abc");
            let mut input = Input::new(Reader {
                remaining: suffix,
                destination: None,
            });
            let result = immediate(input.read_until_eof(3, &mut body));
            if suffix.is_empty() {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
            assert_eq!(body, b"abc");
        }
    }

    #[test]
    fn close_body_keeps_buffered_prefix_and_reads_directly_afterward() {
        let mut body = Vec::with_capacity(CHUNK);
        let capacity = body.capacity();
        let ptr = body.as_ptr() as usize;
        let mut input = Input::new(Reader {
            remaining: b"tail",
            destination: None,
        });
        input.bytes.extend_from_slice(b"headbody");
        input.consumed = 4;
        immediate(input.read_until_eof(capacity, &mut body)).unwrap();
        assert_eq!(body, b"bodytail");
        assert_eq!(input.reader.destination, Some(ptr));
        assert_eq!(body.as_ptr() as usize, ptr);
    }

    #[test]
    fn direct_read_reports_premature_eof() {
        let mut body = Vec::with_capacity(CHUNK);
        let capacity = body.capacity();
        let mut input = Input::new(Reader {
            remaining: b"short",
            destination: None,
        });
        let error = immediate(input.exact(capacity, &mut body)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
