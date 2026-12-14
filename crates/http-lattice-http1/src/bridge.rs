//! Safe owned-operation bridge for Hyper's poll-based I/O interface.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use async_lattice::io::{AsyncRead, AsyncWrite, write_all};
use hyper::rt::{Read, ReadBufCursor, Write};

const CHUNK: usize = 8192;
type ReadOp<R> = Pin<Box<dyn Future<Output = (R, Vec<u8>, io::Result<usize>)> + Send>>;
type WriteOp<W> = Pin<Box<dyn Future<Output = (W, Vec<u8>, io::Result<()>)> + Send>>;

pub(super) struct Io<R, W> {
    reader: Option<R>,
    writer: Option<W>,
    read_op: Option<ReadOp<R>>,
    write_op: Option<WriteOp<W>>,
    input: Vec<u8>,
    offset: usize,
    output: Vec<u8>,
}

impl<R, W> Unpin for Io<R, W> {}

impl<R, W> Io<R, W> {
    pub(super) fn new(reader: R, writer: W) -> Self {
        Self {
            reader: Some(reader),
            writer: Some(writer),
            read_op: None,
            write_op: None,
            input: Vec::with_capacity(CHUNK),
            offset: 0,
            output: Vec::with_capacity(CHUNK),
        }
    }

    fn poll_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(op) = &mut self.write_op {
            let (writer, output, result) = std::task::ready!(op.as_mut().poll(cx));
            self.write_op = None;
            self.writer = Some(writer);
            self.output = output;
            return Poll::Ready(result);
        }
        Poll::Ready(Ok(()))
    }
}

impl<R: AsyncRead + 'static, W> Read for Io<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buffer: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.offset == this.input.len() {
            if this.read_op.is_none() {
                let mut reader = this.reader.take().expect("idle reader");
                let mut input = std::mem::take(&mut this.input);
                input.clear();
                input.reserve(CHUNK);
                this.read_op = Some(Box::pin(async move {
                    let result = reader.read_append(&mut input).await;
                    (reader, input, result)
                }));
            }
            let (reader, input, result) =
                std::task::ready!(this.read_op.as_mut().expect("pending read").as_mut().poll(cx));
            this.read_op = None;
            this.reader = Some(reader);
            this.input = input;
            this.offset = 0;
            let count = result?;
            if count != this.input.len() {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
        }
        let count = buffer.remaining().min(this.input.len() - this.offset);
        buffer.put_slice(&this.input[this.offset..this.offset + count]);
        this.offset += count;
        Poll::Ready(Ok(()))
    }
}

impl<R, W: AsyncWrite + 'static> Write for Io<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_output(cx))?;
        let count = buffer.len().min(CHUNK);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut writer = this.writer.take().expect("idle writer");
        let mut output = std::mem::take(&mut this.output);
        output.clear();
        output.extend_from_slice(&buffer[..count]);
        this.write_op = Some(Box::pin(async move {
            let result = async {
                write_all(&mut writer, &output).await?;
                writer.flush().await
            }
            .await;
            (writer, output, result)
        }));
        // Acknowledge only bytes now owned by this adapter. A subsequent
        // write or flush drives their delivery; no borrowed buffer survives.
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_output(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The enclosing one-shot exchange owns and drops the transport.
        self.get_mut().poll_output(cx)
    }
}
