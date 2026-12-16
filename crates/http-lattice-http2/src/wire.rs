//! Shared incremental frame I/O for both HTTP/2 endpoint roles.

use std::{
    io::{self, IoSlice},
    time::Instant,
};

use async_lattice::{
    io::{AsyncRead, AsyncWrite, write_all, write_all_vectored},
    runtime::timer::Clock,
};

use crate::{Control, DEFAULT_MAX_FRAME_SIZE, Frame, Header, SessionError};

const READ_CHUNK: usize = 8192;

pub(super) fn invalid_session(error: SessionError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

pub(super) fn check_deadline(clock: &impl Clock, deadline: Instant) -> io::Result<()> {
    if clock.now() >= deadline {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(())
    }
}

pub(super) struct Input<R> {
    reader: R,
    bytes: Vec<u8>,
    consumed: usize,
}

impl<R: AsyncRead> Input<R> {
    pub(super) fn new(reader: R) -> Self {
        Self {
            reader,
            bytes: Vec::with_capacity(DEFAULT_MAX_FRAME_SIZE as usize + 9 + READ_CHUNK),
            consumed: 0,
        }
    }

    async fn fill(&mut self, clock: &impl Clock, deadline: Instant) -> io::Result<bool> {
        if self.consumed != 0 {
            self.bytes.drain(..self.consumed);
            self.consumed = 0;
        }
        let before = self.bytes.len();
        let count = loop {
            check_deadline(clock, deadline)?;
            match self.reader.read_append(&mut self.bytes).await {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if self.bytes.len().checked_sub(before) != Some(count) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(count != 0)
    }

    #[cfg(feature = "server")]
    pub(super) async fn preface(
        &mut self,
        clock: &impl Clock,
        deadline: Instant,
    ) -> io::Result<&[u8]> {
        use crate::CLIENT_PREFACE;
        while self.bytes.len() < CLIENT_PREFACE.len() {
            if !self.fill(clock, deadline).await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        check_deadline(clock, deadline)?;
        self.consumed = CLIENT_PREFACE.len();
        Ok(&self.bytes[..self.consumed])
    }

    pub(super) async fn next<T>(
        &mut self,
        clock: &impl Clock,
        deadline: Instant,
        observe: impl FnMut(Frame<'_>) -> Result<T, SessionError>,
    ) -> io::Result<T> {
        self.next_or_eof(clock, deadline, observe)
            .await?
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    pub(super) async fn next_or_eof<T>(
        &mut self,
        clock: &impl Clock,
        deadline: Instant,
        mut observe: impl FnMut(Frame<'_>) -> Result<T, SessionError>,
    ) -> io::Result<Option<T>> {
        loop {
            check_deadline(clock, deadline)?;
            let remaining = &self.bytes[self.consumed..];
            if let Some((frame, suffix)) = Frame::parse(remaining, DEFAULT_MAX_FRAME_SIZE)
                .map_err(|error| invalid_session(error.into()))?
            {
                let result = observe(frame).map_err(invalid_session)?;
                self.consumed += remaining.len() - suffix.len();
                return Ok(Some(result));
            }
            if !self.fill(clock, deadline).await? {
                return if self.bytes.is_empty() {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
        }
    }
}

// Only the fixed wire header is encoded here; DATA stays in its owner.
pub(super) async fn write_data(
    writer: &mut impl AsyncWrite,
    header: Header,
    body: &[u8],
) -> io::Result<()> {
    let encoded = header.encode();
    write_all_vectored(writer, &mut [IoSlice::new(&encoded), IoSlice::new(body)]).await?;
    writer.flush().await
}

pub(super) async fn write_controls(
    writer: &mut impl AsyncWrite,
    controls: &[Control],
) -> io::Result<()> {
    if !controls.is_empty() {
        let mut bytes = Vec::new();
        for control in controls {
            control.encode(&mut bytes);
        }
        write_all(writer, &bytes).await?;
        writer.flush().await?;
    }
    Ok(())
}
