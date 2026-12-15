use std::io;

use async_lattice::io::{AsyncWrite, write_all_vectored};
use http_lattice_http3_wire::{DATA_FRAME, FrameHeader, HEADERS_FRAME, qpack};
use http_lattice_model::{
    Request,
    semantics::{authority, content_length, valid_multiplexed_field},
};
use quic_lattice_platform::SendStream;

use crate::{Config, Failure, too_large};

pub(super) struct RequestHead<'a> {
    fields: Vec<qpack::Field<'a>>,
    length: String,
}

impl<'a> RequestHead<'a> {
    pub(super) fn new(request: &'a Request, expected: &[u8], config: Config) -> io::Result<Self> {
        // Validate before opening a QUIC connection. Do not retry a request
        // or silently repair conflicting Content-Length values.
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTP/3 request");
        let host = authority(&request.headers).map_err(|_| invalid())?;
        if !host.eq_ignore_ascii_case(expected)
            || request.method.as_str() == "CONNECT"
            || content_length(&request.headers)
                .map_err(|_| invalid())?
                .is_some_and(|length| length != request.body.len())
            || request.body.len() > config.max_request_body
        {
            return Err(invalid());
        }
        let mut fields = Vec::new();
        let mut budget = config.fields.decoded;
        for (name, value) in [
            (b":method".as_slice(), request.method.as_str().as_bytes()),
            (b":scheme", b"https"),
            (b":authority", host),
            (b":path", request.target.as_str().as_bytes()),
        ] {
            charge(&mut budget, name, value).map_err(|_| invalid())?;
            fields.push(qpack::Field::new(name, value, false));
        }
        for field in request.headers.iter() {
            let name = field.name().as_bytes();
            let value = field.value();
            if !valid_multiplexed_field(name, value, true) || matches!(name, b"expect" | b"trailer")
            {
                return Err(invalid());
            }
            if matches!(name, b"host" | b"content-length") {
                continue;
            }
            charge(&mut budget, name, value).map_err(|_| invalid())?;
            let sensitive = matches!(name, b"authorization" | b"proxy-authorization" | b"cookie");
            fields.push(qpack::Field::new(name, value, sensitive));
        }
        let length = request.body.len().to_string();
        charge(&mut budget, b"content-length", length.as_bytes()).map_err(|_| invalid())?;
        Ok(Self { fields, length })
    }

    pub(super) fn encode(
        self,
        configured: qpack::Limits,
        peer_limit: Option<u64>,
    ) -> Result<Vec<u8>, Failure> {
        let Self { fields, length } = self;
        let length = qpack::Field::new(b"content-length", length.as_bytes(), false);
        let peer_limit = peer_limit
            .and_then(|limit| usize::try_from(limit).ok())
            .unwrap_or(usize::MAX);
        let mut wire = Vec::new();
        qpack::encode_fields(
            &mut wire,
            fields.iter().chain(std::iter::once(&length)),
            qpack::Limits {
                encoded: configured.encoded,
                decoded: configured.decoded.min(peer_limit),
            },
        )
        .map_err(|_| too_large("HTTP/3 request exceeds field section limit"))?;
        Ok(wire)
    }
}

fn charge(left: &mut usize, name: &[u8], value: &[u8]) -> Result<(), ()> {
    *left = left
        .checked_sub(32)
        .and_then(|n| n.checked_sub(name.len()))
        .and_then(|n| n.checked_sub(value.len()))
        .ok_or(())?;
    Ok(())
}

pub(super) async fn send(
    mut stream: impl SendStream,
    headers: &[u8],
    body: &[u8],
    max_frame: usize,
) -> Result<(), Failure> {
    write_frame(&mut stream, HEADERS_FRAME, headers).await?;
    for bytes in body.chunks(max_frame.min(16 * 1024)) {
        write_frame(&mut stream, DATA_FRAME, bytes).await?;
    }
    stream.finish().await.map_err(Into::into)
}

async fn write_frame(
    stream: &mut impl AsyncWrite,
    kind: u64,
    contents: &[u8],
) -> Result<(), Failure> {
    let head = FrameHeader::encode(kind, contents.len() as u64)
        .map_err(|_| too_large("HTTP/3 outgoing frame"))?;
    write_all_vectored(
        stream,
        &mut [
            io::IoSlice::new(head.as_bytes()),
            io::IoSlice::new(contents),
        ],
    )
    .await?;
    Ok(())
}
