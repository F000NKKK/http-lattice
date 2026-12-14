//! Strict one-shot HTTP/1 message framing.

use std::io::{self, IoSlice};

use async_lattice::io::{AsyncRead, AsyncWrite, write_all_vectored};
use http_lattice_model::{
    Header, Headers, Request, Response, StatusCode, Version,
    semantics::{
        BodyRule, authority, content_length, response_body_rule, trim_ows, validate_trailers,
    },
};

mod input;
pub(super) mod request;
pub(super) use input::Input;

const MAX_HEAD: usize = 32 * 1024;
const MAX_FIELDS: usize = 128;
const MAX_CHUNK_LINE: usize = 1024;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn append(out: &mut Vec<u8>, value: &[u8]) -> io::Result<()> {
    if value.len() > MAX_HEAD - out.len() {
        return Err(invalid("HTTP message head exceeds limit"));
    }
    out.extend_from_slice(value);
    Ok(())
}

pub(super) fn encode_request(request: &Request, persistent: bool) -> io::Result<Vec<u8>> {
    authority(&request.headers)?;
    if request.method.as_str() == "CONNECT" {
        return Err(invalid("CONNECT is not supported"));
    }
    let mut out = Vec::new();
    append(&mut out, request.method.as_str().as_bytes())?;
    append(&mut out, b" ")?;
    append(&mut out, request.target.as_str().as_bytes())?;
    append(&mut out, b" HTTP/1.1\r\n")?;
    for (index, field) in request.headers.iter().enumerate() {
        if index >= MAX_FIELDS - 2 {
            return Err(invalid("too many HTTP request fields"));
        }
        match field.name() {
            "content-length" | "connection" => continue,
            "transfer-encoding" | "upgrade" | "expect" | "trailer" => {
                return Err(invalid("unsupported HTTP request field"));
            }
            _ => {}
        }
        append(&mut out, field.name().as_bytes())?;
        append(&mut out, b": ")?;
        append(&mut out, field.value())?;
        append(&mut out, b"\r\n")?;
    }
    append(&mut out, b"content-length: ")?;
    append(&mut out, request.body.len().to_string().as_bytes())?;
    if persistent {
        append(&mut out, b"\r\n\r\n")?;
    } else {
        append(&mut out, b"\r\nconnection: close\r\n\r\n")?;
    }
    Ok(out)
}

fn field(line: &[u8]) -> io::Result<Header> {
    let colon = line
        .iter()
        .position(|&byte| byte == b':')
        .ok_or_else(|| invalid("missing HTTP field colon"))?;
    let name = &line[..colon];
    let value = &line[colon + 1..];
    let name = std::str::from_utf8(name).map_err(|_| invalid("invalid HTTP field name"))?;
    Header::new(name, trim_ows(value)).map_err(|_| invalid("invalid HTTP field"))
}

fn status(line: &[u8]) -> io::Result<(Version, StatusCode)> {
    let version = match line.get(..9) {
        Some(b"HTTP/1.1 ") => Version::Http11,
        Some(b"HTTP/1.0 ") => Version::Http10,
        _ => return Err(invalid("invalid HTTP response version")),
    };
    let code = line.get(9..12).ok_or_else(|| invalid("missing status"))?;
    if !code.iter().all(u8::is_ascii_digit)
        || line.get(12) != Some(&b' ')
        || line[13..]
            .iter()
            .any(|&b| b != b'\t' && (b < 32 || b == 127))
    {
        return Err(invalid("invalid HTTP status line"));
    }
    Ok((version, StatusCode::parse(code)?))
}

async fn fields<R: AsyncRead>(input: &mut Input<R>, mut budget: usize) -> io::Result<Headers> {
    let mut headers = Headers::default();
    for count in 0..=MAX_FIELDS {
        let line = input.line(budget).await?;
        budget -= line.len() + 2;
        if line.is_empty() {
            return Ok(headers);
        }
        if count == MAX_FIELDS {
            return Err(invalid("too many HTTP fields"));
        }
        headers.append(field(line)?);
    }
    unreachable!()
}

async fn head<R: AsyncRead>(input: &mut Input<R>) -> io::Result<(Version, StatusCode, Headers)> {
    let line = input.line(MAX_HEAD).await?;
    let remaining = MAX_HEAD - line.len() - 2;
    let (version, status) = status(line)?;
    let headers = fields(input, remaining).await?;
    Ok((version, status, headers))
}

enum Framing {
    Empty,
    Fixed(usize),
    Chunked,
    Close,
}

fn transfer_is_chunked(
    headers: &Headers,
    version: Version,
    length: Option<usize>,
) -> io::Result<bool> {
    let mut encodings = headers.values("transfer-encoding");
    let encoding = encodings.next();
    if encodings.next().is_some() || (encoding.is_some() && length.is_some()) {
        return Err(invalid("ambiguous HTTP framing"));
    }
    if encoding.is_some_and(|value| !trim_ows(value).eq_ignore_ascii_case(b"chunked"))
        || (encoding.is_some() && version == Version::Http10)
    {
        return Err(invalid("unsupported transfer encoding"));
    }
    Ok(encoding.is_some())
}

fn framing(
    method: &str,
    version: Version,
    status: StatusCode,
    headers: &Headers,
) -> io::Result<Framing> {
    let length = content_length(headers)?;
    let chunked = transfer_is_chunked(headers, version, length)?;
    let code = status.as_u16();
    if code == 101 {
        return Err(invalid("HTTP upgrade is not supported"));
    }
    match response_body_rule(method, status) {
        BodyRule::Forbidden => {
            if length.is_some() || chunked {
                return Err(invalid("body framing forbidden for this status"));
            }
            return Ok(Framing::Empty);
        }
        BodyRule::MetadataOnly => return Ok(Framing::Empty),
        BodyRule::Allowed => {}
    }
    if chunked {
        Ok(Framing::Chunked)
    } else if let Some(length) = length {
        Ok(Framing::Fixed(length))
    } else {
        Ok(Framing::Close)
    }
}

async fn chunked<R: AsyncRead>(
    input: &mut Input<R>,
    limit: usize,
    body: &mut Vec<u8>,
) -> io::Result<Headers> {
    loop {
        let line = input.line(MAX_CHUNK_LINE).await?;
        // Strict initial subset: reject extensions rather than accepting
        // unvalidated syntax. Full extension grammar is a separate task.
        if line.is_empty() || !line.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid("invalid or unsupported chunk size"));
        }
        let count = std::str::from_utf8(line)
            .ok()
            .and_then(|s| usize::from_str_radix(s, 16).ok())
            .ok_or_else(|| invalid("chunk size overflow"))?;
        if count == 0 {
            let trailers = fields(input, MAX_HEAD).await?;
            validate_trailers(&trailers)?;
            return Ok(trailers);
        }
        if count > limit - body.len() {
            return Err(invalid("HTTP body exceeds limit"));
        }
        input.exact(count, body).await?;
        if !input.line(2).await?.is_empty() {
            return Err(invalid("missing chunk terminator"));
        }
    }
}

// A response is reusable only when its boundary was explicit and the peer
// did not request closure. HTTP/1.0 is conservatively never pooled.
fn reusable(version: Version, headers: &Headers, framing: &Framing) -> bool {
    version == Version::Http11 && !matches!(framing, Framing::Close) && !close_requested(headers)
}

fn close_requested(headers: &Headers) -> bool {
    headers.values("connection").any(|value| {
        value
            .split(|&b| b == b',')
            .any(|token| trim_ows(token).eq_ignore_ascii_case(b"close"))
    })
}

// Borrow both existing ranges; the transport chooses gather or scalar I/O.
async fn write_message(writer: &mut impl AsyncWrite, head: &[u8], body: &[u8]) -> io::Result<()> {
    write_all_vectored(writer, &mut [IoSlice::new(head), IoSlice::new(body)]).await?;
    writer.flush().await
}

pub(super) async fn exchange(
    input: &mut Input<impl AsyncRead>,
    writer: &mut impl AsyncWrite,
    request_head: &[u8],
    request: &Request,
    limit: usize,
) -> io::Result<(Response, bool)> {
    write_message(writer, request_head, &request.body).await?;
    for _ in 0..=8 {
        let (version, status, headers) = head(input).await?;
        let framing = framing(request.method.as_str(), version, status, &headers)?;
        if status.as_u16() < 200 {
            continue;
        }
        let reusable = reusable(version, &headers, &framing);
        let mut body = Vec::new();
        let trailers = match framing {
            Framing::Empty => Headers::default(),
            Framing::Fixed(count) => {
                if count > limit {
                    return Err(invalid("HTTP body exceeds limit"));
                }
                input.exact(count, &mut body).await?;
                Headers::default()
            }
            Framing::Chunked => chunked(input, limit, &mut body).await?,
            Framing::Close => {
                input.read_until_eof(limit, &mut body).await?;
                Headers::default()
            }
        };
        // Unexpected bytes following a response must not be interpreted
        // as the next response on a reused connection.
        let reusable = reusable && input.prepare_for_idle();
        return Ok((
            Response {
                version,
                status,
                headers,
                trailers,
                body,
            },
            reusable,
        ));
    }
    Err(invalid("too many informational responses"))
}

#[cfg(test)]
mod tests;
