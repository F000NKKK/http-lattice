//! Strict one-shot HTTP/1 message framing.

use std::{io, net::Ipv6Addr};

use async_lattice::io::{AsyncRead, AsyncWrite, write_all};
use http_lattice_model::{Header, Headers, Request, Response, StatusCode, Version};

mod input;
pub(super) use input::Input;

const MAX_HEAD: usize = 32 * 1024;
const MAX_FIELDS: usize = 128;
const MAX_CHUNK_LINE: usize = 1024;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn trim_ows(value: &[u8]) -> &[u8] {
    let start = value.iter().position(|&b| !matches!(b, b' ' | b'\t'));
    let end = value.iter().rposition(|&b| !matches!(b, b' ' | b'\t'));
    match (start, end) {
        (Some(start), Some(end)) => &value[start..=end],
        _ => &[],
    }
}

fn valid_host(value: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let valid_port = |port: &str| {
        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
    };
    if let Some(rest) = value.strip_prefix('[') {
        let Some((address, suffix)) = rest.split_once(']') else {
            return false;
        };
        return address.parse::<Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port));
    }
    let host = if let Some((host, port)) = value.split_once(':') {
        if !valid_port(port) {
            return false;
        }
        host
    } else {
        value
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn append(out: &mut Vec<u8>, value: &[u8]) -> io::Result<()> {
    if value.len() > MAX_HEAD - out.len() {
        return Err(invalid("HTTP request head exceeds limit"));
    }
    out.extend_from_slice(value);
    Ok(())
}

pub(super) fn encode_request(request: &Request, persistent: bool) -> io::Result<Vec<u8>> {
    let mut hosts = request.headers.values("host");
    if !hosts.next().is_some_and(valid_host) || hosts.next().is_some() {
        return Err(invalid("HTTP request requires one valid Host"));
    }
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
    let code = u16::from(code[0] - b'0') * 100
        + u16::from(code[1] - b'0') * 10
        + u16::from(code[2] - b'0');
    Ok((version, StatusCode::new(code)?))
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

fn framing(
    method: &str,
    version: Version,
    status: StatusCode,
    headers: &Headers,
) -> io::Result<Framing> {
    let mut lengths = headers.values("content-length");
    let length = lengths
        .next()
        .map(|value| {
            let value = trim_ows(value);
            if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Err(invalid("invalid Content-Length"));
            }
            std::str::from_utf8(value)
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| invalid("Content-Length overflow"))
        })
        .transpose()?;
    if lengths.next().is_some() {
        return Err(invalid("duplicate Content-Length"));
    }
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
    let code = status.as_u16();
    if code == 101 {
        return Err(invalid("HTTP upgrade is not supported"));
    }
    if code < 200 || code == 204 {
        if length.is_some() || encoding.is_some() {
            return Err(invalid("body framing forbidden for this status"));
        }
        return Ok(Framing::Empty);
    }
    if method == "HEAD" || code == 304 {
        return Ok(Framing::Empty);
    }
    if encoding.is_some() {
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
            if trailers.iter().any(|field| {
                matches!(
                    field.name(),
                    "transfer-encoding"
                        | "content-length"
                        | "host"
                        | "connection"
                        | "trailer"
                        | "upgrade"
                        | "content-encoding"
                        | "content-type"
                )
            }) {
                return Err(invalid("forbidden HTTP trailer"));
            }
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
    version == Version::Http11
        && !matches!(framing, Framing::Close)
        && !headers.values("connection").any(|value| {
            value
                .split(|&b| b == b',')
                .any(|token| trim_ows(token).eq_ignore_ascii_case(b"close"))
        })
}

pub(super) async fn exchange(
    input: &mut Input<impl AsyncRead>,
    writer: &mut impl AsyncWrite,
    request_head: &[u8],
    request: &Request,
    limit: usize,
) -> io::Result<(Response, bool)> {
    write_all(writer, request_head).await?;
    write_all(writer, &request.body).await?;
    writer.flush().await?;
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
