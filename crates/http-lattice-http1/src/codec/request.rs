use std::{io, time::Instant};

use async_lattice::{
    io::{AsyncRead, AsyncWrite, write_all},
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use http_lattice_model::{
    Headers, Method, Request, RequestTarget, Response, Version,
    semantics::{BodyRule, authority, content_length, response_body_rule},
};

use super::{
    Input, MAX_FIELDS, MAX_HEAD, append, chunked, close_requested, fields, invalid,
    transfer_is_chunked,
};

/// A fully framed incoming HTTP/1.1 request.
#[derive(Debug)]
pub struct IncomingRequest {
    /// Validated method, target, headers and body.
    pub request: Request,
    /// Validated chunk trailers, kept separate from request headers.
    pub trailers: Headers,
    /// Whether the peer asked to close the connection after the response.
    pub close_requested: bool,
}

enum State {
    Ready,
    End,
    Failed,
}

/// Reads origin-form requests from one ordered HTTP/1.1 stream.
/// The caller owns the connection, responses and TLS policy.
pub struct RequestReader<R> {
    input: Input<R>,
    state: State,
}

impl<R: AsyncRead> RequestReader<R> {
    /// Takes ownership of the stream reader.
    pub fn new(reader: R) -> Self {
        Self {
            input: Input::new(reader),
            state: State::Ready,
        }
    }

    /// Reads one bounded request. A clean EOF or a previous request with
    /// Connection: close ends input. An I/O error, parse failure or cancellation
    /// after polling permanently prevents further reads on this stream.
    /// Use the deadline variant when the peer is not locally controlled.
    pub async fn read(&mut self, max_body_bytes: usize) -> io::Result<Option<IncomingRequest>> {
        match self.state {
            State::End => return Ok(None),
            State::Failed => return Err(invalid("HTTP request stream cannot be resumed")),
            State::Ready => self.state = State::Failed,
        }
        let next = read_request(&mut self.input, max_body_bytes).await?;
        self.state = if next
            .as_ref()
            .is_some_and(|request| !request.close_requested)
        {
            State::Ready
        } else {
            State::End
        };
        Ok(next)
    }

    /// Bounds headers and body by one absolute caller-clock deadline.
    /// A timeout permanently closes the reader, even if no bytes were read.
    pub async fn read_until(
        &mut self,
        clock: &impl Clock,
        deadline: Instant,
        max_body_bytes: usize,
    ) -> io::Result<Option<IncomingRequest>> {
        match timeout_at(clock, deadline, self.read(max_body_bytes)).await {
            TimeoutResult::Value(result) => result,
            TimeoutResult::Elapsed => {
                self.state = State::Failed;
                Err(io::ErrorKind::TimedOut.into())
            }
        }
    }
}

async fn read_request<R: AsyncRead>(
    input: &mut Input<R>,
    limit: usize,
) -> io::Result<Option<IncomingRequest>> {
    if !input.has_data().await? {
        return Ok(None);
    }
    let line = input.line(MAX_HEAD).await?;
    let remaining = MAX_HEAD - line.len() - 2;
    let (method, target) = request_line(line)?;
    let headers = fields(input, remaining).await?;
    authority(&headers)?;
    if ["expect", "upgrade"]
        .into_iter()
        .any(|name| headers.get(name).is_some())
    {
        return Err(invalid("HTTP expectation or upgrade is not supported"));
    }
    let length = content_length(&headers)?;
    let mut body = Vec::new();
    let trailers = if transfer_is_chunked(&headers, Version::Http11, length)? {
        chunked(input, limit, &mut body).await?
    } else {
        let count = length.unwrap_or_default();
        if count > limit {
            return Err(invalid("HTTP body exceeds limit"));
        }
        input.exact(count, &mut body).await?;
        Headers::default()
    };
    Ok(Some(IncomingRequest {
        close_requested: close_requested(&headers),
        trailers,
        request: Request {
            method,
            target,
            headers,
            body,
        },
    }))
}

fn request_line(line: &[u8]) -> io::Result<(Method, RequestTarget)> {
    let line = std::str::from_utf8(line).map_err(|_| invalid("invalid HTTP request line"))?;
    let (method, tail) = line
        .split_once(' ')
        .ok_or_else(|| invalid("missing HTTP target"))?;
    let (target, version) = tail
        .split_once(' ')
        .ok_or_else(|| invalid("missing HTTP version"))?;
    if version != "HTTP/1.1" || method == "CONNECT" {
        return Err(invalid("unsupported HTTP request version or method"));
    }
    Ok((
        Method::new(method).map_err(|_| invalid("invalid HTTP method"))?,
        RequestTarget::new(target).map_err(|_| invalid("invalid HTTP target"))?,
    ))
}

/// Writes one final HTTP/1.1 response with a fixed message boundary.
/// The encoder owns length and connection framing. The caller must close the
/// connection after a write failure, timeout, cancellation, or requested close.
pub async fn write_response_until(
    writer: &mut impl AsyncWrite,
    clock: &impl Clock,
    deadline: Instant,
    request: &IncomingRequest,
    response: &Response,
    close: bool,
) -> io::Result<()> {
    match timeout_at(clock, deadline, async {
        let (head, send_body) = response_wire(request, response, close)?;
        write_all(writer, &head).await?;
        if send_body {
            write_all(writer, &response.body).await?;
        }
        writer.flush().await
    })
    .await
    {
        TimeoutResult::Value(result) => result,
        TimeoutResult::Elapsed => Err(io::ErrorKind::TimedOut.into()),
    }
}

fn response_wire(
    request: &IncomingRequest,
    response: &Response,
    close: bool,
) -> io::Result<(Vec<u8>, bool)> {
    let code = response.status.as_u16();
    if response.version != Version::Http11
        || code < 200
        || response.trailers.iter().next().is_some()
    {
        return Err(invalid(
            "expected a final HTTP/1.1 response without trailers",
        ));
    }
    let supplied_length = content_length(&response.headers)?;
    let rule = response_body_rule(request.request.method.as_str(), response.status);
    let length = match rule {
        BodyRule::Forbidden => {
            if !response.body.is_empty() || supplied_length.is_some() {
                return Err(invalid("response status forbids content and length"));
            }
            None
        }
        BodyRule::MetadataOnly => {
            if !response.body.is_empty() {
                return Err(invalid("response permits length metadata but no content"));
            }
            supplied_length
        }
        BodyRule::Allowed => {
            let actual = response.body.len();
            if supplied_length.is_some_and(|length| length != actual)
                || (code == 205 && actual != 0)
            {
                return Err(invalid("response content does not match framing"));
            }
            Some(actual)
        }
    };
    let mut head = Vec::new();
    append(&mut head, format!("HTTP/1.1 {code} \r\n").as_bytes())?;
    for (index, field) in response.headers.iter().enumerate() {
        if index >= MAX_FIELDS - 2 {
            return Err(invalid("too many HTTP response fields"));
        }
        match field.name() {
            "content-length" => continue,
            "connection" | "transfer-encoding" | "upgrade" | "trailer" => {
                return Err(invalid("framing field is not application-controlled"));
            }
            _ => {}
        }
        append(&mut head, field.name().as_bytes())?;
        append(&mut head, b": ")?;
        append(&mut head, field.value())?;
        append(&mut head, b"\r\n")?;
    }
    if let Some(length) = length {
        append(
            &mut head,
            format!("content-length: {length}\r\n").as_bytes(),
        )?;
    }
    if close || request.close_requested {
        append(&mut head, b"connection: close\r\n")?;
    }
    append(&mut head, b"\r\n")?;
    Ok((head, rule == BodyRule::Allowed))
}
