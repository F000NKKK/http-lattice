use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

use http_lattice_model::{Method, RequestTarget};

use super::*;

struct Reader<'a> {
    remaining: &'a [u8],
    chunk: usize,
}

impl AsyncRead for Reader<'_> {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        let count = self
            .remaining
            .len()
            .min(self.chunk)
            .min(buffer.capacity() - buffer.len());
        buffer.extend_from_slice(&self.remaining[..count]);
        self.remaining = &self.remaining[count..];
        Ok(count)
    }
}

#[derive(Default)]
struct Writer(Vec<u8>);

impl AsyncWrite for &mut Writer {
    async fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(3);
        self.0.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn immediate<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("in-memory I/O must be immediately ready"),
    }
}

fn request(method: &str) -> Request {
    let mut request = Request::new(
        Method::new(method).unwrap(),
        RequestTarget::new("/dns-query?x=%20").unwrap(),
        b"abc".to_vec(),
    );
    request
        .headers
        .insert("Host", b"localhost:443".as_slice())
        .unwrap();
    request
}

fn response(wire: &[u8], method: &str, limit: usize, chunk: usize) -> io::Result<Response> {
    let request = request(method);
    let head = encode_request(&request, false)?;
    let mut writer = Writer::default();
    let mut input = Input::new(Reader {
        remaining: wire,
        chunk,
    });
    let result = immediate(exchange(
        &mut input,
        &mut &mut writer,
        &head,
        &request,
        limit,
    ))
    .map(|(response, _)| response);
    assert!(writer.0.starts_with(method.as_bytes()));
    assert!(writer.0.ends_with(b"\r\n\r\nabc"));
    result
}

#[test]
fn fragmented_fixed_body_and_informational_response() {
    let wire = b"HTTP/1.1 103 Early Hints\r\nlink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\nSet-Cookie: a\r\nSet-Cookie: b\r\n\r\nabc";
    for chunk in [1, 2, 7, 8192] {
        let result = response(wire, "POST", 3, chunk).unwrap();
        assert_eq!(result.status.as_u16(), 200);
        assert_eq!(result.body, b"abc");
        assert_eq!(result.headers.values("set-cookie").count(), 2);
    }
}

#[test]
fn chunked_trailers_and_exact_body_limit() {
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\nx-check: yes\r\n\r\n";
    for chunk in [1, 7, 8192] {
        let result = response(wire, "POST", 3, chunk).unwrap();
        assert_eq!(result.body, b"abc");
        assert_eq!(result.trailers.get("x-check"), Some(b"yes".as_slice()));
        assert!(response(wire, "POST", 2, chunk).is_err());
    }
}

#[test]
fn close_delimited_and_head_response() {
    let result = response(b"HTTP/1.0 200 OK\r\n\r\nabc", "GET", 3, 1).unwrap();
    assert_eq!(result.body, b"abc");
    assert!(response(b"HTTP/1.0 200 OK\r\n\r\nabc", "GET", 2, 1).is_err());
    let result = response(
        b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n",
        "HEAD",
        0,
        2,
    )
    .unwrap();
    assert!(result.body.is_empty());
}

#[test]
fn rejects_ambiguous_malformed_and_truncated_messages() {
    let cases: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length : 3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nX: value\r\n continuation\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;foo=bar\r\na\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabX\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd",
    ];
    for wire in cases {
        assert!(response(wire, "POST", 3, 2).is_err(), "{wire:?}");
    }
}

#[test]
fn rejects_excessive_heads_before_body() {
    let mut wire = b"HTTP/1.1 200 OK\r\nx: ".to_vec();
    wire.extend(std::iter::repeat_n(b'a', MAX_HEAD));
    wire.extend_from_slice(b"\r\n\r\n");
    assert!(response(&wire, "POST", 3, 7).is_err());
}

#[test]
fn request_validation_and_canonical_framing() {
    assert!(Method::new("GET\r\n").is_err());
    assert!(RequestTarget::new("/bad%QZ").is_err());
    assert!(RequestTarget::new("/#fragment").is_err());
    assert!(Header::new("bad name", b"x".as_slice()).is_err());
    assert!(Header::new("x", b"a\r\nb".as_slice()).is_err());
    let mut request = request("POST");
    request
        .headers
        .insert("content-length", b"999".as_slice())
        .unwrap();
    let encoded = encode_request(&request, false).unwrap();
    let encoded = std::str::from_utf8(&encoded).unwrap();
    assert!(encoded.contains("content-length: 3\r\n"));
    assert!(!encoded.contains("999"));
    request.headers.insert("HOST", b"other".as_slice()).unwrap();
    assert!(encode_request(&request, false).is_err());
}
