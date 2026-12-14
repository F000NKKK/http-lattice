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

#[test]
fn server_reads_fragmented_get_and_post_and_preserves_pipelined_bytes() {
    let wire = b"GET /dns-query?dns=AA HTTP/1.1\r\nHost: localhost\r\n\r\nPOST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
    for chunk in [1, 7, 8192] {
        let mut reader = crate::RequestReader::new(Reader {
            remaining: wire,
            chunk,
        });
        let get = immediate(reader.read(3)).unwrap().unwrap();
        assert_eq!(get.request.method.as_str(), "GET");
        assert_eq!(get.request.target.as_str(), "/dns-query?dns=AA");
        assert!(get.request.body.is_empty());
        assert!(!get.close_requested);
        let post = immediate(reader.read(3)).unwrap().unwrap();
        assert_eq!(post.request.method.as_str(), "POST");
        assert_eq!(post.request.body, b"abc");
        assert!(post.close_requested);
        assert!(immediate(reader.read(3)).unwrap().is_none());
    }
}

#[test]
fn server_reads_chunked_body_and_separate_trailers() {
    let wire = b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\nx-check: yes\r\n\r\n";
    for chunk in [1, 7, 8192] {
        let mut reader = crate::RequestReader::new(Reader {
            remaining: wire,
            chunk,
        });
        let post = immediate(reader.read(3)).unwrap().unwrap();
        assert_eq!(post.request.body, b"abc");
        assert_eq!(post.trailers.get("x-check"), Some(b"yes".as_slice()));
        assert!(post.request.headers.get("x-check").is_none());
    }
}

#[test]
fn server_enforces_body_limit_and_does_not_resume_after_a_partial_message() {
    for wire in [
        b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n".as_slice(),
        b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nab".as_slice(),
        b"GET /dns-query HTTP/1.1\r\nHost: local".as_slice(),
    ] {
        let mut reader = crate::RequestReader::new(Reader {
            remaining: wire,
            chunk: 7,
        });
        assert!(immediate(reader.read(3)).is_err());
        assert!(immediate(reader.read(3)).is_err());
    }
}

#[test]
fn server_distinguishes_clean_eof_from_an_incomplete_head() {
    let wire = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let mut reader = crate::RequestReader::new(Reader {
        remaining: wire,
        chunk: 1,
    });
    assert!(immediate(reader.read(0)).unwrap().is_some());
    assert!(immediate(reader.read(0)).unwrap().is_none());
    assert!(immediate(reader.read(0)).unwrap().is_none());
}

#[test]
fn server_rejects_missing_host_and_unsupported_request_form() {
    for wire in [
        b"GET / HTTP/1.1\r\n\r\n".as_slice(),
        b"GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
        b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n".as_slice(),
    ] {
        let mut reader = crate::RequestReader::new(Reader {
            remaining: wire,
            chunk: 8192,
        });
        assert!(immediate(reader.read(0)).is_err());
    }
}

#[test]
fn exchange_keeps_head_and_body_borrowed_on_vectored_short_write() {
    struct Gather {
        body: usize,
        head: usize,
        calls: usize,
        bytes: Vec<u8>,
        flushed: bool,
    }

    impl AsyncWrite for Gather {
        async fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("expected borrowed vectored write"))
        }

        async fn write_vectored<'a>(
            &'a mut self,
            buffers: &'a [io::IoSlice<'a>],
        ) -> io::Result<usize> {
            self.calls += 1;
            if self.calls == 1 {
                assert_eq!(buffers.len(), 2);
                assert_eq!(buffers[0].as_ptr() as usize, self.head);
                assert_eq!(buffers[1].as_ptr() as usize, self.body);
                self.bytes.extend_from_slice(&buffers[0]);
                self.bytes.push(buffers[1][0]);
                Ok(buffers[0].len() + 1)
            } else {
                assert_eq!(self.calls, 2);
                assert_eq!(buffers.len(), 1);
                assert_eq!(buffers[0].as_ptr() as usize, self.body + 1);
                self.bytes.extend_from_slice(&buffers[0]);
                Ok(buffers[0].len())
            }
        }

        async fn flush(&mut self) -> io::Result<()> {
            self.flushed = true;
            Ok(())
        }
    }

    let request = request("POST");
    let head = encode_request(&request, false).unwrap();
    let mut writer = Gather {
        body: request.body.as_ptr() as usize,
        head: head.as_ptr() as usize,
        calls: 0,
        bytes: Vec::new(),
        flushed: false,
    };
    let mut input = Input::new(Reader {
        remaining: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        chunk: 4096,
    });
    let _ = immediate(exchange(&mut input, &mut writer, &head, &request, 0)).unwrap();
    assert_eq!(writer.calls, 2);
    assert_eq!(
        writer.bytes,
        [head.as_slice(), request.body.as_slice()].concat()
    );
    assert!(writer.flushed);
}

#[test]
fn chunked_post_keeps_the_next_request_boundary_with_read_ahead() {
    let wire = b"POST /first HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\nx-check: yes\r\n\r\nPOST /next HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nxyz";
    for chunk in 1..=wire.len() {
        let mut reader = crate::RequestReader::new(Reader {
            remaining: wire,
            chunk,
        });
        let first = immediate(reader.read(3)).unwrap().unwrap();
        let second = immediate(reader.read(3)).unwrap().unwrap();
        assert_eq!(first.request.body, b"abc", "{chunk}");
        assert_eq!(
            first.trailers.get("x-check"),
            Some(b"yes".as_slice()),
            "{chunk}"
        );
        assert_eq!(second.request.target.as_str(), "/next", "{chunk}");
        assert_eq!(second.request.body, b"xyz", "{chunk}");
        assert!(immediate(reader.read(0)).unwrap().is_none(), "{chunk}");
    }
}
