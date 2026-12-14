use std::{
    future::{Future, pending},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use async_lattice::io::{AsyncRead, AsyncWrite};
use http_lattice_model::{Method, RequestTarget};
use http_lattice_platform::{DirectDriver, OpenedStream};

use super::*;

struct ManualClock(Mutex<Instant>);

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }

    async fn sleep_until(&self, _: Instant) {
        pending::<()>().await;
    }
}

struct Provider {
    opens: AtomicUsize,
    response: &'static [u8],
}

struct Reader {
    response: &'static [u8],
    offset: usize,
}

impl AsyncRead for Reader {
    async fn read_append(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        let count = (self.response.len() - self.offset).min(out.capacity() - out.len());
        out.extend_from_slice(&self.response[self.offset..self.offset + count]);
        self.offset += count;
        if self.offset == self.response.len() {
            self.offset = 0;
        }
        Ok(count)
    }
}

struct Writer;

impl AsyncWrite for Writer {
    async fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        Ok(data.len())
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl StreamProvider for Provider {
    type Reader = Reader;
    type Writer = Writer;
    type Driver = DirectDriver;

    async fn open(&self) -> io::Result<OpenedStream<Reader, Writer, DirectDriver>> {
        self.opens.fetch_add(1, Ordering::Relaxed);
        Ok(OpenedStream::direct(
            Reader {
                response: self.response,
                offset: 0,
            },
            Writer,
        ))
    }
}

fn immediate<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture unexpectedly pending"),
    }
}

fn request(host: &str) -> Request {
    let mut request = Request::new(
        Method::new("GET").unwrap(),
        RequestTarget::new("/").unwrap(),
        Vec::new(),
    );
    request.headers.insert("host", host.as_bytes()).unwrap();
    request
}

fn client(response: &'static [u8]) -> Http1Client<Provider, ManualClock> {
    Http1Client::new(
        Provider {
            opens: AtomicUsize::new(0),
            response,
        },
        ManualClock(Mutex::new(Instant::now())),
    )
    .with_pool(
        "localhost",
        NonZeroUsize::new(1).unwrap(),
        Duration::from_secs(3),
        Duration::from_secs(30),
    )
}

#[test]
fn reuses_connection_and_purges_expired_idle_entry() {
    let client = client(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc");
    for _ in 0..2 {
        let deadline = client.clock().now() + Duration::from_secs(1);
        let response = immediate(client.execute(request("localhost"), deadline, 3)).unwrap();
        assert_eq!(response.body, b"abc");
    }
    assert_eq!(client.provider.opens.load(Ordering::Relaxed), 1);
    *client.clock.0.lock().unwrap() += Duration::from_secs(3);
    assert_eq!(client.purge_expired_connections(), 1);
    let deadline = client.clock().now() + Duration::from_secs(1);
    immediate(client.execute(request("localhost"), deadline, 3)).unwrap();
    assert_eq!(client.provider.opens.load(Ordering::Relaxed), 2);
}

#[test]
fn rejects_other_authority_before_opening_connection() {
    let client = client(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let deadline = client.clock().now() + Duration::from_secs(1);
    assert!(immediate(client.execute(request("other"), deadline, 3)).is_err());
    assert_eq!(client.provider.opens.load(Ordering::Relaxed), 0);
}

#[test]
fn discards_connection_close_and_unexpected_suffix() {
    for wire in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive, Close\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nextra".as_slice(),
    ] {
        let client = client(wire);
        for _ in 0..2 {
            let deadline = client.clock().now() + Duration::from_secs(1);
            immediate(client.execute(request("localhost"), deadline, 3)).unwrap();
        }
        assert_eq!(client.provider.opens.load(Ordering::Relaxed), 2);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn server_exchanges_get_and_post_over_native_tcp_and_reuses_connection() {
    use async_lattice::native::Runtime;
    use http_lattice_model::{Headers, StatusCode, Version};
    use transport_lattice::{
        NativeProvider,
        platform::{TcpBind, TcpConnection, TcpListener},
    };

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let deadline = Instant::now() + Duration::from_secs(3);
    runtime
        .block_on_until(deadline, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = provider.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let authority = listener.local_addr().unwrap().to_string();
            let client = Http1Client::new(
                TcpProvider::new(provider, listener.local_addr().unwrap()),
                clock.clone(),
            )
            .with_pool(
                &authority,
                NonZeroUsize::new(1).unwrap(),
                Duration::from_secs(2),
                Duration::from_secs(2),
            );
            let server = async {
                let (rx, mut tx) = listener.accept().await.unwrap().split();
                let mut reader = RequestReader::new(rx);
                for (method, body) in [("GET", b"".as_slice()), ("POST", b"dns".as_slice())] {
                    let input = reader
                        .read_until(&clock, deadline, 3)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(input.request.method.as_str(), method);
                    assert_eq!(input.request.body, body);
                    let mut headers = Headers::default();
                    headers
                        .insert("content-type", b"application/dns-message".as_slice())
                        .unwrap();
                    let response = Response {
                        version: Version::Http11,
                        status: StatusCode::new(200).unwrap(),
                        headers,
                        trailers: Headers::default(),
                        body: method.as_bytes().to_vec(),
                    };
                    write_response_until(
                        &mut tx,
                        &clock,
                        deadline,
                        &input,
                        &response,
                        method == "POST",
                    )
                    .await
                    .unwrap();
                }
            };
            let requester = async {
                for method in ["GET", "POST"] {
                    let mut query = request(&authority);
                    query.method = Method::new(method).unwrap();
                    if method == "POST" {
                        query.body = b"dns".to_vec();
                    }
                    let response = client.execute(query, deadline, 4).await.unwrap();
                    assert_eq!(response.body, method.as_bytes());
                    assert_eq!(
                        response.headers.get("content-type"),
                        Some(b"application/dns-message".as_slice())
                    );
                }
            };
            async_lattice::join!(server, requester);
        })
        .unwrap();
}

#[test]
fn server_does_not_resume_after_cancelling_a_pending_read() {
    struct PendingReader;
    impl AsyncRead for PendingReader {
        async fn read_append(&mut self, _: &mut Vec<u8>) -> io::Result<usize> {
            pending().await
        }
    }

    let mut reader = RequestReader::new(PendingReader);
    {
        let mut next = std::pin::pin!(reader.read(4));
        assert!(
            next.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(
        immediate(reader.read(4)).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    let now = Instant::now();
    let mut reader = RequestReader::new(PendingReader);
    let expired = immediate(reader.read_until(&ManualClock(Mutex::new(now)), now, 4));
    assert_eq!(expired.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        immediate(reader.read(4)).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}
