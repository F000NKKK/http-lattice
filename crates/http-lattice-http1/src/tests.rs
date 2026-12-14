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
