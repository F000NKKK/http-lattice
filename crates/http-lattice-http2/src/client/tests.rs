use std::{
    future::{Future, pending},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use http_lattice_model::{Method, RequestTarget};
use http_lattice_platform::{DirectDriver, OpenedStream};

use super::*;
use crate::{CLIENT_PREFACE, Frame, Header, Kind, Setting, StreamId};

struct TestClock(Instant);

impl Clock for TestClock {
    fn now(&self) -> Instant {
        self.0
    }

    async fn sleep_until(&self, _: Instant) {
        pending::<()>().await;
    }
}

struct Reader {
    bytes: Vec<u8>,
    offset: usize,
}

impl AsyncRead for Reader {
    async fn read_append(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        let count = (self.bytes.len() - self.offset)
            .min(out.capacity() - out.len())
            .min(3);
        out.extend_from_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

type GatherCalls = Arc<Mutex<Vec<(usize, usize)>>>;

struct Writer(Arc<Mutex<Vec<u8>>>, GatherCalls);

impl AsyncWrite for Writer {
    async fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(5);
        self.0.lock().unwrap().extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    async fn write_vectored<'a>(&'a mut self, ranges: &'a [io::IoSlice<'a>]) -> io::Result<usize> {
        if let [head, body] = ranges {
            assert_eq!(head.len(), 9);
            assert!(!body.is_empty());
            self.1
                .lock()
                .unwrap()
                .push((body.as_ptr() as usize, body.len()));
            let mut sent = self.0.lock().unwrap();
            sent.extend_from_slice(head);
            sent.push(body[0]);
            Ok(head.len() + 1)
        } else {
            self.write(&ranges[0]).await
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Provider {
    response: Vec<u8>,
    sent: Arc<Mutex<Vec<u8>>>,
    opens: AtomicUsize,
    gathers: GatherCalls,
}

impl StreamProvider for Provider {
    type Reader = Reader;
    type Writer = Writer;
    type Driver = DirectDriver;

    async fn open(&self) -> io::Result<OpenedStream<Reader, Writer, DirectDriver>> {
        self.opens.fetch_add(1, Ordering::Relaxed);
        Ok(OpenedStream::direct(
            Reader {
                bytes: self.response.clone(),
                offset: 0,
            },
            Writer(self.sent.clone(), self.gathers.clone()),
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

fn wire(bytes: &mut Vec<u8>, kind: Kind, flags: u8, id: u32, payload: &[u8]) {
    let id = StreamId::new(id).unwrap();
    let head = Header::new(payload.len() as u32, kind, flags, id).unwrap();
    bytes.extend_from_slice(&head.encode());
    bytes.extend_from_slice(payload);
}

fn client(response: Vec<u8>) -> Http2Client<Provider, TestClock> {
    Http2Client::new(
        Provider {
            response,
            sent: Arc::new(Mutex::new(Vec::new())),
            opens: AtomicUsize::new(0),
            gathers: Arc::new(Mutex::new(Vec::new())),
        },
        TestClock(Instant::now()),
        "localhost",
        Scheme::Http,
    )
}

fn request(body: &[u8]) -> Request {
    let mut request = Request::new(
        Method::new("POST").unwrap(),
        RequestTarget::new("/dns-query").unwrap(),
        body.to_vec(),
    );
    request
        .headers
        .insert("host", b"localhost".as_slice())
        .unwrap();
    request
}

#[test]
fn fragmented_exchange_obeys_window_and_emits_control_frames() {
    let mut response = Vec::new();
    let setting = Setting { id: 4, value: 2 };
    wire(&mut response, Kind::SETTINGS, 0, 0, &setting.encode());
    wire(&mut response, Kind::SETTINGS, 1, 0, &[]);
    wire(
        &mut response,
        Kind::WINDOW_UPDATE,
        0,
        1,
        &2u32.to_be_bytes(),
    );
    wire(&mut response, Kind::HEADERS, 4, 1, b"\x88");
    wire(&mut response, Kind::DATA, 1, 1, b"ok");
    let client = client(response);
    let deadline = client.clock().now() + Duration::from_secs(1);
    let request = request(b"abc");
    let payload = request.body.as_ptr() as usize;
    let result = immediate(client.execute(request, deadline, 2)).unwrap();
    assert_eq!(result.body, b"ok");
    assert_eq!(
        &*client.provider.gathers.lock().unwrap(),
        &[(payload, 2), (payload + 2, 1)]
    );

    let sent = client.provider.sent.lock().unwrap();
    let mut bytes = sent.strip_prefix(CLIENT_PREFACE).unwrap();
    let mut data = Vec::new();
    let mut ack = false;
    let mut ended = false;
    while !bytes.is_empty() {
        let (frame, suffix) = Frame::parse(bytes, DEFAULT_MAX_FRAME_SIZE)
            .unwrap()
            .unwrap();
        if frame.header().kind() == Kind::DATA {
            assert!(frame.payload().len() <= 2);
            data.extend_from_slice(frame.payload());
            ended = frame.header().has(1);
        }
        if frame.header().kind() == Kind::SETTINGS && frame.header().has(1) {
            ack = true;
        }
        bytes = suffix;
    }
    assert_eq!(data, b"abc");
    assert!(ack && ended);
}

#[test]
fn deadline_and_authority_rejection_do_not_open_transport() {
    let client = client(Vec::new());
    let now = client.clock().now();
    let error = immediate(client.execute(request(b""), now, 0)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let mut duplicate = request(b"");
    duplicate
        .headers
        .insert("host", b"other".as_slice())
        .unwrap();
    let error = immediate(client.execute(duplicate, now + Duration::from_secs(1), 0)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    let mut wrong = Request::new(
        Method::new("GET").unwrap(),
        RequestTarget::new("/").unwrap(),
        Vec::new(),
    );
    wrong.headers.insert("host", b"other".as_slice()).unwrap();
    let error = immediate(client.execute(wrong, now + Duration::from_secs(1), 0)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(client.provider.opens.load(Ordering::Relaxed), 0);
}

#[test]
fn truncated_and_oversize_responses_fail() {
    let mut bytes = Vec::new();
    wire(&mut bytes, Kind::SETTINGS, 0, 0, &[]);
    wire(&mut bytes, Kind::HEADERS, 4, 1, b"\x88");
    let truncated = client(bytes.clone());
    let deadline = truncated.clock().now() + Duration::from_secs(1);
    let error = immediate(truncated.execute(request(b""), deadline, 1)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

    wire(&mut bytes, Kind::DATA, 1, 1, b"ab");
    let oversize = client(bytes);
    let deadline = oversize.clock().now() + Duration::from_secs(1);
    let error = immediate(oversize.execute(request(b""), deadline, 1)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}
