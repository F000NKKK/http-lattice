use super::*;
use std::{
    future::{Future, pending},
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use async_lattice::io::AsyncWrite;
use http_lattice_http3_wire::{DATA_FRAME, FrameHeader, HEADERS_FRAME, qpack::Field};
use http_lattice_model::{Method, RequestTarget};
use quic_lattice_platform::Bidirectional;

#[derive(Default)]
struct Observed {
    connects: usize,
    opened: usize,
    control: Vec<u8>,
    upload: Vec<u8>,
    upload_fin: bool,
    upload_dropped: bool,
    critical_dropped: bool,
    closes: Vec<(u64, bool)>,
}

struct Endpoint {
    observed: Arc<Mutex<Observed>>,
    peer_control: Vec<u8>,
    peer_control_eof: bool,
    batch_control: bool,
    response: Vec<u8>,
    response_eof: bool,
    block_upload: bool,
}

struct Conn {
    observed: Arc<Mutex<Observed>>,
    control: Vec<u8>,
    control_eof: bool,
    batch_control: bool,
    response: Vec<u8>,
    response_eof: bool,
    block_upload: bool,
}

struct Out {
    id: StreamId,
    control: bool,
    blocked: bool,
    observed: Arc<Mutex<Observed>>,
}

struct In {
    id: StreamId,
    control: bool,
    bytes: Vec<u8>,
    offset: usize,
    chunk: usize,
    eof: bool,
    observed: Arc<Mutex<Observed>>,
}

impl Drop for Out {
    fn drop(&mut self) {
        let mut recorded = self.observed.lock().unwrap();
        if self.control {
            recorded.critical_dropped = true;
        } else {
            recorded.upload_dropped = true;
        }
    }
}

impl Drop for In {
    fn drop(&mut self) {
        if self.control {
            self.observed.lock().unwrap().critical_dropped = true;
        }
    }
}

impl AsyncWrite for Out {
    async fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.blocked {
            return pending().await;
        }
        let count = data.len().min(3);
        let mut recorded = self.observed.lock().unwrap();
        let target = if self.control {
            &mut recorded.control
        } else {
            &mut recorded.upload
        };
        target.extend_from_slice(&data[..count]);
        Ok(count)
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SendStream for Out {
    fn id(&self) -> StreamId {
        self.id
    }

    async fn finish(self) -> io::Result<()> {
        assert!(!self.control, "the local control stream cannot send FIN");
        self.observed.lock().unwrap().upload_fin = true;
        Ok(())
    }

    fn reset(self, _: ApplicationErrorCode) -> io::Result<()> {
        Ok(())
    }
}

impl AsyncRead for In {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        if self.offset == self.bytes.len() {
            if self.eof {
                return Ok(0);
            }
            return pending().await;
        }
        let count = self
            .chunk
            .min(self.bytes.len() - self.offset)
            .min(buffer.spare_capacity_mut().len());
        assert_ne!(count, 0);
        buffer.extend_from_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

impl ReceiveStream for In {
    fn id(&self) -> StreamId {
        self.id
    }

    fn stop(self, _: ApplicationErrorCode) -> io::Result<()> {
        Ok(())
    }
}

impl ClientEndpoint for Endpoint {
    type Connection = Conn;

    async fn connect(&self, _: SocketAddr, expected_name: &str, _: Instant) -> io::Result<Conn> {
        assert_eq!(expected_name, "localhost");
        self.observed.lock().unwrap().connects += 1;
        Ok(Conn {
            observed: Arc::clone(&self.observed),
            control: self.peer_control.clone(),
            control_eof: self.peer_control_eof,
            batch_control: self.batch_control,
            response: self.response.clone(),
            response_eof: self.response_eof,
            block_upload: self.block_upload,
        })
    }
}

impl Connection for Conn {
    type Send = Out;
    type Receive = In;

    async fn open_bi(&self, _: Instant) -> io::Result<Bidirectional<Out, In>> {
        let mut recorded = self.observed.lock().unwrap();
        assert_eq!(recorded.opened, 0, "one request per connection");
        assert_eq!(
            recorded.control,
            ControlOpening::new(Some(Config::default().fields.decoded as u64))
                .unwrap()
                .as_bytes()
        );
        recorded.opened += 1;
        let id = StreamId::new(0).unwrap();
        Ok((
            Out {
                id,
                control: false,
                blocked: self.block_upload,
                observed: Arc::clone(&self.observed),
            },
            In {
                id,
                control: false,
                bytes: self.response.clone(),
                offset: 0,
                eof: self.response_eof,
                chunk: 1,
                observed: Arc::clone(&self.observed),
            },
        ))
    }

    async fn accept_bi(&self, _: Instant) -> io::Result<Option<Bidirectional<Out, In>>> {
        panic!("no peer-initiated bidirectional stream")
    }

    async fn open_uni(&self, _: Instant) -> io::Result<Out> {
        Ok(Out {
            id: StreamId::new(2).unwrap(),
            control: true,
            blocked: false,
            observed: Arc::clone(&self.observed),
        })
    }

    async fn accept_uni(&self, _: Instant) -> io::Result<Option<In>> {
        Ok(Some(In {
            id: StreamId::new(3).unwrap(),
            control: true,
            bytes: self.control.clone(),
            offset: 0,
            eof: self.control_eof,
            chunk: if self.batch_control { usize::MAX } else { 1 },
            observed: Arc::clone(&self.observed),
        }))
    }

    fn close(&self, code: ApplicationErrorCode) -> io::Result<()> {
        let mut recorded = self.observed.lock().unwrap();
        let critical_dropped = recorded.critical_dropped;
        recorded.closes.push((code.get(), critical_dropped));
        Ok(())
    }
}

struct TestClock {
    now: Instant,
    expired: std::sync::atomic::AtomicBool,
}

impl Clock for TestClock {
    fn now(&self) -> Instant {
        if self.expired.load(std::sync::atomic::Ordering::Relaxed) {
            self.now + Duration::from_secs(2)
        } else {
            self.now
        }
    }

    async fn sleep_until(&self, _: Instant) {
        pending().await
    }
}

fn endpoint() -> Endpoint {
    Endpoint {
        observed: Arc::default(),
        peer_control: ControlOpening::new(Some(1024)).unwrap().as_bytes().to_vec(),
        peer_control_eof: false,
        batch_control: false,
        response: response_bytes(b"answer"),
        response_eof: true,
        block_upload: false,
    }
}

fn client(
    endpoint: Endpoint,
) -> (
    Http3Client<Endpoint, TestClock>,
    Instant,
    Arc<Mutex<Observed>>,
) {
    let now = Instant::now();
    let observed = Arc::clone(&endpoint.observed);
    (
        Http3Client::new(
            endpoint,
            TestClock {
                now,
                expired: false.into(),
            },
            "127.0.0.1:443".parse().unwrap(),
            "localhost",
            "localhost",
        ),
        now + Duration::from_secs(1),
        observed,
    )
}

fn request() -> Request {
    let mut request = Request::new(
        Method::new("POST").unwrap(),
        RequestTarget::new("/dns-query").unwrap(),
        b"query".to_vec(),
    );
    request
        .headers
        .insert("host", b"localhost".as_slice())
        .unwrap();
    request
        .headers
        .insert("content-type", b"application/dns-message".as_slice())
        .unwrap();
    request
        .headers
        .insert("authorization", b"example".as_slice())
        .unwrap();
    request
}

fn frame(kind: u64, contents: &[u8]) -> Vec<u8> {
    let head = FrameHeader::encode(kind, contents.len() as u64).unwrap();
    let mut wire = head.as_bytes().to_vec();
    wire.extend_from_slice(contents);
    wire
}

fn response_bytes(data: &[u8]) -> Vec<u8> {
    let mut head = Vec::new();
    qpack::encode(
        &mut head,
        &[
            Field::new(b":status", b"200", false),
            Field::new(b"content-type", b"application/dns-message", false),
            Field::new(b"content-length", data.len().to_string().as_bytes(), false),
        ],
        Config::default().fields,
    )
    .unwrap();
    [frame(HEADERS_FRAME, &head), frame(DATA_FRAME, data)].concat()
}

fn poll<T>(future: Pin<&mut impl Future<Output = T>>) -> Poll<T> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn immediate<T>(future: impl Future<Output = T>) -> T {
    match poll(pin!(future)) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("test fixture unexpectedly waited"),
    }
}

#[test]
fn short_writes_and_single_byte_reads_deliver_one_doh_post() {
    let (client, deadline, recorded) = client(endpoint());
    let response = immediate(client.execute(request(), deadline, 6)).unwrap();
    assert_eq!(response.version, Version::Http3);
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body, b"answer");
    let recorded = recorded.lock().unwrap();
    assert_eq!((recorded.connects, recorded.opened), (1, 1));
    assert!(recorded.upload_fin);
    assert_eq!(recorded.closes, [(NO_ERROR, false)]);
    let wire = recorded.upload.as_slice();
    let (head, suffix) = FrameRef::parse(wire, 1024).unwrap().unwrap();
    let decoded = qpack::decode(head.payload(), Config::default().fields).unwrap();
    let auth = decoded
        .iter()
        .find(|f| f.name.as_ref() == b"authorization")
        .unwrap();
    assert!(auth.never_index);
    let mut receiver = Receiver::request(Limits {
        frame: 1024,
        fields: Config::default().fields,
        body: 5,
    });
    let (Event::Request { method, target, .. }, after_head) =
        receiver.receive(wire).unwrap().unwrap()
    else {
        panic!("no request HEADERS")
    };
    assert_eq!(method.as_str(), "POST");
    assert_eq!(target.as_str(), "/dns-query");
    assert_eq!(after_head, suffix);
    assert!(matches!(
        receiver.receive(after_head).unwrap(),
        Some((Event::Data(b"query"), []))
    ));
    assert_eq!(receiver.finish(&[]), Ok(()));
}

#[test]
fn refuses_missing_settings_before_sending_post() {
    let mut fixture = endpoint();
    fixture.peer_control = vec![0, 0x21, 0];
    let (client, deadline, recorded) = client(fixture);
    assert!(immediate(client.execute(request(), deadline, 1024)).is_err());
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.opened, 0);
    assert!(recorded.upload.is_empty());
    assert_eq!(recorded.closes, [(MISSING_SETTINGS, false)]);
}

#[test]
fn peer_field_limit_prevents_opening_request_stream() {
    let mut fixture = endpoint();
    fixture.peer_control = ControlOpening::new(Some(16)).unwrap().as_bytes().to_vec();
    let (client, deadline, recorded) = client(fixture);
    assert!(immediate(client.execute(request(), deadline, 1024)).is_err());
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.opened, 0);
    assert_eq!(recorded.closes, [(LOAD, false)]);
}

#[test]
fn rejects_content_length_conflict_without_connecting() {
    let (client, deadline, recorded) = client(endpoint());
    let mut request = request();
    request
        .headers
        .insert("content-length", b"1".as_slice())
        .unwrap();
    assert_eq!(
        immediate(client.execute(request, deadline, 1024))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.connects, 0);
    assert!(recorded.closes.is_empty());
}

#[test]
fn failing_post_is_never_replayed() {
    let (client, deadline, recorded) = client(endpoint());
    assert!(immediate(client.execute(request(), deadline, 1)).is_err());
    let recorded = recorded.lock().unwrap();
    assert_eq!((recorded.connects, recorded.opened), (1, 1));
    assert_eq!(recorded.closes, [(LOAD, false)]);
}

#[test]
fn early_response_can_finish_while_the_peer_withholds_upload_credit() {
    let mut fixture = endpoint();
    fixture.block_upload = true;
    let (client, deadline, recorded) = client(fixture);
    let response = immediate(client.execute(request(), deadline, 1024)).unwrap();
    assert_eq!(response.body, b"answer");
    let recorded = recorded.lock().unwrap();
    assert!(!recorded.upload_fin);
    assert!(recorded.upload_dropped);
    assert_eq!(recorded.closes, [(NO_ERROR, false)]);
}

#[test]
fn goaway_or_closed_control_interrupts_pending_request() {
    for controller in [Some(frame(GOAWAY, &[0])), None] {
        let mut fixture = endpoint();
        fixture.response.clear();
        fixture.response_eof = false;
        let expected = if let Some(frame) = controller {
            fixture.peer_control.extend(frame);
            NO_ERROR
        } else {
            fixture.peer_control_eof = true;
            CRITICAL_STREAM
        };
        let (client, deadline, recorded) = client(fixture);
        assert!(immediate(client.execute(request(), deadline, 1024)).is_err());
        assert_eq!(recorded.lock().unwrap().closes, [(expected, false)]);
    }
}

#[test]
fn goaway_buffered_with_settings_disables_new_request_even_with_a_high_id() {
    let mut fixture = endpoint();
    fixture.batch_control = true;
    fixture.peer_control.extend(frame(GOAWAY, &[4]));
    let (client, deadline, recorded) = client(fixture);
    assert!(immediate(client.execute(request(), deadline, 1024)).is_err());
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.opened, 0);
    assert!(recorded.upload.is_empty());
    assert_eq!(recorded.closes, [(NO_ERROR, false)]);
}

#[test]
fn goaway_above_the_existing_request_id_allows_the_response_to_finish() {
    let mut fixture = endpoint();
    fixture.peer_control.extend(frame(GOAWAY, &[4]));
    let (client, deadline, recorded) = client(fixture);
    assert_eq!(
        immediate(client.execute(request(), deadline, 1024))
            .unwrap()
            .body,
        b"answer"
    );
    assert_eq!(recorded.lock().unwrap().closes, [(NO_ERROR, false)]);
}

#[test]
fn cancellation_and_absolute_deadline_close_once_without_replay() {
    for timed_out in [false, true] {
        let mut fixture = endpoint();
        fixture.response.clear();
        fixture.response_eof = false;
        let (client, deadline, recorded) = client(fixture);
        {
            let mut action = pin!(client.execute(request(), deadline, 1024));
            assert!(poll(action.as_mut()).is_pending());
            if timed_out {
                client
                    .clock
                    .expired
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                assert!(
                    matches!(poll(action.as_mut()), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::TimedOut)
                );
            }
        }
        let recorded = recorded.lock().unwrap();
        assert_eq!((recorded.connects, recorded.opened), (1, 1));
        assert_eq!(recorded.closes, [(REQUEST_CANCELLED, false)]);
    }
}

#[test]
fn expired_request_has_no_side_effects() {
    let (client, _, recorded) = client(endpoint());
    let error = immediate(client.execute(request(), client.clock.now(), 1024)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(recorded.lock().unwrap().connects, 0);
}
