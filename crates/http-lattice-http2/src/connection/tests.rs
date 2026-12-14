use http_lattice_model::{Method, RequestTarget};

use super::*;

fn request(body: Vec<u8>) -> Request {
    let mut request = Request::new(
        Method::new("POST").unwrap(),
        RequestTarget::new("/dns-query").unwrap(),
        body,
    );
    request
        .headers
        .insert("host", b"localhost".as_slice())
        .unwrap();
    request
}

fn observe(
    session: &mut ClientConnection,
    kind: Kind,
    flags: u8,
    stream: StreamId,
    payload: &[u8],
) -> Result<Effects, SessionError> {
    let mut bytes = Header::new(payload.len() as u32, kind, flags, stream)?
        .encode()
        .to_vec();
    bytes.extend_from_slice(payload);
    let frame = Frame::parse(&bytes, crate::DEFAULT_MAX_FRAME_SIZE)?
        .unwrap()
        .0;
    session.observe(frame)
}

fn session() -> ClientConnection {
    let (mut session, preface) =
        ClientConnection::new("localhost".into(), Scheme::Https, Config::default()).unwrap();
    assert!(preface.starts_with(CLIENT_PREFACE));
    let zero = StreamId::new(0).unwrap();
    let effects = observe(&mut session, Kind::SETTINGS, 0, zero, &[]).unwrap();
    assert_eq!(effects.controls, [Control::SettingsAck]);
    observe(&mut session, Kind::SETTINGS, 1, zero, &[]).unwrap();
    session
}

#[test]
fn independent_responses_in_reverse_order() {
    let mut session = session();
    let a = session.open(request(b"abc".to_vec()), 3).unwrap();
    let b = session.open(request(Vec::new()), 3).unwrap();
    assert_eq!(a.body, b"abc");
    assert_eq!(session.available(a.stream).unwrap(), 3);
    assert!(session.data_header(a.stream, 3).unwrap().has(1));
    observe(&mut session, Kind::HEADERS, 4, a.stream, b"\x88").unwrap();
    observe(&mut session, Kind::HEADERS, 0, b.stream, b"\x88").unwrap();
    observe(&mut session, Kind::CONTINUATION, 4, b.stream, &[]).unwrap();
    let effects = observe(&mut session, Kind::DATA, 1, b.stream, b"two").unwrap();
    assert!(
        matches!(&effects.events[..], [Event::Response { stream, response }] if *stream == b.stream && response.body == b"two")
    );
    let effects = observe(&mut session, Kind::DATA, 1, a.stream, b"one").unwrap();
    assert!(
        matches!(&effects.events[..], [Event::Response { stream, response }] if *stream == a.stream && response.body == b"one")
    );
    assert!(session.streams.is_empty());
    assert_eq!(session.receive.connection(), DEFAULT_WINDOW);
}

#[test]
fn rejects_content_length_mismatch_and_poisoned_session() {
    let mut session = session();
    let id = session.open(request(Vec::new()), 10).unwrap().stream;
    // :status 200, literal content-length: 3 (static name index 28).
    observe(&mut session, Kind::HEADERS, 4, id, b"\x88\x0f\x0d\x013").unwrap();
    assert!(matches!(
        observe(&mut session, Kind::DATA, 1, id, b"ab"),
        Err(SessionError::Message)
    ));
    assert!(session.failed());
    assert!(matches!(
        session.open(request(Vec::new()), 10),
        Err(SessionError::Closed)
    ));
}

#[test]
fn cancel_does_not_break_other_streams() {
    let mut session = session();
    let a = session.open(request(Vec::new()), 3).unwrap().stream;
    let b = session.open(request(Vec::new()), 3).unwrap().stream;
    let effects = session.cancel(a).unwrap();
    assert!(
        effects
            .controls
            .contains(&Control::Reset { stream: a, code: 8 })
    );
    let effects = observe(&mut session, Kind::DATA, 0, a, b"old").unwrap();
    assert_eq!(effects.controls.len(), 1);
    let effects = observe(&mut session, Kind::HEADERS, 5, b, b"\x88").unwrap();
    assert!(matches!(&effects.events[..], [Event::Response { stream, .. }] if *stream == b));
}

#[test]
fn incremental_input_preserves_suffix_and_waits_for_payload() {
    let (mut session, _) =
        ClientConnection::new("localhost".into(), Scheme::Https, Config::default()).unwrap();
    let zero = StreamId::new(0).unwrap();
    let settings = Header::new(6, Kind::SETTINGS, 0, zero).unwrap().encode();
    let ping = Header::new(8, Kind::PING, 0, zero).unwrap().encode();
    let mut bytes = settings.to_vec();
    bytes.extend_from_slice(
        &Setting {
            id: 5,
            value: 32768,
        }
        .encode(),
    );
    bytes.extend_from_slice(&ping);
    bytes.extend_from_slice(b"12345678");

    for end in 0..15 {
        assert!(session.observe_bytes(&bytes[..end]).unwrap().is_none());
        assert!(!session.ready());
    }
    let (effects, suffix) = session.observe_bytes(&bytes).unwrap().unwrap();
    assert_eq!(effects.controls, [Control::SettingsAck]);
    assert!(session.ready());
    assert_eq!(suffix, &bytes[15..]);
    let (effects, suffix) = session.observe_bytes(suffix).unwrap().unwrap();
    assert_eq!(effects.controls, [Control::PingAck(*b"12345678")]);
    assert!(suffix.is_empty());
}

#[test]
fn oversized_input_is_rejected_before_payload_arrives() {
    let mut session = session();
    let zero = StreamId::new(0).unwrap();
    let header = Header::new(DEFAULT_MAX_FRAME_SIZE + 1, Kind(99), 0, zero)
        .unwrap()
        .encode();
    assert!(matches!(
        session.observe_bytes(&header),
        Err(SessionError::Wire(Error::FrameSize))
    ));
    assert!(session.failed());
    assert!(matches!(
        session.observe_bytes(&[]),
        Err(SessionError::Closed)
    ));
}

#[test]
fn pre_parsed_frame_cannot_bypass_local_limit() {
    let mut session = session();
    let zero = StreamId::new(0).unwrap();
    // Peer SETTINGS permits larger outbound frames, not inbound frames.
    observe(
        &mut session,
        Kind::SETTINGS,
        0,
        zero,
        &Setting {
            id: 5,
            value: 32768,
        }
        .encode(),
    )
    .unwrap();
    let length = DEFAULT_MAX_FRAME_SIZE + 1;
    let mut bytes = Header::new(length, Kind(99), 0, zero)
        .unwrap()
        .encode()
        .to_vec();
    bytes.resize(9 + length as usize, 0);
    let frame = Frame::parse(&bytes, 32768).unwrap().unwrap().0;
    assert!(matches!(
        session.observe(frame),
        Err(SessionError::Wire(Error::FrameSize))
    ));
    assert!(session.failed());
}
