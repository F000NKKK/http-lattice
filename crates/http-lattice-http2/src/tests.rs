use super::*;

fn wire(kind: Kind, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let header = Header::new(
        payload.len() as u32,
        kind,
        flags,
        StreamId::new(stream).unwrap(),
    )
    .unwrap();
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(payload);
    wire
}

#[test]
fn fragmented_and_concatenated_frames() {
    let mut bytes = wire(Kind::DATA, 8, 1, b"\x02abc\0\0");
    let end = bytes.len();
    bytes.extend(wire(Kind::PING, 0, 0, b"12345678"));
    for prefix in 0..end {
        assert!(
            Frame::parse(&bytes[..prefix], DEFAULT_MAX_FRAME_SIZE)
                .unwrap()
                .is_none()
        );
    }
    let (frame, tail) = Frame::parse(&bytes, DEFAULT_MAX_FRAME_SIZE)
        .unwrap()
        .unwrap();
    assert_eq!(frame.data().unwrap(), b"abc");
    assert_eq!(frame.payload().len(), 6);
    let (ping, tail) = Frame::parse(tail, DEFAULT_MAX_FRAME_SIZE).unwrap().unwrap();
    assert_eq!(ping.header().kind(), Kind::PING);
    assert!(tail.is_empty());
}

#[test]
fn validates_lengths_streams_and_settings() {
    for bytes in [
        wire(Kind::DATA, 0, 0, b"x"),
        wire(Kind::PING, 0, 0, b"short"),
        wire(Kind::SETTINGS, 1, 0, &[0; 6]),
        wire(Kind::WINDOW_UPDATE, 0, 1, &[0; 4]),
        wire(Kind::DATA, 8, 1, b"\x05x"),
        wire(Kind::SETTINGS, 0, 0, &Setting { id: 2, value: 2 }.encode()),
    ] {
        assert!(Frame::parse(&bytes, DEFAULT_MAX_FRAME_SIZE).is_err());
    }
    let oversized = Header::new(16_385, Kind::DATA, 0, StreamId::new(1).unwrap()).unwrap();
    assert!(matches!(
        Frame::parse(&oversized.encode(), DEFAULT_MAX_FRAME_SIZE),
        Err(Error::FrameSize)
    ));
}

#[test]
fn continuation_cannot_be_interleaved() {
    let mut sequence = HeaderSequence::default();
    let header =
        |kind, flags, stream| Header::new(0, kind, flags, StreamId::new(stream).unwrap()).unwrap();
    sequence.observe(header(Kind::HEADERS, 0, 1)).unwrap();
    assert_eq!(sequence.pending(), StreamId::new(1));
    assert_eq!(
        sequence.observe(header(Kind::PING, 0, 0)),
        Err(Error::Protocol)
    );
    assert_eq!(
        sequence.observe(header(Kind::CONTINUATION, 4, 3)),
        Err(Error::Protocol)
    );
    sequence.observe(header(Kind::CONTINUATION, 4, 1)).unwrap();
    assert_eq!(sequence.pending(), None);
    assert_eq!(
        sequence.observe(header(Kind::CONTINUATION, 4, 1)),
        Err(Error::Protocol)
    );
}
