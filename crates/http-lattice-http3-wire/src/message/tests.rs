use super::*;
use crate::{FrameHeader, qpack::Field};

const LIMITS: Limits = Limits {
    frame: 1024,
    fields: qpack::Limits {
        encoded: 512,
        decoded: 1024,
    },
    body: 128,
};

fn frame(kind: u64, contents: &[u8]) -> Vec<u8> {
    let head = FrameHeader::encode(kind, contents.len() as u64).unwrap();
    let mut bytes = head.as_bytes().to_vec();
    bytes.extend_from_slice(contents);
    bytes
}

fn fields(fields: &[Field<'_>]) -> Vec<u8> {
    let mut payload = Vec::new();
    qpack::encode(&mut payload, fields, LIMITS.fields).unwrap();
    frame(HEADERS_FRAME, &payload)
}

fn doh_headers(length: &[u8]) -> Vec<u8> {
    fields(&[
        Field::new(b":method", b"POST", false),
        Field::new(b":scheme", b"https", false),
        Field::new(b":authority", b"resolver.example", false),
        Field::new(b":path", b"/dns-query", false),
        Field::new(b"content-type", b"application/dns-message", false),
        Field::new(b"content-length", length, false),
    ])
}

fn response_to(method: &str) -> Receiver {
    Receiver::response(&Method::new(method).unwrap(), LIMITS)
}

#[test]
fn doh_accepts_fragmented_request_and_borrowed_body_through_fin() {
    // One ordinary A query for example.com, without DNS transport dependencies.
    let query =
        b"\x00\x2a\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let header = doh_headers(query.len().to_string().as_bytes());
    let mut request = Receiver::request(LIMITS);
    for end in 0..header.len() {
        assert!(request.receive(&header[..end]).unwrap().is_none());
    }
    let body = frame(DATA_FRAME, query);
    let response_bytes = [header, body].concat();
    let (
        Event::Request {
            method,
            target,
            headers,
        },
        suffix,
    ) = request.receive(&response_bytes).unwrap().unwrap()
    else {
        panic!("expected request")
    };
    assert_eq!(method.as_str(), "POST");
    assert_eq!(target.as_str(), "/dns-query");
    assert_eq!(headers.get("host"), Some(b"resolver.example".as_slice()));
    assert_eq!(
        headers.get("content-type"),
        Some(b"application/dns-message".as_slice())
    );
    let (Event::Data(bytes), remainder) = request.receive(suffix).unwrap().unwrap() else {
        panic!("expected DATA");
    };
    assert_eq!(bytes, query);
    assert!(std::ptr::eq(bytes.as_ptr(), suffix[2..].as_ptr()));
    assert!(request.finish(remainder).is_ok());
    assert_eq!(request.receive(&[]).unwrap_err(), Error::Closed);
}

#[test]
fn informational_final_body_and_trailers_follow_wire_order() {
    let mut response = response_to("POST");
    let early = fields(&[Field::new(b":status", b"103", false)]);
    let final_section = fields(&[
        Field::new(b":status", b"200", false),
        Field::new(b"content-type", b"application/dns-message", false),
        Field::new(b"content-length", b"4", false),
    ]);
    let trailer = fields(&[Field::new(b"signature", b"test", true)]);
    for (bytes, code) in [(&early, 103), (&early, 103), (&final_section, 200)] {
        let (Event::Response { status, .. }, suffix) = response.receive(bytes).unwrap().unwrap()
        else {
            panic!("expected response")
        };
        assert_eq!(status.as_u16(), code);
        assert!(suffix.is_empty());
    }
    for bytes in [b"ab", b"cd"] {
        assert!(
            matches!(response.receive(&frame(DATA_FRAME, bytes)).unwrap(), Some((Event::Data(value), [])) if value == bytes)
        );
    }
    let (Event::Trailers(trailers), suffix) = response.receive(&trailer).unwrap().unwrap() else {
        panic!("expected trailers")
    };
    assert_eq!(trailers.get("signature"), Some(b"test".as_slice()));
    assert_eq!(response.finish(suffix), Ok(()));
}

#[test]
fn rejects_known_frame_in_wrong_phase_before_returning_data() {
    let body = frame(DATA_FRAME, b"x");
    let request = doh_headers(b"0");
    let trailers = fields(&[Field::new(b"x-id", b"q", false)]);
    let mut incoming = Receiver::request(LIMITS);
    assert_eq!(
        incoming.receive(&body).unwrap_err(),
        Error::UnexpectedFrame(DATA_FRAME)
    );
    assert_eq!(incoming.receive(&request).unwrap_err(), Error::Closed);
    for (bytes, kind) in [(&body, DATA_FRAME), (&trailers, HEADERS_FRAME)] {
        let mut incoming = Receiver::request(LIMITS);
        incoming.receive(&request).unwrap();
        incoming.receive(&trailers).unwrap();
        assert_eq!(
            incoming.receive(bytes).unwrap_err(),
            Error::UnexpectedFrame(kind)
        );
    }
    let mut response = response_to("GET");
    response
        .receive(&fields(&[Field::new(b":status", b"103", false)]))
        .unwrap();
    assert_eq!(
        response.receive(&body).unwrap_err(),
        Error::UnexpectedFrame(DATA_FRAME)
    );
}

#[test]
fn skips_unknown_extensions_but_not_known_forbidden_frames() {
    let mut incoming = Receiver::request(LIMITS);
    let extension = frame(0x21, b"extension");
    assert!(matches!(
        incoming.receive(&extension).unwrap(),
        Some((Event::Unknown, []))
    ));
    incoming.receive(&doh_headers(b"0")).unwrap();
    incoming.receive(&fields(&[])).unwrap();
    assert!(matches!(
        incoming.receive(&extension).unwrap(),
        Some((Event::Unknown, []))
    ));
    assert_eq!(incoming.finish(&[]), Ok(()));
    for kind in [
        0x02,
        0x03,
        SETTINGS_FRAME,
        0x05,
        0x06,
        0x07,
        0x08,
        0x09,
        0x0d,
    ] {
        assert_eq!(
            Receiver::request(LIMITS)
                .receive(&frame(kind, &[]))
                .unwrap_err(),
            Error::UnexpectedFrame(kind)
        );
    }
}

#[test]
fn frame_body_and_length_limits_are_independent() {
    let mut incoming = Receiver::request(Limits { body: 2, ..LIMITS });
    assert_eq!(
        incoming.receive(&doh_headers(b"3")).unwrap_err(),
        Error::BodyLimit
    );
    let no_length = fields(&[Field::new(b":status", b"200", false)]);
    let mut incoming =
        Receiver::response(&Method::new("GET").unwrap(), Limits { body: 2, ..LIMITS });
    incoming.receive(&no_length).unwrap();
    incoming.receive(&frame(DATA_FRAME, b"ab")).unwrap();
    assert_eq!(
        incoming.receive(&frame(DATA_FRAME, b"c")).unwrap_err(),
        Error::BodyLimit
    );
    let mut incoming = Receiver::request(LIMITS);
    incoming.receive(&doh_headers(b"1")).unwrap();
    assert_eq!(
        incoming.receive(&frame(DATA_FRAME, b"ab")).unwrap_err(),
        Error::MalformedMessage
    );
    let oversized_prefix = FrameHeader::encode(DATA_FRAME, 1025).unwrap();
    let mut incoming = Receiver::request(LIMITS);
    assert_eq!(
        incoming.receive(oversized_prefix.as_bytes()).unwrap_err(),
        Error::Frame(WireError::FrameTooLarge)
    );
}

#[test]
fn fin_is_not_success_after_partial_frame_or_short_body() {
    let mut incoming = Receiver::request(LIMITS);
    incoming.receive(&doh_headers(b"2")).unwrap();
    assert_eq!(incoming.finish(&[]), Err(Error::MalformedMessage));
    let mut incoming = Receiver::request(LIMITS);
    incoming.receive(&doh_headers(b"2")).unwrap();
    assert_eq!(
        incoming.receive(&fields(&[])).unwrap_err(),
        Error::MalformedMessage
    );
    let mut incoming = Receiver::request(LIMITS);
    incoming.receive(&doh_headers(b"2")).unwrap();
    let partial = [0, 2, b'x'];
    assert!(incoming.receive(&partial).unwrap().is_none());
    assert_eq!(incoming.finish(&partial), Err(Error::Incomplete));
    let mut response = response_to("GET");
    response
        .receive(&fields(&[Field::new(b":status", b"103", false)]))
        .unwrap();
    assert_eq!(response.finish(&[]), Err(Error::Incomplete));
}

#[test]
fn rejects_malformed_pseudo_fields_and_connection_specific_fields() {
    let mut base = vec![
        Field::new(b":method", b"GET", false),
        Field::new(b":path", b"/dns-query", false),
        Field::new(b":scheme", b"https", false),
        Field::new(b":authority", b"resolver.example", false),
    ];
    for field in [
        Field::new(b":authority", b"other.example", false),
        Field::new(b":status", b"200", false),
        Field::new(b"host", b"other.example", false),
        Field::new(b"connection", b"close", false),
        Field::new(b"X-Capital", b"x", false),
        Field::new(b"te", b"gzip", false),
        Field::new(b"x-empty", b" trailing ", false),
    ] {
        base.push(field);
        assert_eq!(
            Receiver::request(LIMITS)
                .receive(&fields(&base))
                .unwrap_err(),
            Error::MalformedMessage
        );
        base.pop();
    }
    base.insert(0, Field::new(b"x-id", b"first", false));
    assert_eq!(
        Receiver::request(LIMITS)
            .receive(&fields(&base))
            .unwrap_err(),
        Error::MalformedMessage
    );
    base.remove(0);
    base.pop();
    assert_eq!(
        Receiver::request(LIMITS)
            .receive(&fields(&base))
            .unwrap_err(),
        Error::MalformedMessage
    );
    base.push(Field::new(b"host", b"resolver.example", false));
    base.push(Field::new(b"te", b"trailers", false));
    assert!(Receiver::request(LIMITS).receive(&fields(&base)).is_ok());
    let mut bad = response_to("GET");
    assert_eq!(
        bad.receive(&fields(&[Field::new(b":status", b"101", false)]))
            .unwrap_err(),
        Error::MalformedMessage
    );
}

#[test]
fn head_and_304_metadata_do_not_spend_the_body_limit() {
    for (method, code) in [("HEAD", b"200"), ("GET", b"304")] {
        let headers = fields(&[
            Field::new(b":status", code, false),
            Field::new(b"content-length", b"1048576", false),
        ]);
        let mut incoming = response_to(method);
        incoming.receive(&headers).unwrap();
        assert_eq!(incoming.finish(&[]), Ok(()));
        let mut incoming = response_to(method);
        incoming.receive(&headers).unwrap();
        assert_eq!(
            incoming.receive(&frame(DATA_FRAME, b"x")).unwrap_err(),
            Error::MalformedMessage
        );
    }
    let mut bad = response_to("GET");
    assert_eq!(
        bad.receive(&fields(&[
            Field::new(b":status", b"204", false),
            Field::new(b"content-length", b"0", false),
        ]))
        .unwrap_err(),
        Error::MalformedMessage
    );
}

#[test]
fn forbids_trailer_pseudo_fields_and_content_length() {
    for trailers in [
        [Field::new(b":method", b"GET", false)],
        [Field::new(b"content-length", b"0", false)],
    ] {
        let mut incoming = Receiver::request(LIMITS);
        incoming.receive(&doh_headers(b"0")).unwrap();
        assert_eq!(
            incoming.receive(&fields(&trailers)).unwrap_err(),
            Error::MalformedMessage
        );
    }
}
