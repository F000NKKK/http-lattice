use super::*;

const LIMITS: Limits = Limits {
    encoded: 1024,
    decoded: 2048,
};

#[test]
fn rfc_appendix_b1_literal_name_reference() {
    // :path=/index.html, raw value, RFC 9204 Appendix B.1.
    let wire = b"\x00\x00\x51\x0b/index.html";
    let fields = decode(wire, LIMITS).unwrap();
    assert_eq!(fields, [Field::new(b":path", b"/index.html", false)]);
    assert!(
        matches!(fields[0].value, Cow::Borrowed(value) if std::ptr::eq(value.as_ptr(), wire[4..].as_ptr()))
    );
}

#[test]
fn doh_headers_use_static_indices_and_round_trip() {
    let fields = [
        Field::new(b":method", b"POST", false),
        Field::new(b":scheme", b"https", false),
        Field::new(b":authority", b"resolver.example", false),
        Field::new(b":path", b"/dns-query", false),
        Field::new(b"accept", b"application/dns-message", false),
        Field::new(b"content-type", b"application/dns-message", false),
    ];
    let mut wire = vec![0xaa];
    encode(&mut wire, &fields, LIMITS).unwrap();
    assert_eq!(&wire[..5], &[0xaa, 0, 0, 0xd4, 0xd7]);
    assert_eq!(&wire[wire.len() - 2..], &[0xde, 0xec]);
    assert_eq!(decode(&wire[1..], LIMITS).unwrap(), fields);
}

#[test]
fn all_static_indices_round_trip_in_order() {
    for (index, &(name, value)) in TABLE.iter().enumerate() {
        let mut wire = vec![0, 0];
        integer::encode(&mut wire, index, 6, 0xc0);
        let fields = decode(&wire, LIMITS).unwrap();
        assert_eq!(fields, [Field::new(name, value, false)]);
        let mut reencoded = Vec::new();
        encode(&mut reencoded, &fields, LIMITS).unwrap();
        assert_eq!(reencoded, wire);
    }
}

#[test]
fn huffman_name_and_value_keep_never_index() {
    let fields = [
        Field::new(b"x-example", b"www.example.com", true),
        Field::new(b":method", b"GET", true),
        Field::new(b"x-example", b"\xff", false),
    ];
    let mut wire = Vec::new();
    encode(&mut wire, &fields, LIMITS).unwrap();
    assert_eq!(wire[2] & 0xf8, 0x38);
    let decoded = decode(&wire, LIMITS).unwrap();
    assert_eq!(decoded, fields);
    assert!(matches!(decoded[0].name, Cow::Owned(_)));
    assert!(matches!(decoded[0].value, Cow::Owned(_)));
    assert!(matches!(decoded[1].name, Cow::Borrowed(_)));
    assert!(matches!(decoded[2].value, Cow::Borrowed(_)));
}

#[test]
fn zero_dynamic_capacity_allows_positive_base_and_rejects_references() {
    assert_eq!(
        decode(&[0, 3, 0xc0], LIMITS).unwrap(),
        [Field::new(b":authority", b"", false)]
    );
    assert_eq!(decode(&[0, 0x80], LIMITS), Err(Error::InvalidBase));
    for wire in [
        [1, 0, 0xc0],
        [0, 0, 0x80],
        [0, 0, 0x40],
        [0, 0, 0x10],
        [0, 0, 0],
    ] {
        assert_eq!(decode(&wire, LIMITS), Err(Error::DynamicReference));
    }
}

#[test]
fn complete_payload_checks_index_integer_huffman_and_truncation() {
    assert_eq!(decode(&[0, 0, 0xff, 36], LIMITS), Err(Error::InvalidIndex));
    assert_eq!(
        decode(&[0, 0, 0x51, 0x81, 0xff], LIMITS),
        Err(Error::Compression(CompressionError::InvalidHuffman))
    );
    for wire in [&[][..], &[0], &[0, 0, 0xff], &[0, 0, 0x51, 2, b'x']] {
        assert_eq!(decode(wire, LIMITS), Err(Error::Truncated));
    }
    let mut wire = vec![0, 0, 0xff];
    wire.extend_from_slice(&[0xff; 12]);
    assert_eq!(
        decode(&wire, LIMITS),
        Err(Error::Compression(CompressionError::IntegerOverflow))
    );
}

#[test]
fn budgets_include_overhead_and_preserve_existing_output() {
    let fields = [
        Field::new(b":method", b"GET", false),
        Field::new(b":authority", b"www.example.com", false),
    ];
    let decoded = 2 * FIELD_OVERHEAD + 7 + 3 + 10 + 15;
    let mut out = vec![0xaa];
    encode(&mut out, &fields, LIMITS).unwrap();
    let limits = Limits {
        encoded: out.len() - 1,
        decoded,
    };
    assert_eq!(decode(&out[1..], limits).unwrap(), fields);
    for limits in [
        Limits {
            encoded: limits.encoded - 1,
            ..limits
        },
        Limits {
            decoded: limits.decoded - 1,
            ..limits
        },
    ] {
        assert_eq!(decode(&out[1..], limits), Err(Error::Limit));
        let mut prior = vec![0xaa];
        assert_eq!(encode(&mut prior, &fields, limits), Err(Error::Limit));
        assert_eq!(prior, [0xaa]);
    }
}

#[test]
fn headers_frame_preserves_following_data_frame() {
    use crate::{FrameHeader, FrameRef, HEADERS_FRAME};

    let mut payload = Vec::new();
    let fields = [
        Field::new(b":status", b"200", false),
        Field::new(b"content-type", b"application/dns-message", false),
    ];
    encode(&mut payload, &fields, LIMITS).unwrap();
    let header = FrameHeader::encode(HEADERS_FRAME, payload.len() as u64).unwrap();
    let mut wire = header.as_bytes().to_vec();
    wire.extend_from_slice(&payload);
    let next = [0, 3, 1, 2, 3];
    wire.extend_from_slice(&next);
    let (frame, remaining) = FrameRef::parse(&wire, LIMITS.encoded).unwrap().unwrap();
    assert_eq!(frame.kind(), HEADERS_FRAME);
    assert_eq!(decode(frame.payload(), LIMITS).unwrap(), fields);
    assert_eq!(remaining, next);
}
