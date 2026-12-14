use super::*;

fn field(name: &[u8], value: &[u8]) -> Field {
    Field {
        name: name.to_vec(),
        value: value.to_vec(),
        never_index: false,
    }
}

#[test]
fn rfc_request_example_without_huffman() {
    // RFC 7541 Appendix C.3.1.
    let bytes = b"\x82\x86\x84\x41\x0fwww.example.com";
    let mut decoder = Decoder::new(4096, 1024, 1024);
    assert_eq!(
        decoder.decode(bytes).unwrap(),
        [
            field(b":method", b"GET"),
            field(b":scheme", b"http"),
            field(b":path", b"/"),
            field(b":authority", b"www.example.com"),
        ]
    );
    assert_eq!(decoder.table_size(), 57);
    assert_eq!(
        decoder.decode(b"\xbe").unwrap()[0],
        field(b":authority", b"www.example.com")
    );
}

#[test]
fn dynamic_eviction_and_size_update() {
    let mut decoder = Decoder::new(64, 1024, 1024);
    decoder.decode(b"\x40\x01a\x01b").unwrap();
    decoder.decode(b"\x40\x01c\x01d").unwrap();
    assert_eq!(decoder.table_entries(), 1);
    assert_eq!(decoder.decode(b"\xbe").unwrap()[0], field(b"c", b"d"));
    decoder.decode(b"\x20").unwrap();
    assert_eq!(decoder.table_size(), 0);
    assert_eq!(decoder.decode(b"\xbe"), Err(Error::InvalidIndex));
    assert_eq!(decoder.decode(b"\x82"), Err(Error::Poisoned));
}

#[test]
fn bounds_and_invalid_huffman_poison_context() {
    let mut decoder = Decoder::new(4096, 1024, 41);
    assert_eq!(decoder.decode(b"\x82"), Err(Error::Limit));
    let mut decoder = Decoder::new(4096, 1024, 1024);
    assert_eq!(
        decoder.decode(b"\x41\x81\xff"),
        Err(Error::InvalidHuffman)
    );
    let mut decoder = Decoder::new(4096, 1024, 1024);
    assert_eq!(decoder.decode(b"\x82\x20"), Err(Error::InvalidTableSize));
    let mut decoder = Decoder::new(4096, 1024, 1024);
    assert_eq!(decoder.decode(&[255; 32]), Err(Error::IntegerOverflow));
}

#[test]
fn literal_roundtrip_and_sensitive_field() {
    let mut fields = vec![
        field(b":method", b"POST"),
        field(b"content-type", b"application/dns-message"),
        field(b"authorization", b"secret"),
    ];
    let bytes = encode(&fields, 1024).unwrap();
    fields[2].never_index = true;
    let mut decoder = Decoder::new(4096, 1024, 1024);
    assert_eq!(decoder.decode(&bytes).unwrap(), fields);
    assert_eq!(decoder.table_entries(), 0);
    assert_eq!(encode(&fields, 1), Err(Error::Limit));
}

#[test]
fn rfc_huffman_request_and_decoded_bound() {
    // RFC 7541 Appendix C.4.1.
    let bytes = [
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0,
        0xab, 0x90, 0xf4, 0xff,
    ];
    let mut decoder = Decoder::new(4096, 1024, 1024);
    let fields = decoder.decode(&bytes).unwrap();
    assert_eq!(fields[3], field(b":authority", b"www.example.com"));
    assert_eq!(decoder.table_size(), 57);
    let mut decoder = Decoder::new(4096, 1024, 56);
    assert_eq!(decoder.decode(&bytes[3..]), Err(Error::Limit));
    assert_eq!(decoder.decode(b"\x82"), Err(Error::Poisoned));
}
