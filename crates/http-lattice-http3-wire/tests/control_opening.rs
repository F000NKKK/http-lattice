use http_lattice_http3_wire::{
    ControlOpening, ControlSettings, FrameRef, UnidirectionalType, WireError,
};

#[test]
fn emits_the_initial_control_stream_and_default_settings_without_peer_input() {
    let opening = ControlOpening::new(None).unwrap();
    assert_eq!(opening.as_bytes(), &[0, 4, 2, 0x21, 0]);
    let (kind, frames) = UnidirectionalType::parse(opening.as_bytes()).unwrap();
    assert_eq!(kind, UnidirectionalType::Control);
    let (frame, remaining) = FrameRef::parse(frames, 2).unwrap().unwrap();
    assert!(remaining.is_empty());
    let mut peer = ControlSettings::default();
    peer.accept(frame, 1).unwrap();
    let settings = peer.peer().unwrap();
    assert_eq!(settings.max_field_section_size(), None);
    assert_eq!(settings.qpack_max_table_capacity(), 0);
    assert_eq!(settings.qpack_blocked_streams(), 0);
}

#[test]
fn advertises_the_exact_field_limit_and_no_dynamic_qpack() {
    for limit in [0, 63, 64, 16_384, (1 << 62) - 1] {
        let opening = ControlOpening::new(Some(limit)).unwrap();
        let (_, frames) = UnidirectionalType::parse(opening.as_bytes()).unwrap();
        let (frame, remaining) = FrameRef::parse(frames, 11).unwrap().unwrap();
        assert!(remaining.is_empty());
        let mut peer = ControlSettings::default();
        peer.accept(frame, 2).unwrap();
        let settings = peer.peer().unwrap();
        assert_eq!(settings.max_field_section_size(), Some(limit));
        assert_eq!(settings.qpack_max_table_capacity(), 0);
        assert_eq!(settings.qpack_blocked_streams(), 0);
    }
    assert_eq!(
        ControlOpening::new(Some(1 << 62)),
        Err(WireError::ValueOutOfRange)
    );
}

#[test]
fn classification_leaves_extension_and_qpack_payloads_with_the_caller() {
    for (number, expected) in [
        (0, UnidirectionalType::Control),
        (1, UnidirectionalType::Push),
        (2, UnidirectionalType::QpackEncoder),
        (3, UnidirectionalType::QpackDecoder),
        (0x21, UnidirectionalType::Unknown(0x21)),
    ] {
        let bytes = [number, 0x37, 0x42];
        let (kind, remaining) = UnidirectionalType::parse(&bytes).unwrap();
        assert_eq!(kind, expected);
        assert_eq!(remaining.as_ptr(), bytes[1..].as_ptr());
    }
    assert_eq!(UnidirectionalType::parse(&[0x40]), None);
    assert_eq!(
        UnidirectionalType::parse(&[0x40, 0x21, 1]),
        Some((UnidirectionalType::Unknown(0x21), &[1][..]))
    );
}
