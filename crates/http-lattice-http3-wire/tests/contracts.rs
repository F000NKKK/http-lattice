use http_lattice_http3_wire::{ControlSettings, FrameHeader, FrameRef, Settings, WireError};

fn frame(bytes: &[u8]) -> FrameRef<'_> {
    let (frame, remaining) = FrameRef::parse(bytes, 4096).unwrap().unwrap();
    assert!(remaining.is_empty());
    frame
}

#[test]
fn split_prefix_and_body_are_incomplete_and_leave_the_following_frame_intact() {
    // An extension type encoded in two bytes, then a short payload and an
    // empty DATA frame. All slices alias the caller's input.
    let bytes = [0x40, 0x21, 0x03, b'd', b'n', b's', 0, 0];
    for end in 0..6 {
        assert_eq!(FrameRef::parse(&bytes[..end], 100).unwrap(), None);
    }
    let (head, remaining) = FrameRef::parse(&bytes, 3).unwrap().unwrap();
    assert_eq!(head.kind(), 0x21);
    assert_eq!(head.payload(), b"dns");
    assert_eq!(head.payload().as_ptr(), bytes[3..].as_ptr());
    assert_eq!(remaining, &[0, 0]);
    assert!(frame(remaining).payload().is_empty());
}

#[test]
fn frame_length_is_checked_before_waiting_for_the_payload() {
    assert_eq!(
        FrameRef::parse(&[0x01, 0x40, 0x40], 63),
        Err(WireError::FrameTooLarge)
    );
    assert_eq!(FrameRef::parse(&[0x01, 0x40, 0x40], 64).unwrap(), None);
}

#[test]
fn encoding_only_the_header_keeps_the_payload_separate() {
    let header = FrameHeader::encode(1, 64).unwrap();
    assert_eq!(header.as_bytes(), [1, 0x40, 0x40]);
    assert_eq!(
        FrameHeader::encode(1 << 62, 0).unwrap_err(),
        WireError::ValueOutOfRange
    );
    assert_eq!(
        FrameHeader::encode(0, 1 << 62).unwrap_err(),
        WireError::ValueOutOfRange
    );
}

#[test]
fn settings_ignore_extensions_and_expose_standard_and_qpack_values() {
    let bytes = [
        4, 10, 0x21, 0x45, 0x00, 0x06, 0x40, 0x80, 0x01, 0x10, 0x07, 0x04,
    ];
    let mut control = ControlSettings::default();
    assert_eq!(control.peer(), None);
    control.accept(frame(&bytes), 4).unwrap();
    let settings = control.peer().unwrap();
    assert_eq!(settings.max_field_section_size(), Some(128));
    assert_eq!(settings.qpack_max_table_capacity(), 16);
    assert_eq!(settings.qpack_blocked_streams(), 4);
    assert_eq!(
        control.accept(frame(&[4, 0]), 0),
        Err(WireError::UnexpectedSettings)
    );
    assert_eq!(control.peer(), Some(settings));
}

#[test]
fn incomplete_duplicate_reserved_and_over_budget_settings_are_not_published() {
    for (bytes, limit, error) in [
        (&[0, 0][..], 4, WireError::MissingSettings),
        (&[4, 1, 6], 4, WireError::IncompleteSetting),
        (&[4, 4, 6, 1, 6, 2], 4, WireError::DuplicateSetting(6)),
        (
            &[4, 4, 0x21, 0, 0x21, 1],
            4,
            WireError::DuplicateSetting(0x21),
        ),
        (&[4, 2, 2, 0], 4, WireError::ReservedSetting(2)),
        (&[4, 2, 6, 0], 0, WireError::TooManySettings),
    ] {
        let mut control = ControlSettings::default();
        assert_eq!(control.accept(frame(bytes), limit), Err(error));
        assert_eq!(control.peer(), None);
    }
    let mut control = ControlSettings::default();
    control.accept(frame(&[4, 0]), 0).unwrap();
    assert_eq!(control.peer(), Some(Settings::default()));
}
