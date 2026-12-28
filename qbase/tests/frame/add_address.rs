use bytes::Bytes;
use qbase::{
    frame::{io::WriteFrame, *},
    net::NatType,
    packet::Type,
};

#[test]
fn legacy_address_preserves_the_following_ping_and_stream() {
    // v0.12.0 ADD_ADDRESS, seq 0, 127.0.0.1, tire 0, FullCone.
    for port in [80u16, 4433] {
        let mut bytes = vec![0x80, 0x3d, 0x7e, 0x90, 0];
        bytes.extend(port.to_be_bytes());
        bytes.extend([127, 0, 0, 1, 0, 1]);
        bytes.extend([1, 0x0a, 0, 1, b'x']);
        let frames = FrameReader::new(Bytes::from(bytes), Type::Short(0.into()), 3).collect::<Result<Vec<_>, _>>().unwrap();
        let expected = AddAddressFrame::new(0, ([127, 0, 0, 1], port).into(), 0, NatType::FullCone);
        assert!(matches!(frames.as_slice(),
            [(Frame::AddAddress(frame), _), (Frame::Ping(_), _), (Frame::Stream(_, data), _)]
            if *frame == expected && data == b"x".as_slice()));
    }
}

#[test]
fn an_invalid_nat_type_cannot_alias_a_valid_legacy_candidate() {
    // NAT type 257 would become FullCone if truncated to a byte.
    let wire = Bytes::from_static(&[0x80, 0x3d, 0x7e, 0x90, 0, 0, 80, 127, 0, 0, 1, 0, 0x41, 1]);
    assert!(io::be_frame(&wire, Type::Short(0.into()), 0).is_err());
}

#[test]
fn legacy_ipv6_retransmits_the_released_format() {
    let wire = [0x80, 0x3d, 0x7e, 0x91, 7, 0x11, 0x51, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3];
    let frame = AddAddressFrame::new(7, "[::1]:4433".parse().unwrap(), 2, NatType::RestrictedPort);
    assert_eq!(super::parse_frame(&wire, frame.frame_type()), Frame::AddAddress(frame));
    let guaranteed = GuaranteedFrame::try_from(Frame::AddAddress(frame)).unwrap();
    assert_eq!(guaranteed, GuaranteedFrame::Reliable(ReliableFrame::AddAddress(frame)));
    let mut buf = Vec::new();
    buf.put_frame(&ReliableFrame::try_from(&Frame::from(guaranteed)).unwrap());
    assert_eq!(buf, wire);
    assert_eq!(buf.len(), frame.encoding_size());
    for len in 4..wire.len() {
        assert!(io::be_frame(&Bytes::copy_from_slice(&wire[..len]), Type::Short(0.into()), 0).is_err());
    }
}
