use qbase::{
    frame::{io::WriteFrame, *},
    packet::r#type::{Type, short::OneRtt},
    varint::VarInt,
};

#[test]
fn new_candidate_preserves_wide_varints() {
    let sequence = VarInt::MAX;
    let retire = VarInt::from_u64(1 << 40).unwrap();
    let tire = VarInt::from_u64(1 << 32).unwrap();
    let frame = NewCandidateFrame::new(sequence, retire, "127.0.0.1:80".parse().unwrap(), tire, qbase::net::NatType::FullCone);
    let mut buf = bytes::BytesMut::new();
    buf.put_frame(&frame);
    let Frame::NewCandidate(decoded) = super::parse_frame(&buf, frame.frame_type()) else {
        panic!()
    };
    assert_eq!(decoded.sequence(), sequence);
    assert_eq!(decoded.retire_prior_to(), retire);
    assert_eq!(decoded.tier(), tire);
}

#[test]
fn test_new_candidate_frame() {
    let frame =
        NewCandidateFrame::new(1u32.into(), 0u32.into(), "127.0.0.1:8080".parse().unwrap(), 1u32.into(), qbase::net::NatType::FullCone);
    let mut buf = bytes::BytesMut::new();
    buf.put_frame(&frame);
    assert_eq!(&buf[..6], &[0x80, 0x3d, 0x7e, 0x98, 1, 0]);
    assert_eq!(GuaranteedFrame::try_from(Frame::NewCandidate(frame)).unwrap(), GuaranteedFrame::Reliable(frame.into()));
    for len in 4..buf.len() {
        assert!(io::be_frame(&bytes::Bytes::copy_from_slice(&buf[..len]), Type::Short(0.into()), 0).is_err());
    }
    assert_eq!(super::parse_frame(&buf, frame.frame_type()), Frame::NewCandidate(frame));
}

#[test]
fn test_new_candidate_frame_retire_prior_to() {
    let frame = NewCandidateFrame::new(7u32.into(), 7u32.into(), "[::1]:8080".parse().unwrap(), 1u32.into(), qbase::net::NatType::FullCone);
    let mut buf = bytes::BytesMut::new();
    buf.put_frame(&frame);
    assert_eq!(buf.len(), frame.encoding_size());
    assert_eq!(super::parse_frame(&buf, frame.frame_type()), Frame::NewCandidate(frame));

    // The sequence number follows the 4-byte frame type, then Retire Prior To.
    assert_eq!(buf[..6], [0x80, 0x3d, 0x7e, 0x99, 7, 7]);
    buf[5] = 8;
    assert!(io::be_frame(&buf.freeze(), Type::Short(OneRtt(0.into())), 0).is_err());
}
