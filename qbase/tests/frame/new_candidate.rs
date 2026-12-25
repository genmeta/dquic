use qbase::{
    frame::{io::WriteFrame, *},
    packet::r#type::{Type, short::OneRtt},
};
#[test]
fn test_new_candidate_frame() {
    let frame = NewCandidateFrame::new(1, "127.0.0.1:8080".parse().unwrap(), 1, qbase::net::NatType::FullCone);
    let mut buf = bytes::BytesMut::new();
    buf.put_frame(&frame);
    assert_eq!(super::parse_frame(&buf, frame.frame_type()), Frame::NewCandidate(frame));
}

#[test]
fn test_new_candidate_frame_retire_prior_to() {
    let frame = NewCandidateFrame::new(7, "[::1]:8080".parse().unwrap(), 1, qbase::net::NatType::FullCone).with_retire_prior_to(7);
    let mut buf = bytes::BytesMut::new();
    buf.put_frame(&frame);
    assert_eq!(buf.len(), frame.encoding_size());
    assert_eq!(super::parse_frame(&buf, frame.frame_type()), Frame::NewCandidate(frame));

    // The sequence number follows the 4-byte frame type, then Retire Prior To.
    assert_eq!(buf[4..6], [7, 7]);
    buf[5] = 8;
    assert!(io::be_frame(&buf.freeze(), Type::Short(OneRtt(0.into())), 0).is_err());
}
