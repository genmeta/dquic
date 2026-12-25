use qbase::frame::{io::WriteFrame, *};
#[test]
fn test_new_candidate_frame() {
    let frame = NewCandidateFrame::new(1, "127.0.0.1:8080".parse().unwrap(), 1, qbase::net::NatType::FullCone);
    let mut buf = bytes::BytesMut::new();
    buf.put_frame(&frame);
    assert_eq!(super::parse_frame(&buf, frame.frame_type()), Frame::NewCandidate(frame));
}
