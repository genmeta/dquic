use qbase::frame::{AckFrame, EncodeSize};
use qevent::quic::QuicFrame;

#[test]
fn candidate_frames_keep_their_wire_ids_in_both_directions() {
    use qbase::{
        frame::{AddAddressFrame, Frame, NewCandidateFrame, ReliableFrame},
        net::NatType,
    };
    let addr = "127.0.0.1:4433".parse().unwrap();
    for (frame, id) in [
        (Frame::<()>::AddAddress(AddAddressFrame::new(1, addr, 0, NatType::FullCone)), 0x3d7e90),
        (Frame::NewCandidate(NewCandidateFrame::new(1u32.into(), 0u32.into(), addr, 0u32.into(), NatType::FullCone)), 0x3d7e98),
    ] {
        let expected = QuicFrame::Unknow { frame_type_bytes: id, raw: None };
        assert_eq!(QuicFrame::from(&frame), expected);
        assert_eq!(QuicFrame::from(&ReliableFrame::try_from(&frame).unwrap()), expected);
    }
}

#[test]
fn ack() {
    // 123 56 9
    let frame = AckFrame::new(9u32.into(), 1000u32.into(), 0u32.into(), vec![(1u32.into(), 1u32.into()), (0u32.into(), 2u32.into())], None);

    let encoding_size = frame.encoding_size();

    let quic_frame: QuicFrame = (&frame).into();
    assert_eq!(
        quic_frame,
        QuicFrame::Ack {
            ack_delay: Some(1.0),
            acked_ranges: vec![[9, 9], [5, 6], [1, 3]],
            ect1: None,
            ect0: None,
            ce: None,
            length: Some(encoding_size as u32),
            payload_length: None,
        }
    );
}
