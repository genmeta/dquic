use std::task::{Context, Poll, Waker};

use bytes::{BufMut, BytesMut};
use qbase::{
    frame::*,
    packet::{GetType, OneRttHeader, assemble::*},
};

#[test]
fn path_validation_content_survives_mixed_frames_in_either_order() {
    use qbase::packet::PacketContent;

    assert!(PacketContent::PathValidate > PacketContent::EffectivePayload);
    assert!(PacketContent::PathValidate.is_effective_payload());
    assert!(PacketContent::PathValidate.is_ack_eliciting());
    for validation in [FrameType::PathChallenge, FrameType::PathResponse] {
        for other in [
            FrameType::Ack(Ecn::None),
            FrameType::Padding,
            FrameType::Ping,
            FrameType::Crypto,
            FrameType::Stream(Offset::Zero, Len::Explicit, Fin::No),
        ] {
            for frames in [[validation, other], [other, validation]] {
                let mut sent = PacketContent::default();
                let mut received = PacketContent::default();
                for frame in frames {
                    sent += frame;
                    received += PacketContent::from(frame);
                }
                assert_eq!(sent, PacketContent::PathValidate);
                assert_eq!(received, sent);
            }
        }
    }
}

#[test]
fn metadata_accounts_for_unrecorded_frames_and_stops_after_close() {
    let mut bytes = BytesMut::new();
    let mut writer = (&mut bytes).limit(1200);
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut frames = Vec::new();
    let mut buffer = PacketBuffer::new(&mut writer, false, 1200, &mut frames, Metadata::new(ty), 0);
    let mut cx = Context::from_waker(Waker::noop());
    let mut ack = AckFrame::new(7u32.into(), 0u32.into(), 0u32.into(), vec![], None);
    assert_eq!(ack.poll_dump(&mut cx, &mut buffer), Poll::Ready(1));
    assert_eq!(buffer.meta.ack, Some(7));
    assert!(!buffer.meta.in_flight);
    assert_eq!(PaddingFrame.poll_dump(&mut cx, &mut buffer), Poll::Ready(1));
    assert!(buffer.meta.in_flight);
    assert!(!buffer.meta.content.is_ack_eliciting());
    assert_eq!(PingFrame.poll_dump(&mut cx, &mut buffer), Poll::Ready(1));
    assert_eq!(buffer.meta.content, qbase::packet::PacketContent::JustPing);
    assert!(buffer.frames.is_empty());
    let mut max_data = MaxDataFrame::new(123u32.into());
    assert_eq!(max_data.poll_dump(&mut cx, &mut buffer), Poll::Ready(1));
    assert_eq!(buffer.frames.len(), 1);
    assert_eq!(buffer.meta.content, qbase::packet::PacketContent::EffectivePayload);
    let mut close = ConnectionCloseFrame::new_app(0u32.into(), "closed");
    assert_eq!(close.poll_dump(&mut cx, &mut buffer), Poll::Ready(1));
    let pktlen = buffer.meta.pktlen;
    assert!(buffer.remaining_mut() > 0);
    assert_eq!(buffer.estimate(FrameType::Ping), 0);
    assert_eq!(PingFrame.poll_dump(&mut cx, &mut buffer), Poll::Ready(0));
    assert_eq!(buffer.meta.pktlen, pktlen);
    assert_eq!(buffer.meta.nframes, 5);
    assert_eq!(buffer.frames.len(), 1);
}

#[test]
fn insufficient_payload_room_preserves_optional_source_and_records() {
    let mut bytes = BytesMut::new();
    let mut frames = Vec::new();
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut source = Some((CryptoFrame::new(0u32.into(), 4u32.into()), b"data".as_slice()));
    let mut cx = Context::from_waker(Waker::noop());
    let mut writer = (&mut bytes).limit(4);
    let mut buffer = PacketBuffer::new(&mut writer, false, 7, &mut frames, Metadata::new(ty), 0);
    assert!(matches!(source.poll_dump(&mut cx, &mut buffer), Poll::Ready(0)));
    assert!(source.is_some());
    assert!(buffer.frames.is_empty());
    assert_eq!(buffer.meta.pktlen, 0);
    assert_eq!(buffer.meta.nframes, 0);
    assert!(!buffer.meta.in_flight);
    let mut writer = (&mut bytes).limit(7);
    let mut buffer = PacketBuffer::new(&mut writer, false, 7, &mut frames, Metadata::new(ty), 0);
    assert!(matches!(source.poll_dump(&mut cx, &mut buffer), Poll::Ready(1)));
    assert!(source.is_none());
    assert_eq!(buffer.frames.len(), 1);
}

#[test]
fn ack_bypasses_zero_quota_but_ping_charges_the_entire_packet() {
    let mut bytes = BytesMut::zeroed(11);
    let mut writer = (&mut bytes).limit(1200 - 11);
    let mut frames = Vec::new();
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut buffer = PacketBuffer::new(&mut writer, false, 0, &mut frames, Metadata { pktlen: 11, ..Metadata::new(ty) }, 16);
    let mut cx = Context::from_waker(Waker::noop());
    let mut ack = AckFrame::new(0u32.into(), 0u32.into(), 0u32.into(), vec![], None);
    assert_eq!(PingFrame.poll_dump(&mut cx, &mut buffer), Poll::Ready(0));
    assert_eq!(buffer.remaining_mut(), 1200 - 11 - 16);
    assert!(matches!(ack.poll_dump(&mut cx, &mut buffer), Poll::Ready(1)));
    assert_eq!(buffer.meta.pktlen, 11 + ack.encoding_size());
    assert!(matches!(PingFrame.poll_dump(&mut cx, &mut buffer), Poll::Ready(0)));
    assert_eq!(buffer.meta.content, qbase::packet::PacketContent::NonAckEliciting);
    assert!(!buffer.meta.in_flight);
    assert!(buffer.frames.is_empty());
    bytes.resize(16, 0);
    let mut writer = (&mut bytes).limit(1200 - 16);
    let mut buffer = PacketBuffer::new(&mut writer, false, 32, &mut frames, Metadata { pktlen: 16, ..Metadata::new(ty) }, 16);
    assert!(matches!(PingFrame.poll_dump(&mut cx, &mut buffer), Poll::Ready(0)));
}

#[test]
fn ack_shares_the_packet_budget_after_ping() {
    let mut bytes = [0u8; 64];
    let mut frames = Vec::new();
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut writer = &mut bytes[11..];
    let mut buffer = PacketBuffer::new(&mut writer, false, 28, &mut frames, Metadata { pktlen: 11, ..Metadata::new(ty) }, 16);
    let ack = FrameType::Ack(Ecn::None);
    assert_eq!(buffer.estimate(FrameType::Ping), 1);
    assert_eq!(buffer.estimate(ack), 64 - 11 - 16);
    assert_eq!(PingFrame.poll_dump(&mut Context::from_waker(Waker::noop()), &mut buffer), Poll::Ready(1));
    assert_eq!(buffer.estimate(ack), 0);
    assert_eq!(buffer.remaining_mut(), 64 - 12 - 16);
}
