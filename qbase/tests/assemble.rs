use std::{
    cell::RefCell,
    task::{Context, Poll, Waker},
};

use bytes::BytesMut;
use qbase::{
    error::ErrorKind,
    frame::{AckFrame, ConnectionCloseFrame, CryptoFrame, PathChallengeFrame, PingFrame},
    packet::{Assemble, GetType, LongHeaderBuilder, Package, PacketBuffer, PacketContent, Type, assemble::Metadata},
};

enum Output {
    Ping,
    Pending,
    NoSpace,
    Close,
    Closed,
}

struct Source<'a> {
    id: u8,
    priority: u32,
    allowed: bool,
    output: Output,
    calls: &'a RefCell<Vec<u8>>,
}

impl<B: bytes::BufMut + ?Sized> Package<B> for Source<'_> {
    fn content(&self) -> PacketContent {
        match self.output {
            Output::Ping => PacketContent::JustPing,
            Output::Close => PacketContent::NonAckEliciting,
            _ => PacketContent::EffectivePayload,
        }
    }

    fn belongs_to(&self, _: Type) -> bool {
        self.allowed
    }

    fn priority(&self) -> u32 {
        self.priority
    }

    fn poll_dump(&mut self, cx: &mut Context<'_>, buffer: &mut PacketBuffer<'_, B>) -> Poll<usize> {
        self.calls.borrow_mut().push(self.id);
        match self.output {
            Output::Ping => PingFrame.poll_dump(cx, buffer),
            Output::Pending => Poll::Pending,
            Output::NoSpace => Poll::Ready(0),
            Output::Close => {
                ConnectionCloseFrame::new_quic(ErrorKind::Internal, qbase::frame::FrameType::Padding.into(), "closed").poll_dump(cx, buffer)
            }
            Output::Closed => Poll::Ready(0),
        }
    }
}

fn buffer_test(test: impl FnOnce(&mut PacketBuffer<'_, bytes::buf::Limit<&mut BytesMut>>, &mut Context<'_>)) {
    let mut bytes = BytesMut::with_capacity(128);
    let mut frames = Vec::new();
    let limits_quota = 128;
    let limits_length = 128;
    let ty = LongHeaderBuilder::with_cid(Default::default(), Default::default()).initial(vec![]).get_type();
    let mut writer_0 = bytes::BufMut::limit(&mut bytes, limits_length);
    let mut buffer = PacketBuffer::new(&mut writer_0, false, limits_quota, &mut frames, Metadata::new(ty), 0);
    test(&mut buffer, &mut Context::from_waker(Waker::noop()));
}

#[test]
fn filters_before_polling_and_preserves_equal_priority_order_through_wrappers() {
    buffer_test(|buffer, cx| {
        let calls = RefCell::new(Vec::new());
        let source = |id, priority, allowed| Source { id, priority, allowed, output: Output::Ping, calls: &calls };
        let mut low = source(1, 0, true);
        let mut first = Some(source(2, 10, true));
        let mut first_ref = &mut first;
        let mut second = source(3, 10, true);
        let mut excluded = Some(source(4, u32::MAX, false));
        let mut excluded_ref = &mut excluded;
        assert_eq!(
            buffer.assemble(cx, PacketContent::JustPing, &mut [&mut low, &mut excluded_ref, &mut first_ref, &mut second]),
            Poll::Ready(3),
        );
        assert_eq!(*calls.borrow(), [2, 3, 1]);
        assert!(first.is_none());
        assert!(excluded.is_some());
        assert_eq!(buffer.assemble(cx, PacketContent::JustPing, &mut [&mut first]), Poll::Pending);
    });
}

#[test]
fn continues_past_pending_and_no_space_and_reports_earlier_writes() {
    buffer_test(|buffer, cx| {
        let calls = RefCell::new(Vec::new());
        let source = |id, output| Source { id, priority: 0, allowed: true, output, calls: &calls };
        let mut pending = source(1, Output::Pending);
        let mut no_space = source(2, Output::NoSpace);
        let mut ping = source(3, Output::Ping);
        let mut last = source(4, Output::Pending);
        assert_eq!(
            buffer.assemble(cx, PacketContent::EffectivePayload, &mut [&mut pending, &mut no_space, &mut ping, &mut last]),
            Poll::Ready(1),
        );
        assert_eq!(*calls.borrow(), [1, 2, 3, 4]);
    });
}

#[test]
fn close_prevents_lower_priority_sources_and_later_assembly() {
    buffer_test(|buffer, cx| {
        let calls = RefCell::new(Vec::new());
        let mut ping = Source { id: 1, priority: 0, allowed: true, output: Output::Ping, calls: &calls };
        let mut close = Source { id: 2, priority: 10, allowed: true, output: Output::Close, calls: &calls };
        assert_eq!(buffer.assemble(cx, PacketContent::EffectivePayload, &mut [&mut ping, &mut close]), Poll::Ready(1));
        let pktlen = buffer.meta.pktlen;
        assert_eq!(buffer.assemble(cx, PacketContent::EffectivePayload, &mut [&mut ping]), Poll::Ready(0));
        assert_eq!(buffer.meta.pktlen, pktlen);
        assert_eq!(*calls.borrow(), [2]);
    });
}

#[test]
fn closed_source_preserves_earlier_writes_and_allows_later_sources() {
    buffer_test(|buffer, cx| {
        let calls = RefCell::new(Vec::new());
        let source = |id, output| Source { id, priority: 0, allowed: true, output, calls: &calls };
        let mut ping = source(1, Output::Ping);
        let mut closed = source(2, Output::Closed);
        let mut last = source(3, Output::Ping);
        assert_eq!(buffer.assemble(cx, PacketContent::EffectivePayload, &mut [&mut ping, &mut closed, &mut last]), Poll::Ready(2),);
        assert_eq!(*calls.borrow(), [1, 2, 3]);
        assert_eq!(buffer.meta.nframes, 2);
        assert_eq!(buffer.meta.pktlen, 2);
    });
}

#[test]
fn initial_filters_data_only_frames_without_consuming_them() {
    buffer_test(|buffer, cx| {
        let mut validation = Some(PathChallengeFrame::random());
        let mut ping = PingFrame;
        assert_eq!(buffer.assemble(cx, PacketContent::PathValidate, &mut [&mut validation, &mut ping]), Poll::Ready(1));
        assert!(validation.is_some());
        assert_eq!(buffer.meta.pktlen, 1);
    });
}

#[test]
fn epoch_scoped_sources_keep_priority_and_only_consume_matching_sources() {
    use qbase::Epoch;

    buffer_test(|buffer, cx| {
        let calls = RefCell::new(Vec::new());
        let source = |id, priority| Source { id, priority, allowed: true, output: Output::Ping, calls: &calls };
        let mut handshake = (Epoch::Handshake, Some(source(1, 100)));
        let mut initial = (Epoch::Initial, Some(source(2, 10)));
        let mut shared = Some(source(3, 0));
        assert_eq!(buffer.assemble(cx, PacketContent::JustPing, &mut [&mut shared, &mut handshake, &mut initial]), Poll::Ready(2));
        assert_eq!(*calls.borrow(), [2, 3]);
        assert!(handshake.1.is_some());
        assert!(initial.1.is_none());
        assert!(shared.is_none());
    });
}

#[test]
fn content_filter_leaves_excluded_sources_unpolled() {
    buffer_test(|buffer, cx| {
        let calls = RefCell::new(Vec::new());
        let mut excluded = Some(Source { id: 1, priority: u32::MAX, allowed: true, output: Output::Closed, calls: &calls });
        let mut ping = Some(PingFrame);
        assert_eq!(buffer.assemble(cx, PacketContent::JustPing, &mut [&mut excluded, &mut ping]), Poll::Ready(1),);
        assert!(calls.borrow().is_empty());
        assert!(excluded.is_some());
        assert!(ping.is_none());
    });
}

#[test]
fn content_ranges_filter_frames_before_consuming_sources() {
    use PacketContent::*;

    for (content, count, expected) in [
        (NonAckEliciting, 1, NonAckEliciting),
        (JustPing, 2, JustPing),
        (EffectivePayload, 3, EffectivePayload),
        (PathValidate, 3, EffectivePayload),
    ] {
        buffer_test(|buffer, cx| {
            let mut ack = Some(AckFrame::new(0u32.into(), 0u32.into(), 0u32.into(), vec![], None));
            let mut ping = Some(PingFrame);
            let mut crypto = Some((CryptoFrame::new(0u32.into(), 7u32.into()), bytes::Bytes::from_static(b"payload")));
            assert_eq!(buffer.assemble(cx, content, &mut [&mut ack, &mut ping, &mut crypto]), Poll::Ready(count),);
            assert!(ack.is_none());
            assert_eq!(ping.is_none(), content >= JustPing);
            assert_eq!(crypto.is_none(), content >= EffectivePayload);
            assert_eq!(buffer.meta.content, expected);
        });
    }
}

#[test]
fn metadata_records_actual_content_instead_of_the_requested_range() {
    buffer_test(|buffer, cx| {
        let mut ack = AckFrame::new(3u32.into(), 0u32.into(), 0u32.into(), vec![], None);
        assert_eq!(buffer.assemble(cx, PacketContent::PathValidate, &mut [&mut ack]), Poll::Ready(1),);
        assert_eq!(buffer.meta.content, PacketContent::NonAckEliciting);
        assert_eq!(buffer.meta.ack, Some(3));
        assert!(!buffer.meta.in_flight);
    });
}

#[test]
fn path_validation_requires_the_matching_content_limit() {
    use qbase::packet::OneRttHeader;

    for content in [PacketContent::JustPing, PacketContent::EffectivePayload, PacketContent::PathValidate] {
        buffer_test(|buffer, cx| {
            buffer.meta.pktype = OneRttHeader::new(Default::default(), Default::default()).get_type();
            let mut source = Some(PathChallengeFrame::from_slice(&[7; 8]));
            let mut borrowed = &mut source;
            let allowed = content == PacketContent::PathValidate;
            let expected = if allowed {
                Poll::Ready(1)
            } else {
                Poll::Pending
            };
            assert_eq!(buffer.assemble(cx, content, &mut [&mut borrowed]), expected);
            assert_eq!(source.is_none(), allowed);
            if allowed {
                assert_eq!(buffer.meta.content, PacketContent::PathValidate);
            }
        });
    }
}
