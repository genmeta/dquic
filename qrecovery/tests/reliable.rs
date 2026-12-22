use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use bytes::BytesMut;
use qbase::{
    frame::{HandshakeDoneFrame, ReliableFrame, io::SendFrame},
    packet::{GetType, OneRttHeader, Package, PacketBuffer, assemble::Metadata},
};
use qrecovery::reliable::ArcReliableFrames;

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl std::task::Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn reliable_notifications_require_a_new_pending_poll() {
    let mut queue = ArcReliableFrames::<HandshakeDoneFrame>::with_capacity(2);
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    let mut bytes = BytesMut::new();
    let mut frames = Vec::new();
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut writer = bytes::BufMut::limit(&mut bytes, 4);
    let mut buffer = PacketBuffer::new(&mut writer, false, 4, &mut frames, Metadata::new(ty), 0);
    let mut cx = Context::from_waker(&waker);
    assert!(queue.poll_dump(&mut cx, &mut buffer).is_pending());
    queue.send_frame([HandshakeDoneFrame]);
    queue.send_frame([HandshakeDoneFrame]);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(queue.poll_dump(&mut cx, &mut buffer), Poll::Ready(2));
    assert!(queue.poll_dump(&mut cx, &mut buffer).is_pending());
    queue.send_frame([HandshakeDoneFrame]);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
}

#[test]
fn empty_frame_batches_do_not_wake_registered_senders() {
    let mut queue = ArcReliableFrames::<HandshakeDoneFrame>::with_capacity(2);
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let mut bytes = BytesMut::new();
    let mut frames = Vec::new();
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut writer = bytes::BufMut::limit(&mut bytes, 2);
    let mut buffer = PacketBuffer::new(&mut writer, false, 2, &mut frames, Metadata::new(ty), 0);
    assert!(queue.poll_dump(&mut cx, &mut buffer).is_pending());

    queue.send_frame(std::iter::empty::<HandshakeDoneFrame>());
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    queue.send_frame([HandshakeDoneFrame, HandshakeDoneFrame]);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    queue.send_frame(std::iter::empty::<HandshakeDoneFrame>());
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(queue.poll_dump(&mut cx, &mut buffer), Poll::Ready(2));
    assert!(queue.poll_dump(&mut cx, &mut buffer).is_pending());
}

#[test]
fn only_pending_polls_register_waiters() {
    for (queued, quota, expected) in [(1, 1, Poll::Ready(1)), (1, 0, Poll::Ready(0)), (0, 1, Poll::Pending)] {
        let mut queue = ArcReliableFrames::<HandshakeDoneFrame>::with_capacity(2);
        queue.send_frame(std::iter::repeat_n(HandshakeDoneFrame, queued));
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut bytes = BytesMut::new();
        let mut frames = Vec::new();
        let limits_quota = quota;
        let limits_length = 1;
        let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
        let mut writer_0 = bytes::BufMut::limit(&mut bytes, limits_length);
        let mut buffer = PacketBuffer::new(&mut writer_0, false, limits_quota, &mut frames, Metadata::new(ty), 0);
        let result = queue.poll_dump(&mut Context::from_waker(&waker), &mut buffer);
        assert_eq!(result, expected);
        queue.send_frame([HandshakeDoneFrame]);
        assert_eq!(wakes.0.load(Ordering::Relaxed), usize::from(result.is_pending()));
    }
}

#[test]
fn reliable_queue_preserves_content_when_only_some_frames_fit() {
    let mut queue: ArcReliableFrames<ReliableFrame> = ArcReliableFrames::with_capacity(2);
    queue.send_frame([HandshakeDoneFrame, HandshakeDoneFrame]);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..2 {
        let mut bytes = BytesMut::new();
        let mut frames = Vec::new();
        let limits_quota = 1;
        let limits_length = 1;
        let mut writer_1 = bytes::BufMut::limit(&mut bytes, limits_length);
        let mut buffer = PacketBuffer::new(
            &mut writer_1,
            false,
            limits_quota,
            &mut frames,
            Metadata::new(OneRttHeader::new(Default::default(), Default::default()).get_type()),
            0,
        );
        assert!(matches!(queue.poll_dump(&mut cx, &mut buffer), Poll::Ready(1)));
        assert_eq!(buffer.meta.nframes, 1);
        assert_eq!(&bytes[..], &[0x1e]);
    }
    let mut bytes = BytesMut::new();
    let mut frames = Vec::new();
    let limits_quota = 1;
    let limits_length = 1;
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut writer_2 = bytes::BufMut::limit(&mut bytes, limits_length);
    let mut buffer = PacketBuffer::new(&mut writer_2, false, limits_quota, &mut frames, Metadata::new(ty), 0);
    assert!(queue.poll_dump(&mut cx, &mut buffer).is_pending());
    assert!(bytes.is_empty());
    assert!(frames.is_empty());
}
#[test]
fn concrete_frame_queue_keeps_a_blocked_frame_and_reports_empty() {
    let mut queue = ArcReliableFrames::<HandshakeDoneFrame>::with_capacity(1);
    queue.send_frame([HandshakeDoneFrame]);
    let mut bytes = BytesMut::new();
    let mut frames = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut limits_quota = 0;
    let limits_length = 1;
    {
        let mut writer_3 = bytes::BufMut::limit(&mut bytes, limits_length);
        let mut buffer = PacketBuffer::new(&mut writer_3, false, limits_quota, &mut frames, Metadata::new(ty), 0);
        assert!(matches!(queue.poll_dump(&mut cx, &mut buffer), Poll::Ready(0)));
    }
    assert!(bytes.is_empty());
    assert!(frames.is_empty());
    limits_quota = 1;
    let mut writer_4 = bytes::BufMut::limit(&mut bytes, limits_length);
    let mut buffer = PacketBuffer::new(&mut writer_4, false, limits_quota, &mut frames, Metadata::new(ty), 0);
    assert!(matches!(queue.poll_dump(&mut cx, &mut buffer), Poll::Ready(1)));
    assert!(queue.poll_dump(&mut cx, &mut buffer).is_pending());
    assert_eq!(buffer.meta.nframes, 1);
    assert_eq!(&bytes[..], &[0x1e]);
}
