use std::{
    sync::Arc,
    task::{Context, Poll, Waker},
};

use bytes::{Bytes, BytesMut};
use qbase::{
    frame::{GuaranteedFrame, MaxStreamDataFrame, StreamCtlFrame, io::SendFrame},
    packet::{GetType, OneRttHeader, Package, PacketBuffer, assemble::Metadata},
    param::{ArcParameters, ClientParameters, ServerParameters},
    role::Role,
    sid::{Dir, StreamId, handy::DemandConcurrency},
};
use qrecovery::{
    send::{CancelStream, Writer},
    streams::{ArcDataStreams, Ext},
};

#[derive(Clone)]
pub(super) struct Broker;
impl<T> SendFrame<T> for Broker {
    fn send_frame<I: IntoIterator<Item = T>>(&self, _: I) {}
}

pub(super) fn stream(window: u64) -> (ArcDataStreams<Broker>, Writer<Ext<Broker>>) {
    let streams = ArcDataStreams::new(
        ArcParameters::new(Role::Client, Arc::new(ClientParameters::default()), Arc::new(ServerParameters::default())),
        Box::new(DemandConcurrency),
        Broker,
        Default::default(),
    );
    let Poll::Ready(Ok(Some((_, (_, writer))))) = streams.poll_open_bi_with_limit(&mut Context::from_waker(Waker::noop()), window) else {
        panic!("stream should open")
    };
    (streams, writer)
}

fn send(streams: &mut ArcDataStreams<Broker>) -> Vec<GuaranteedFrame> {
    let mut bytes = BytesMut::new();
    let mut frames = Vec::new();
    let limits_quota = 1200;
    let limits_length = 1200;
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut writer_0 = bytes::BufMut::limit(&mut bytes, limits_length);
    let _ = streams.poll_dump(
        &mut Context::from_waker(Waker::noop()),
        &mut PacketBuffer::new(&mut writer_0, false, limits_quota, &mut frames, Metadata::new(ty), 0),
    );
    frames
}

#[test]
fn test_ready_sender_new() {
    let (mut streams, mut writer) = stream(1000);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(writer.poll_ready(&mut cx), Poll::Ready(Ok(()))));
    writer.write(Bytes::from(vec![0; 1000])).unwrap();
    assert!(writer.poll_ready(&mut cx).is_pending());
    let frames = send(&mut streams);
    assert!(
        matches!(&frames[..], [GuaranteedFrame::Stream(frame)] if frame.stream_id() == StreamId::new(Role::Client, Dir::Bi, 0) && frame.len() == 1000)
    );
    writer.cancel(0u32.into());
}

#[test]
fn test_ready_sender_write() {
    let (_, mut writer) = stream(10);
    assert!(writer.write(Bytes::from_static(b"hello")).is_ok());
    assert!(writer.write(Bytes::from(vec![0; 1000])).is_ok());
    writer.cancel(0u32.into());
}

#[test]
fn test_sender_state_transitions() {
    let (mut streams, mut writer) = stream(1000);
    let mut cx = Context::from_waker(Waker::noop());
    writer.write(Bytes::from_static(b"data")).unwrap();
    let frames = send(&mut streams);
    let GuaranteedFrame::Stream(frame) = frames[0] else {
        panic!("expected STREAM")
    };
    assert_eq!(frame.stream_id(), StreamId::new(Role::Client, Dir::Bi, 0));
    assert!(!frame.is_fin());
    streams.on_data_acked(frame);
    assert!(writer.poll_shutdown(&mut cx).is_pending());
    let frames = send(&mut streams);
    let GuaranteedFrame::Stream(fin) = frames[0] else {
        panic!("expected FIN")
    };
    assert_eq!(fin.stream_id(), frame.stream_id());
    assert!(fin.is_fin());
    streams.on_data_acked(fin);
    assert!(matches!(writer.poll_shutdown(&mut cx), Poll::Ready(Ok(()))));
}

#[test]
fn test_arc_sender() {
    let (streams, mut writer) = stream(1000);
    let sid = StreamId::new(Role::Client, Dir::Bi, 0);
    streams.recv_stream_control(StreamCtlFrame::MaxStreamData(MaxStreamDataFrame::new(sid, 2000u32.into()))).unwrap();
    writer.write(Bytes::from(vec![0; 1000])).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(writer.poll_ready(&mut cx), Poll::Ready(Ok(()))));
    writer.write(Bytes::from(vec![0; 1000])).unwrap();
    assert!(writer.poll_ready(&mut cx).is_pending());
    writer.cancel(0u32.into());
}

#[test]
fn test_data_sent_sender() {
    let (mut streams, mut writer) = stream(1000);
    assert!(writer.poll_shutdown(&mut Context::from_waker(Waker::noop())).is_pending());
    let frames = send(&mut streams);
    assert!(matches!(&frames[..], [GuaranteedFrame::Stream(frame)] if frame.is_fin() && frame.is_empty()));
    assert!(send(&mut streams).is_empty());
    writer.cancel(0u32.into());
}

#[test]
fn lost_fin_is_retransmitted_once_with_or_without_body() {
    for separate in [false, true] {
        let (mut streams, mut writer) = stream(4096);
        let mut cx = Context::from_waker(Waker::noop());
        writer.write(Bytes::from_static(b"body")).unwrap();
        let body = separate.then(|| send(&mut streams));
        assert!(writer.poll_shutdown(&mut cx).is_pending());
        let original = send(&mut streams);
        let [GuaranteedFrame::Stream(fin)] = original.as_slice() else {
            panic!("expected one STREAM frame");
        };
        assert!(fin.is_fin());
        assert_eq!(fin.is_empty(), separate);
        streams.may_loss_data(fin);
        assert_eq!(send(&mut streams), original);
        assert!(send(&mut streams).is_empty());
        streams.on_data_acked(*fin);
        if let Some(body) = body {
            let GuaranteedFrame::Stream(frame) = body[0] else {
                panic!("expected body");
            };
            streams.may_loss_data(&frame);
            assert_eq!(send(&mut streams), body);
            streams.on_data_acked(frame);
        }
        assert!(matches!(writer.poll_shutdown(&mut cx), Poll::Ready(Ok(()))));
    }
}

#[test]
fn test_data_sent_sender_polling() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Default)]
    struct Counter(AtomicUsize);
    impl std::task::Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let (mut streams, mut writer) = stream(1000);
    assert!(writer.poll_shutdown(&mut Context::from_waker(Waker::noop())).is_pending());
    let frames = send(&mut streams);
    let GuaranteedFrame::Stream(fin) = frames[0] else {
        panic!("expected FIN")
    };
    let count = Arc::new(Counter::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(writer.poll_flush(&mut cx).is_pending());
    assert!(writer.poll_shutdown(&mut cx).is_pending());
    streams.on_data_acked(fin);
    assert!(count.0.load(Ordering::Relaxed) > 0);
    assert!(matches!(writer.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    assert!(matches!(writer.poll_shutdown(&mut cx), Poll::Ready(Ok(()))));
}
