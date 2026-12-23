use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::{Bytes, BytesMut};
use futures::FutureExt;
use qbase::{
    error::ErrorKind,
    frame::{
        DataBlockedFrame, GuaranteedFrame, MaxDataFrame, MaxStreamDataFrame, ResetStreamError, ResetStreamFrame, StopSendingFrame,
        StreamCtlFrame, StreamFrame,
        io::{ReceiveFrame, SendFrame},
    },
    metric::ArcConnectionMetrics,
    packet::{GetType, OneRttHeader, Package, PacketBuffer, assemble::Metadata},
    param::{ArcParameters, ClientParameters, ParameterId, ServerParameters},
    role::Role,
    sid::{Dir, StreamId, handy::DemandConcurrency},
    varint::VarInt,
};
use qrecovery::{
    recv::StopSending,
    send::CancelStream,
    streams::{ArcDataStreams, GetStreamId, error::StreamError},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Default)]
struct Broker(Arc<std::sync::Mutex<Vec<StreamCtlFrame>>>);

impl SendFrame<StreamCtlFrame> for Broker {
    fn send_frame<I: IntoIterator<Item = StreamCtlFrame>>(&self, frames: I) {
        self.0.lock().unwrap().extend(frames);
    }
}

fn streams(send_window: u32, recv_window: u32) -> ArcDataStreams<Broker> {
    let mut local = ClientParameters::default();
    let mut peer = ServerParameters::default();
    local.set(ParameterId::InitialMaxData, recv_window).unwrap();
    peer.set(ParameterId::InitialMaxData, send_window).unwrap();
    ArcDataStreams::new(
        ArcParameters::new(Role::Client, Arc::new(local), Arc::new(peer)),
        Box::new(DemandConcurrency),
        Broker::default(),
        Default::default(),
    )
}

fn tracked_streams(send_window: u32, stream_window: u32) -> (ArcDataStreams<Broker>, ArcConnectionMetrics) {
    let mut peer = ServerParameters::default();
    peer.set(ParameterId::InitialMaxData, send_window).unwrap();
    peer.set(ParameterId::InitialMaxStreamDataUni, stream_window).unwrap();
    let metrics = ArcConnectionMetrics::default();
    let streams = ArcDataStreams::new(
        ArcParameters::new(Role::Client, Arc::new(ClientParameters::default()), Arc::new(peer)),
        Box::new(DemandConcurrency),
        Broker::default(),
        metrics.clone(),
    );
    (streams, metrics)
}

fn collect(streams: ArcDataStreams<Broker>, waker: &Waker) -> Vec<GuaranteedFrame> {
    poll_with_quota(streams, waker, 128).1
}

fn poll_with_quota(mut streams: ArcDataStreams<Broker>, waker: &Waker, quota: usize) -> (Poll<usize>, Vec<GuaranteedFrame>) {
    let mut bytes = BytesMut::new();
    let mut frames = Vec::new();
    let limits_quota = quota;
    let limits_length = 128;
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut writer_0 = bytes::BufMut::limit(&mut bytes, limits_length);
    let mut buffer = PacketBuffer::new(&mut writer_0, false, limits_quota, &mut frames, Metadata::new(ty), 0);
    let result = streams.poll_dump(&mut Context::from_waker(waker), &mut buffer);
    (result, frames)
}

#[tokio::test]
async fn both_halves_keep_the_stream_id_through_fin_and_ack() {
    let streams = streams(100, 100);
    let sid = StreamId::new(Role::Server, Dir::Bi, 0);
    let mut tail = StreamFrame::new(sid, 1, 1);
    tail.set_eos_flag(true);
    streams.recv_frame((tail, Bytes::from_static(b"b"))).unwrap();
    let (accepted, (mut reader, mut writer)) = streams.accept_bi().await.unwrap();
    assert_eq!(accepted, sid);
    assert_eq!(reader.stream_id(), sid);
    assert_eq!(writer.stream_id(), sid);

    streams.recv_frame((StreamFrame::new(sid, 0, 1), Bytes::from_static(b"a"))).unwrap();
    assert_eq!(reader.stream_id(), sid);
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"ab");
    assert_eq!(reader.stream_id(), sid);

    writer.write_all(b"ok").await.unwrap();
    assert!(writer.shutdown().now_or_never().is_none());
    let [GuaranteedFrame::Stream(fin)] = collect(streams.clone(), Waker::noop())[..] else {
        panic!("expected one STREAM frame");
    };
    assert!(fin.is_fin());
    assert_eq!(writer.stream_id(), sid);
    streams.on_data_acked(fin);
    writer.shutdown().await.unwrap();
    assert_eq!(writer.stream_id(), sid);
}

#[tokio::test]
async fn stream_ids_survive_reset_and_connection_error() {
    fn assert_stream_id(reader: &impl GetStreamId, writer: &impl GetStreamId, sid: StreamId) {
        assert_eq!(reader.stream_id(), sid);
        assert_eq!(writer.stream_id(), sid);
    }

    let streams = streams(100, 100);
    let (sid, (mut reader, mut writer)) = streams.open_bi().await.unwrap().unwrap();
    let (other, (other_reader, other_writer)) = streams.open_bi().await.unwrap().unwrap();
    assert_stream_id(&other_reader, &other_writer, other);
    let reset = ResetStreamFrame::new(sid, 42u32.into(), 0u32.into());
    streams.recv_frame(StreamCtlFrame::ResetStream(reset)).unwrap();
    assert_eq!(reader.stream_id(), sid);
    let mut cx = Context::from_waker(Waker::noop());
    let error = StreamError::Reset((&reset).into());
    assert_eq!(reader.poll_read(&mut cx, &mut BytesMut::new()), Poll::Ready(Err(error.clone())));
    assert_eq!(reader.stream_id(), sid);

    writer.cancel(reset.app_error_code());
    assert_eq!(writer.stream_id(), sid);
    streams.on_reset_acked(reset);
    assert_eq!(writer.poll_ready(&mut cx), Poll::Ready(Err(error)));
    assert_eq!(writer.stream_id(), sid);

    streams.on_error(&qbase::error::AppError::new(7u32.into(), "closed").into());
    assert_stream_id(&reader, &writer, sid);
    assert_stream_id(&other_reader, &other_writer, other);
}

#[tokio::test]
async fn restored_flow_credit_does_not_wake_a_packet_that_cannot_fit_stream_data() {
    let streams = streams(0, 100);
    let (_, mut writer) = streams.open_uni().now_or_never().unwrap().unwrap().unwrap();
    writer.write_all(b"data").await.unwrap();
    let counter = Arc::new(Counter::default());
    let waker = Waker::from(counter.clone());
    assert!(collect(streams.clone(), &waker).is_empty());
    streams.recv_frame(StreamCtlFrame::MaxData(MaxDataFrame::new(7u32.into()))).unwrap();
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert_eq!(poll_with_quota(streams.clone(), &waker, 1).0, Poll::Ready(0));
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert_eq!(stream_bytes(&collect(streams, &waker)), 4);
    writer.cancel(0u32.into());
}

fn stream_bytes(frames: &[GuaranteedFrame]) -> usize {
    frames
        .iter()
        .map(|frame| match frame {
            GuaranteedFrame::Stream(frame) => frame.len(),
            _ => 0,
        })
        .sum()
}

#[derive(Default)]
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn cancel_wakes_pending_writer_operations() {
    for (sent, fin) in [(false, false), (true, false), (true, true)] {
        let (streams, _) = tracked_streams(4, 4);
        let (_, mut writer) = streams.open_uni().await.unwrap().unwrap();
        writer.write_all(b"data").await.unwrap();
        if fin {
            assert!(writer.shutdown().now_or_never().is_none());
        }
        if sent {
            let frames = collect(streams, Waker::noop());
            assert!(matches!(&frames[..], [GuaranteedFrame::Stream(frame)] if frame.is_fin() == fin));
        }

        let counts = [(); 3].map(|_| Arc::new(Counter::default()));
        let wakers = counts.each_ref().map(|count| Waker::from(count.clone()));
        let [mut write, mut flush, mut shutdown] = wakers.each_ref().map(Context::from_waker);
        if !fin {
            assert!(writer.poll_write(&mut write, Bytes::from_static(b"x")).is_pending());
        }
        assert!(writer.poll_flush(&mut flush).is_pending());
        assert!(writer.poll_shutdown(&mut shutdown).is_pending());

        writer.cancel(VarInt::MAX);
        writer.cancel(43u32.into());
        assert_eq!(counts.map(|count| count.0.load(Ordering::Relaxed)), [usize::from(!fin), 1, 1]);
        let final_size = if sent { 4u32 } else { 0 };
        let reset = Poll::Ready(Err(StreamError::Reset(ResetStreamError::new(VarInt::MAX, final_size.into()))));
        assert_eq!(writer.poll_write(&mut write, Bytes::from_static(b"x")), reset);
        assert_eq!(writer.poll_flush(&mut flush), reset);
        assert_eq!(writer.poll_shutdown(&mut shutdown), reset);
    }
}

#[tokio::test]
async fn stop_wakes_pending_reads_with_or_without_a_known_size() {
    for (known, fin_while_pending) in [(false, false), (true, false), (false, true)] {
        let broker = Broker::default();
        let streams = ArcDataStreams::new(
            ArcParameters::new(Role::Client, Arc::new(ClientParameters::default()), Arc::new(ServerParameters::default())),
            Box::new(DemandConcurrency),
            broker.clone(),
            Default::default(),
        );
        let sid = StreamId::new(Role::Server, Dir::Uni, 0);
        let mut tail = StreamFrame::new(sid, 1, 1);
        tail.set_eos_flag(known);
        streams.recv_frame((tail, Bytes::from_static(b"b"))).unwrap();
        let (_, mut reader) = streams.accept_uni().await.unwrap();
        let count = Arc::new(Counter::default());
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut buf = BytesMut::new();
        if known {
            assert!(Pin::new(&mut reader).poll_next(&mut cx).is_pending());
        } else {
            assert!(reader.poll_read(&mut cx, &mut buf).is_pending());
        }

        if fin_while_pending {
            let mut fin = StreamFrame::new(sid, 2, 0);
            fin.set_eos_flag(true);
            streams.recv_frame((fin, Bytes::new())).unwrap();
            assert_eq!(count.0.load(Ordering::Relaxed), 0);
        }
        reader.stop(VarInt::MAX);
        reader.stop(43u32.into());
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert_eq!(&broker.0.lock().unwrap()[..], &[StreamCtlFrame::StopSending(StopSendingFrame::new(sid, VarInt::MAX))]);
        assert_eq!(reader.poll_read(&mut cx, &mut buf), Poll::Ready(Err(StreamError::Stopped(VarInt::MAX))));
        assert_eq!(Pin::new(&mut reader).poll_next(&mut cx), Poll::Ready(Some(Err(StreamError::Stopped(VarInt::MAX)))));
    }
}

#[tokio::test]
async fn reset_before_the_next_read_keeps_the_local_stop_code() {
    let streams = streams(100, 100);
    let sid = StreamId::new(Role::Server, Dir::Uni, 0);
    streams.recv_frame((StreamFrame::new(sid, 0, 1), Bytes::from_static(b"a"))).unwrap();
    let (_, mut reader) = streams.accept_uni().await.unwrap();
    reader.stop(42u32.into());
    let reset = StreamCtlFrame::ResetStream(ResetStreamFrame::new(sid, 7u32.into(), 4u32.into()));
    assert_eq!(streams.recv_frame(reset).unwrap(), 3);
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(Pin::new(&mut reader).poll_next(&mut cx), Poll::Ready(Some(Err(StreamError::Stopped(42u32.into())))));
}

#[tokio::test]
async fn stream_completed_before_the_stop_is_read_delivers_data() {
    for known in [false, true] {
        let streams = streams(100, 100);
        let sid = StreamId::new(Role::Server, Dir::Uni, 0);
        let mut tail = StreamFrame::new(sid, 1, 1);
        tail.set_eos_flag(known);
        streams.recv_frame((tail, Bytes::from_static(b"b"))).unwrap();
        let (_, mut reader) = streams.accept_uni().await.unwrap();
        reader.stop(42u32.into());
        streams.recv_frame((StreamFrame::new(sid, 0, 1), Bytes::from_static(b"a"))).unwrap();
        if !known {
            let mut fin = StreamFrame::new(sid, 2, 0);
            fin.set_eos_flag(true);
            streams.recv_frame((fin, Bytes::new())).unwrap();
        }
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).now_or_never().unwrap().unwrap();
        assert_eq!(buf, b"ab");
    }
}

#[tokio::test]
async fn fin_with_a_gap_preserves_stop_until_and_after_the_gap_is_filled() {
    let streams = streams(100, 100);
    let sid = StreamId::new(Role::Server, Dir::Uni, 0);
    streams.recv_frame((StreamFrame::new(sid, 0, 1), Bytes::from_static(b"a"))).unwrap();
    let (_, mut reader) = streams.accept_uni().await.unwrap();
    reader.stop(42u32.into());
    let mut fin = StreamFrame::new(sid, 2, 1);
    fin.set_eos_flag(true);
    assert_eq!(streams.recv_frame((fin, Bytes::from_static(b"c"))).unwrap(), 2);
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(Pin::new(&mut reader).poll_next(&mut cx), Poll::Ready(Some(Err(StreamError::Stopped(42u32.into())))));
    assert_eq!(streams.recv_frame((StreamFrame::new(sid, 1, 1), Bytes::from_static(b"b"))).unwrap(), 0);
    assert_eq!(reader.poll_read(&mut cx, &mut BytesMut::new()), Poll::Ready(Err(StreamError::Stopped(42u32.into()))));
}

#[tokio::test]
async fn observed_stop_rejects_buffered_data_even_after_fin_or_reset() {
    for reset in [false, true] {
        let streams = streams(100, 100);
        let sid = StreamId::new(Role::Server, Dir::Uni, 0);
        streams.recv_frame((StreamFrame::new(sid, 0, 4), Bytes::from_static(b"data"))).unwrap();
        let (_, mut reader) = streams.accept_uni().await.unwrap();
        reader.stop(42u32.into());
        let error = reader.read(&mut [0; 4]).now_or_never().unwrap().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(error.get_ref().unwrap().downcast_ref::<StreamError>(), Some(&StreamError::Stopped(42u32.into())));

        if reset {
            streams.recv_frame(StreamCtlFrame::ResetStream(ResetStreamFrame::new(sid, 7u32.into(), 4u32.into()))).unwrap();
        } else {
            let mut fin = StreamFrame::new(sid, 4, 0);
            fin.set_eos_flag(true);
            streams.recv_frame((fin, Bytes::new())).unwrap();
        }
        let mut cx = Context::from_waker(Waker::noop());
        let mut buf = BytesMut::new();
        assert_eq!(reader.poll_read(&mut cx, &mut buf), Poll::Ready(Err(StreamError::Stopped(42u32.into()))));
        assert!(buf.is_empty());
        assert_eq!(Pin::new(&mut reader).poll_next(&mut cx), Poll::Ready(Some(Err(StreamError::Stopped(42u32.into())))));
        assert_eq!(reader.stream_id(), sid);
    }
}

#[tokio::test]
async fn stop_after_receiving_all_data_keeps_unread_bytes() {
    let streams = streams(100, 100);
    let sid = StreamId::new(Role::Server, Dir::Uni, 0);
    let mut fin = StreamFrame::new(sid, 0, 4);
    fin.set_eos_flag(true);
    streams.recv_frame((fin, Bytes::from_static(b"data"))).unwrap();
    let (_, mut reader) = streams.accept_uni().await.unwrap();
    reader.stop(42u32.into());
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).now_or_never().unwrap().unwrap();
    assert_eq!(buf, b"data");
}

#[tokio::test]
async fn sendable_bytes_respect_both_windows_without_reserving_credit() {
    let (streams, metrics) = tracked_streams(6, 4);
    let (sid, mut writer) = streams.open_uni().await.unwrap().unwrap();
    writer.write(Bytes::from_static(b"0123456789")).unwrap();
    assert_eq!(streams.sendable_bytes_up_to(2), 2);
    assert_eq!(streams.sendable_bytes_up_to(10), 4);
    streams.recv_frame(StreamCtlFrame::MaxStreamData(MaxStreamDataFrame::new(sid, 8u32.into()))).unwrap();
    assert_eq!(streams.sendable_bytes_up_to(10), 6);
    assert_eq!(metrics.pending_bytes(), 10);
    assert_eq!(stream_bytes(&collect(streams.clone(), Waker::noop())), 6);
    assert_eq!(streams.sendable_bytes_up_to(10), 0);
    assert_eq!(metrics.pending_bytes(), 4);
    writer.cancel(0u32.into());
}

#[tokio::test]
async fn overlapping_stream_acks_count_each_byte_once() {
    let (streams, metrics) = tracked_streams(10, 10);
    let (_, mut writer) = streams.open_uni().await.unwrap().unwrap();
    writer.write_all(b"0123456789").await.unwrap();
    let send = |quota| {
        let (_, frames) = poll_with_quota(streams.clone(), Waker::noop(), quota);
        let [GuaranteedFrame::Stream(frame)] = frames[..] else {
            panic!("expected one STREAM frame");
        };
        frame
    };
    let [first, middle, last] = [6, 7, 128].map(send);
    for frame in [first, middle, last] {
        streams.may_loss_data(&frame);
    }
    let [head, tail] = [8, 128].map(send);
    assert_eq!(middle.range(), 4..8);
    assert_eq!(head.range(), 0..6);
    assert_eq!(tail.range(), 6..10);

    assert!(writer.shutdown().now_or_never().is_none());
    let fin = send(128);
    for (frame, acked) in [(fin, 0), (middle, 4), (head, 8), (middle, 8), (tail, 10), (last, 10)] {
        streams.on_data_acked(frame);
        assert_eq!(metrics.acked_bytes(), acked);
        assert_eq!(metrics.inflight_bytes(), 10 - acked);
    }
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancelled_stream_discards_even_writes_beyond_the_stream_window() {
    let (streams, metrics) = tracked_streams(10, 4);
    let (_, mut writer) = streams.open_uni().await.unwrap().unwrap();
    writer.write(Bytes::from_static(b"0123456789")).unwrap();
    assert_eq!(metrics.pending_bytes(), 10);
    writer.cancel(0u32.into());
    assert_eq!(metrics.pending_bytes(), 0);
    assert_eq!(metrics.acked_bytes(), 0);
}

#[tokio::test]
async fn cancellation_after_fin_discards_inflight_bytes_once() {
    let (streams, metrics) = tracked_streams(4, 4);
    let (_, mut writer) = streams.open_uni().await.unwrap().unwrap();
    writer.write_all(b"data").await.unwrap();
    assert!(writer.shutdown().now_or_never().is_none());
    let [GuaranteedFrame::Stream(fin)] = collect(streams.clone(), Waker::noop())[..] else {
        panic!("expected one STREAM frame");
    };
    assert!(fin.is_fin());
    assert_eq!(metrics.pending_bytes(), 0);
    assert_eq!(metrics.inflight_bytes(), 4);
    writer.cancel(0u32.into());
    streams.on_data_acked(fin);
    assert_eq!(metrics.inflight_bytes(), 0);
    assert_eq!(metrics.acked_bytes(), 0);
}

#[tokio::test]
async fn stop_sending_discards_only_unconfirmed_bytes_and_ignores_late_acks() {
    let (streams, metrics) = tracked_streams(6, 8);
    let (sid, mut writer) = streams.open_uni().await.unwrap().unwrap();
    writer.write(Bytes::from_static(b"0123456789")).unwrap();
    assert_eq!(stream_bytes(&collect(streams.clone(), Waker::noop())), 6);
    assert_eq!(writer.stream_id(), sid);
    streams.on_data_acked(StreamFrame::new(sid, 2, 2));
    streams.may_loss_data(&StreamFrame::new(sid, 0, 2));
    assert_eq!(metrics.inflight_bytes(), 4);
    assert_eq!(metrics.pending_bytes(), 4);

    streams.recv_frame(StreamCtlFrame::StopSending(StopSendingFrame::new(sid, 0u32.into()))).unwrap();
    assert_eq!(writer.stream_id(), sid);
    streams.on_data_acked(StreamFrame::new(sid, 0, 6));
    writer.cancel(0u32.into());
    assert_eq!(metrics.pending_bytes(), 0);
    assert_eq!(metrics.inflight_bytes(), 0);
    assert_eq!(metrics.acked_bytes(), 2);
}

#[tokio::test]
async fn flow_blocked_stream_wakes_for_loss_and_allows_empty_fin() {
    let streams = streams(4, 100);
    let (sid, mut writer) = streams.open_uni().await.unwrap().unwrap();
    writer.write_all(b"first").await.unwrap();
    assert_eq!(stream_bytes(&collect(streams.clone(), Waker::noop())), 4);
    let counter = Arc::new(Counter::default());
    let waker = Waker::from(counter.clone());
    assert_eq!(poll_with_quota(streams.clone(), &waker, 128).0, Poll::Pending);
    streams.may_loss_data(&StreamFrame::new(sid, 0, 4));
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert_eq!(poll_with_quota(streams.clone(), &waker, 2).0, Poll::Ready(0));
    assert_eq!(stream_bytes(&collect(streams.clone(), &waker)), 4);

    let (other, mut empty) = streams.open_uni().await.unwrap().unwrap();
    assert!(empty.shutdown().now_or_never().is_none());
    let frames = collect(streams.clone(), &waker);
    assert!(matches!(&frames[..], [GuaranteedFrame::Stream(fin)] if fin.stream_id() == other && fin.is_fin() && fin.is_empty()));
    assert_eq!(streams.fresh_bytes(), 1);
    writer.cancel(0u32.into());
    empty.cancel(0u32.into());
}

#[tokio::test]
async fn paths_share_credit_and_retransmit_without_fresh_credit() {
    let streams = streams(7, 100);
    let mut writers = Vec::new();
    for _ in 0..2 {
        let (_, mut writer) = streams.open_uni().now_or_never().unwrap().unwrap().unwrap();
        writer.write_all(b"data").await.unwrap();
        writers.push(writer);
    }
    let frames = std::thread::scope(|scope| {
        let sends = (0..4)
            .map(|_| {
                let streams = streams.clone();
                scope.spawn(move || collect(streams, Waker::noop()))
            })
            .collect::<Vec<_>>();
        sends.into_iter().flat_map(|send| send.join().unwrap()).collect::<Vec<_>>()
    });
    assert_eq!(stream_bytes(&frames), 7);
    assert_eq!(streams.fresh_bytes(), 1);
    for frame in frames {
        if let GuaranteedFrame::Stream(frame) = frame {
            streams.may_loss_data(&frame);
        }
    }
    assert_eq!(stream_bytes(&collect(streams.clone(), Waker::noop())), 7);
    let counter = Arc::new(Counter::default());
    let waker = Waker::from(counter.clone());
    assert!(collect(streams.clone(), &waker).is_empty());
    assert_eq!(counter.0.load(Ordering::Relaxed), 0);
    streams.recv_frame(StreamCtlFrame::MaxData(MaxDataFrame::new(8u32.into()))).unwrap();
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert_eq!(stream_bytes(&collect(streams, &waker)), 1);
    for writer in &mut writers {
        writer.cancel(0u32.into());
    }
}

#[test]
fn receive_credit_deduplicates_data_and_counts_reset_final_size() {
    let streams = streams(100, 8);
    let sid = StreamId::new(Role::Server, Dir::Uni, 0);
    let frame = (StreamFrame::new(sid, 0, 3), Bytes::from_static(b"abc"));
    assert_eq!(streams.recv_frame(frame.clone()).unwrap(), 3);
    assert_eq!(streams.recv_frame(frame).unwrap(), 0);
    let reset = StreamCtlFrame::ResetStream(ResetStreamFrame::new(sid, 0u32.into(), 9u32.into()));
    assert_eq!(streams.recv_frame(reset).unwrap_err().kind(), ErrorKind::FlowControl);
}

#[tokio::test]
async fn connection_flow_frames_use_the_stream_control_broker() {
    let broker = Broker::default();
    let mut local = ClientParameters::default();
    let mut peer = ServerParameters::default();
    local.set(ParameterId::InitialMaxData, 8u32).unwrap();
    peer.set(ParameterId::InitialMaxData, 0u32).unwrap();
    let streams = ArcDataStreams::new(
        ArcParameters::new(Role::Client, Arc::new(local), Arc::new(peer)),
        Box::new(DemandConcurrency),
        broker.clone(),
        Default::default(),
    );
    let (_, mut writer) = streams.open_uni().now_or_never().unwrap().unwrap().unwrap();
    writer.write_all(b"data").await.unwrap();
    assert_eq!(streams.sendable_bytes_up_to(4), 0);
    assert!(broker.0.lock().unwrap().is_empty());
    assert!(collect(streams.clone(), Waker::noop()).is_empty());
    assert!(broker.0.lock().unwrap().iter().any(|frame| { matches!(frame, StreamCtlFrame::DataBlocked(frame) if frame.limit() == 0) }));
    streams.recv_frame(StreamCtlFrame::DataBlocked(DataBlockedFrame::new(8u32.into()))).unwrap();
    streams.recv_frame(StreamCtlFrame::MaxData(MaxDataFrame::new(4u32.into()))).unwrap();
    assert_eq!(stream_bytes(&collect(streams.clone(), Waker::noop())), 4);
    let sid = StreamId::new(Role::Server, Dir::Uni, 0);
    streams.recv_frame((StreamFrame::new(sid, 0, 4), Bytes::from_static(b"data"))).unwrap();
    assert!(broker.0.lock().unwrap().iter().any(|frame| { matches!(frame, StreamCtlFrame::MaxData(frame) if frame.max_data() == 12) }));
    writer.cancel(0u32.into());
}
