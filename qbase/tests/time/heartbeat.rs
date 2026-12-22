use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::BytesMut;
use qbase::{
    packet::{GetType, OneRttHeader, Package, PacketBuffer, PacketContent, assemble::Metadata},
    time::heartbeat::*,
};
use tokio::time::Instant;

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl std::task::Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn poll(heartbeat: &mut impl for<'b> Package<bytes::buf::Limit<&'b mut BytesMut>>, quota: usize, waker: &Waker) -> Poll<usize> {
    let mut bytes = BytesMut::new();
    let mut frames = Vec::new();
    let limits_quota = quota;
    let limits_length = 1;
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let mut writer_0 = bytes::BufMut::limit(&mut bytes, limits_length);
    let result = heartbeat.poll_dump(
        &mut Context::from_waker(waker),
        &mut PacketBuffer::new(&mut writer_0, false, limits_quota, &mut frames, Metadata::new(ty), 0),
    );
    if matches!(result, Poll::Ready(1)) {
        assert_eq!(&bytes[..], &[0x01]);
        assert!(frames.is_empty());
    } else {
        assert!(bytes.is_empty());
        assert!(frames.is_empty());
    }
    result
}

#[tokio::test(start_paused = true)]
async fn interval_is_one_third_of_timeout_clamped_to_one_to_twenty_seconds() {
    for (timeout, interval) in [(0, 20), (2, 1), (12, 4), (120, 20)] {
        let mut heartbeat = Heartbeat::new();
        heartbeat.set_timeout(Duration::from_secs(timeout), Duration::from_secs(60));
        heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now());
        assert_eq!(heartbeat.time_to_heartbeat(), Duration::from_secs(interval));
    }
}

#[tokio::test(start_paused = true)]
async fn only_starting_a_live_heartbeat_with_a_nonzero_window_spawns_a_task() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let before = metrics.num_alive_tasks();
    let mut heartbeat = ArcHeartbeat::new();
    assert_eq!(metrics.num_alive_tasks(), before);
    heartbeat.start(Duration::from_secs(12), Duration::ZERO);
    heartbeat.start(Duration::from_secs(1), Duration::from_secs(60));
    assert_eq!(metrics.num_alive_tasks(), before);
    heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(poll(&mut heartbeat, 1, Waker::noop()).is_pending());
    heartbeat.start(Duration::from_secs(12), Duration::from_secs(60));
    heartbeat.start(Duration::from_secs(12), Duration::from_secs(60));
    assert_eq!(metrics.num_alive_tasks(), before + 1);
    assert_eq!(poll(&mut heartbeat, 1, Waker::noop()), Poll::Ready(1));
    heartbeat.stop();
    tokio::task::yield_now().await;
    heartbeat.start(Duration::from_secs(12), Duration::from_secs(60));
    assert_eq!(metrics.num_alive_tasks(), before);
}

#[tokio::test(start_paused = true)]
async fn background_rechecks_activity_and_wakes_only_the_current_sender() {
    let mut heartbeat = ArcHeartbeat::new();
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now()).unwrap();
    let old = Arc::new(WakeCount::default());
    let current = Arc::new(WakeCount::default());
    let old_waker = Waker::from(old.clone());
    let current_waker = Waker::from(current.clone());
    assert!(poll(&mut heartbeat, 1, &old_waker).is_pending());
    assert!(poll(&mut heartbeat, 1, &current_waker).is_pending());
    heartbeat.start(Duration::from_secs(60), Duration::from_secs(60));
    tokio::task::yield_now().await;
    tokio::time::advance(DEFAULT_HEARTBEAT_INTERVAL / 2).await;
    heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).unwrap();
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now()).unwrap();
    assert_eq!(current.0.load(Ordering::Relaxed), 0);
    tokio::time::advance(DEFAULT_HEARTBEAT_INTERVAL / 2).await;
    tokio::task::yield_now().await;
    assert_eq!(current.0.load(Ordering::Relaxed), 0);
    tokio::time::advance(DEFAULT_HEARTBEAT_INTERVAL / 2).await;
    tokio::task::yield_now().await;
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    assert_eq!(old.0.load(Ordering::Relaxed), 0);
    tokio::task::yield_now().await;
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    assert_eq!(poll(&mut heartbeat, 1, &current_waker), Poll::Ready(1));
    assert!(poll(&mut heartbeat, 1, &current_waker).is_pending());
    tokio::time::advance(DEFAULT_HEARTBEAT_INTERVAL).await;
    tokio::task::yield_now().await;
    assert_eq!(current.0.load(Ordering::Relaxed), 2);
    heartbeat.stop();
}

fn heartbeat(defer: u64, interval: u64) -> Heartbeat {
    let mut heartbeat = Heartbeat::new();
    heartbeat.set_timeout(Duration::from_secs(interval * 3), Duration::from_secs(defer));
    heartbeat
}

#[tokio::test(start_paused = true)]
async fn path_validation_starts_and_extends_heartbeat() {
    let mut heartbeat = heartbeat(30, 10);
    heartbeat.on_sent_at(PacketContent::PathValidate, Instant::now());
    tokio::time::advance(Duration::from_secs(5)).await;
    assert_eq!(heartbeat.time_to_heartbeat(), Duration::from_secs(5));
    heartbeat.on_rcvd_at(PacketContent::PathValidate, Instant::now());
    assert_eq!(heartbeat.time_to_heartbeat(), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn setting_timeouts_preserves_activity_recorded_during_the_handshake() {
    let mut heartbeat = Heartbeat::new();
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now());
    tokio::time::advance(Duration::from_secs(3)).await;
    assert!(poll(&mut heartbeat, 1, Waker::noop()).is_pending());

    heartbeat.set_timeout(Duration::from_secs(12), Duration::from_secs(7));
    assert_eq!(heartbeat.time_to_heartbeat(), Duration::from_secs(1));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(poll(&mut heartbeat, 1, Waker::noop()), Poll::Ready(1));
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(poll(&mut heartbeat, 1, Waker::noop()).is_pending());
}

#[tokio::test(start_paused = true)]
async fn only_effective_payload_starts_or_extends_heartbeat() {
    let mut heartbeat = heartbeat(30, 10);
    for content in [PacketContent::JustPing, PacketContent::NonAckEliciting] {
        heartbeat.on_sent_at(content, Instant::now());
        heartbeat.on_rcvd_at(content, Instant::now());
    }
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(poll(&mut heartbeat, 1, Waker::noop()).is_pending());
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now());
    tokio::time::advance(Duration::from_secs(5)).await;
    for content in [PacketContent::JustPing, PacketContent::NonAckEliciting] {
        heartbeat.on_rcvd_at(content, Instant::now());
        heartbeat.on_sent_at(content, Instant::now());
    }
    // Neither ACK nor PING rearms IdleSince's one allowed send update.
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now());
    assert_eq!(heartbeat.time_to_heartbeat(), Duration::from_secs(5));
    heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now());
    assert_eq!(heartbeat.time_to_heartbeat(), Duration::from_secs(10));
    tokio::time::advance(Duration::from_secs(2)).await;
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now());
    assert_eq!(heartbeat.time_to_heartbeat(), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn ping_is_consumed_only_after_it_fits_and_activity_resets_the_schedule() {
    let mut heartbeat = heartbeat(30, 10);
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now());
    assert!(poll(&mut heartbeat, 1, Waker::noop()).is_pending());
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(poll(&mut heartbeat, 0, Waker::noop()), Poll::Ready(0));
    assert_eq!(heartbeat.time_to_heartbeat(), Duration::ZERO);
    assert_eq!(poll(&mut heartbeat, 1, Waker::noop()), Poll::Ready(1));
    assert!(poll(&mut heartbeat, 1, Waker::noop()).is_pending());
    tokio::time::advance(Duration::from_secs(5)).await;
    heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now());
    assert_eq!(heartbeat.time_to_heartbeat(), Duration::from_secs(10));
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(poll(&mut heartbeat, 1, Waker::noop()), Poll::Ready(1));
}

#[tokio::test(start_paused = true)]
async fn heartbeat_stops_at_the_deferral_boundary_and_can_restart() {
    let mut heartbeat = heartbeat(30, 10);
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now());
    for _ in 0..2 {
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(poll(&mut heartbeat, 1, Waker::noop()), Poll::Ready(1));
    }
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(poll(&mut heartbeat, 1, Waker::noop()).is_pending());
    heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now());
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(poll(&mut heartbeat, 1, Waker::noop()), Poll::Ready(1));
}

#[tokio::test(start_paused = true)]
async fn zero_durations_disable_heartbeats() {
    let mut heartbeat = heartbeat(0, 10);
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now());
    tokio::time::advance(Duration::from_secs(100)).await;
    assert!(poll(&mut heartbeat, 1, Waker::noop()).is_pending());
}

#[tokio::test(start_paused = true)]
async fn cancellation_is_permanent_and_the_task_stops_after_its_sleep() {
    let mut heartbeat = ArcHeartbeat::new();
    heartbeat.start(Duration::from_secs(60), Duration::from_secs(30));
    heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now()).unwrap();
    let metrics = tokio::runtime::Handle::current().metrics();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    heartbeat.stop();
    assert!(heartbeat.on_sent_at(PacketContent::EffectivePayload, Instant::now()).is_err());
    assert!(heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).is_err());
    assert_eq!(poll(&mut heartbeat, 1, Waker::noop()), Poll::Ready(0));
    tokio::task::yield_now().await;
    drop(heartbeat);
    assert_eq!(metrics.num_alive_tasks(), 1);
    tokio::time::advance(DEFAULT_HEARTBEAT_INTERVAL - Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(metrics.num_alive_tasks(), 0);
}
