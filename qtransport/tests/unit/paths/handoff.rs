use std::{ops::Range, sync::Arc, time::Duration};

use futures::FutureExt;
use qbase::{
    Epoch,
    frame::{AckFrame, GuaranteedFrame, PathChallengeFrame, io::ReceiveFrame},
    net::route::Pathway,
    packet::PacketContent,
    role::Role,
};
use qcongestion::{MSS, Transport as _};
use qprotocol::{QuicProtocol, UdpSocket};
use tokio::{
    io::AsyncWriteExt,
    time::{Instant, advance},
};

use super::{Datagram, Path, issue_cid, local_socket, pathway, registered};
use crate::{
    common::spaces::take_reliable,
    space::{Allocate, Transmit},
    unit::{DataFixture, confirm_handshake, install_data, send::data_spaces},
};

fn pair() -> (Arc<UdpSocket>, DataFixture, [Arc<Path>; 2]) {
    let (paths, data) = data_spaces(Role::Server, Duration::ZERO);
    let (socket, local) = local_socket();
    let a = registered(&paths, Pathway::new(local, pathway(30002).remote()));
    paths.progress.on_path_selected(&paths, &a);
    install_data(&paths, &data);
    confirm_handshake(&paths);
    let b = registered(&paths, Pathway::new(local, "10.0.0.2:443".parse().unwrap()));
    issue_cid(&paths, 1);
    take_reliable(&data);
    paths.schedule(&mut None);
    (socket, data, [a, b])
}

// Account a submitted packet without depending on a real socket's send timing.
fn submit(data: &DataFixture, path: &Path) -> Option<u64> {
    let mut batch = [Datagram::default()];
    let mut frames = Vec::new();
    path.collect(&mut batch, &mut frames).now_or_never()?.unwrap();
    let meta = batch[0].packets.pop().unwrap();
    data.spaces.data.on_sent(meta.pn, meta.in_flight, Duration::from_secs(3));
    path.on_sent(&mut path.cc.lock(), [None, None, Some(meta)]);
    path.refresh(&mut batch, &mut frames);
    Some(meta.pn)
}

#[track_caller]
fn stream(data: &DataFixture, path: &Path, expected: Range<u64>) -> u64 {
    let pn = submit(data, path).expect("missing STREAM data");
    let journal = data.spaces.data.sent_journal.lock_guard();
    let ranges: Vec<_> = journal
        .frames(pn)
        .filter_map(|frame| match frame {
            GuaranteedFrame::Stream(frame) => Some(frame.range()),
            _ => None,
        })
        .collect();
    assert_eq!(ranges, [expected]);
    pn
}

fn acknowledge(data: &DataFixture, via: &Arc<Path>, pn: u64) {
    let ack = AckFrame::new(pn.try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
    data.paths.on_data_ack(via, &data.spaces.data, ack, Instant::now()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn connection_tick_does_not_requeue_a_slow_flight_without_loss_evidence() {
    let (socket, data, [a, _]) = pair();
    // Establish a real RTT so the queue delay exceeds retention in this fixture
    // but stays below the path's PTO. No loss or PTO probe is due.
    a.validation.recv_frame(PathChallengeFrame::from_slice(&[9; 8])).unwrap();
    let sample = submit(&data, &a).unwrap();
    advance(Duration::from_secs(2)).await;
    acknowledge(&data, &a, sample);
    assert!(a.cc.pto_base(Epoch::Data) > Duration::from_secs(4));
    let (_, mut writer) = data.spaces.data.streams.open_uni().await.unwrap().unwrap();
    let mut flight = Vec::new();
    for i in 0..5 {
        writer.write_all(&[1; 16]).await.unwrap();
        flight.push(stream(&data, &a, i * 16..i * 16 + 16));
    }
    advance(Duration::from_secs(4)).await;
    assert!(crate::recv::tick(data.paths.clone()).now_or_never().is_none());
    assert!(submit(&data, &a).is_none());
    for pn in flight {
        acknowledge(&data, &a, pn);
    }
    assert_eq!(data.paths.metrics.acked_bytes(), 80);
    data.paths.retire_all();
    QuicProtocol::global().unregister(a.pathway.local(), &socket);
}

#[tokio::test(start_paused = true)]
async fn full_journal_allows_a_probe_without_taking_stream_data() {
    use qbase::packet::{GetType, OneRttHeader, assemble::Metadata};

    let (socket, data, [a, _]) = pair();
    let records = &data.spaces.data.sent_journal;
    let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
    let reserved = loop {
        let ((pn, _), _) = data.spaces.data.pn_and_keys().unwrap();
        if !records.has_capacity() {
            break pn;
        }
        let frame = qbase::frame::StreamCtlFrame::MaxData(qbase::frame::MaxDataFrame::new(1u32.into()));
        records.on_sealed(pn, Some(0), 100, Metadata::new(ty), [GuaranteedFrame::Reliable(frame.into())]);
        records.on_sent(pn, true, Duration::from_secs(3));
    };
    assert!(data.spaces.data.pn_and_keys().is_none(), "another sender must not also reserve the slot");
    records.cancel(reserved, drop);
    let (_, mut writer) = data.spaces.data.streams.open_uni().await.unwrap().unwrap();
    writer.write_all(b"pending").await.unwrap();
    a.cc.on_pkt_sent(Epoch::Data, 0, PacketContent::EffectivePayload, MSS, true, None);
    advance(a.cc.pto_base(Epoch::Data)).await;
    data.paths.schedule(&mut None);
    let probe = submit(&data, &a).expect("a full journal blocked PTO");
    assert_eq!(records.lock_guard().frames(probe).count(), 0);
    assert_eq!(data.spaces.data.streams.fresh_bytes(), 7);
    a.validation.recv_frame(PathChallengeFrame::from_slice(&[3; 8])).unwrap();
    assert!(submit(&data, &a).is_some(), "the reserve must be reusable");
    assert_eq!(records.lock_guard().frames(0).count(), 1);
    acknowledge(&data, &a, 0);
    stream(&data, &a, 0..7);
    data.paths.retire_all();
    QuicProtocol::global().unregister(a.pathway.local(), &socket);
}

#[tokio::test(start_paused = true)]
async fn first_pto_hands_off_two_payload_packets_once_and_second_hands_off_the_rest() {
    let (socket, data, [a, b]) = pair();
    let paths = &data.paths;
    b.validation.grant().unwrap();
    a.validation.recv_frame(PathChallengeFrame::from_slice(&[7; 8])).unwrap();
    submit(&data, &a).unwrap(); // A control packet does not consume the limit.
    let (_, mut writer) = data.spaces.data.streams.open_uni().await.unwrap().unwrap();
    for i in 0..5 {
        writer.write_all(&[1; 16]).await.unwrap();
        stream(&data, &a, i * 16..i * 16 + 16);
    }
    let before = a.cc.lock().path_stats();
    advance(a.cc.pto_base(Epoch::Data)).await;
    paths.schedule(&mut None);
    assert!(!a.is_active() && b.is_active());
    let copy = stream(&data, &b, 0..32);
    acknowledge(&data, &b, copy);
    for _ in 0..3 {
        paths.schedule(&mut None);
        assert!(submit(&data, &b).is_none());
    }
    assert_eq!(a.cc.need_probe(Epoch::Data), 1);
    advance(a.cc.pto_base(Epoch::Data)).await;
    paths.schedule(&mut None);
    stream(&data, &b, 32..80);
    let after = a.cc.lock().path_stats();
    assert_eq!(after.data_pto_count, 2);
    assert_eq!(after.bytes_in_flight, before.bytes_in_flight);
    assert_eq!(after.congestion_window, before.congestion_window);
    assert_eq!(paths.metrics.acked_bytes(), 32);
    assert_eq!(paths.metrics.inflight_bytes(), 48);
    paths.retire_all();
    QuicProtocol::global().unregister(a.pathway.local(), &socket);
}

#[tokio::test(start_paused = true)]
async fn cross_path_ack_restarts_handoff_and_removal_only_returns_the_remainder() {
    let (socket, data, [a, b]) = pair();
    let paths = &data.paths;
    let (_, mut writer) = data.spaces.data.streams.open_uni().await.unwrap().unwrap();
    let mut original = Vec::new();
    for i in 0..5 {
        writer.write_all(&[1; 16]).await.unwrap();
        original.push(stream(&data, &a, i * 16..i * 16 + 16));
    }
    advance(a.cc.pto_base(Epoch::Data)).await;
    paths.schedule(&mut None);
    assert!(a.is_active(), "B has no validation yet");
    b.validation.grant().unwrap();
    paths.schedule(&mut None);
    // Send A's own PTO probe so the remaining flight has a fresh PTO deadline.
    let probe = submit(&data, &a).unwrap();
    assert_eq!(data.spaces.data.sent_journal.lock_guard().frames(probe).count(), 0);
    let copy = stream(&data, &b, 0..32);
    acknowledge(&data, &b, copy);
    acknowledge(&data, &b, original[0]);
    assert_eq!(a.cc.lock().path_stats().data_pto_count, 0);
    assert_eq!(paths.metrics.acked_bytes(), 32);
    paths.schedule(&mut None);
    assert!(a.is_active());
    advance(a.cc.pto_base(Epoch::Data)).await;
    paths.schedule(&mut None);
    stream(&data, &b, 32..64);
    acknowledge(&data, &b, original[0]); // A duplicate cannot start a new round.
    paths.schedule(&mut None);
    assert!(submit(&data, &b).is_none());
    assert!(paths.del_path(&a));
    stream(&data, &b, 64..80);
    assert_eq!(a.cc.lock().path_stats().bytes_in_flight, 0);
    paths.retire_all();
    QuicProtocol::global().unregister(a.pathway.local(), &socket);
}

#[tokio::test(start_paused = true)]
async fn handoff_waits_for_a_full_datagram_window_and_can_use_a_third_path() {
    let (socket, data, [a, b]) = pair();
    let paths = &data.paths;
    let (_, mut writer) = data.spaces.data.streams.open_uni().await.unwrap().unwrap();
    writer.write_all(&[1; 16]).await.unwrap();
    stream(&data, &a, 0..16);
    advance(a.cc.pto_base(Epoch::Data)).await;
    b.validation.grant().unwrap();
    let window = b.cc.lock().path_stats().congestion_window;
    let pn = data.spaces.data.sent_journal.next_pn().unwrap().0;
    data.spaces.data.on_sent(pn, true, Duration::from_secs(3));
    b.cc.on_pkt_sent(Epoch::Data, pn, PacketContent::EffectivePayload, window - MSS + 1, true, None);
    paths.schedule(&mut None);
    assert!(!a.is_active() && b.is_active());
    let c = registered(paths, Pathway::new(a.pathway.local(), "10.0.0.3:443".parse().unwrap()));
    issue_cid(paths, 2);
    c.validation.grant().unwrap();
    // Before the next scheduling pass the shared source must still be empty.
    c.enable();
    assert!(submit(&data, &c).is_none());
    c.disable();
    paths.schedule(&mut None);
    assert!(b.is_active() && c.is_active());
    stream(&data, &c, 0..16);
    paths.retire_all();
    QuicProtocol::global().unregister(a.pathway.local(), &socket);
}

#[tokio::test(start_paused = true)]
async fn all_paths_probing_defers_handoff_until_one_recovers() {
    let (socket, data, [a, b]) = pair();
    let paths = &data.paths;
    b.validation.grant().unwrap();
    b.validation.recv_frame(PathChallengeFrame::from_slice(&[1; 8])).unwrap();
    let challenge_reply = submit(&data, &b).unwrap();
    let (_, mut writer) = data.spaces.data.streams.open_uni().await.unwrap().unwrap();
    for i in 0..3 {
        writer.write_all(&[1; 16]).await.unwrap();
        stream(&data, &a, i * 16..i * 16 + 16);
    }
    for _ in 0..2 {
        advance(a.cc.pto_base(Epoch::Data)).await;
        paths.schedule(&mut None);
        assert!(a.is_active() && !b.is_active());
    }
    assert_eq!(a.cc.lock().path_stats().data_pto_count, 2);
    acknowledge(&data, &a, challenge_reply);
    paths.schedule(&mut None);
    stream(&data, &b, 0..48);
    paths.retire_all();
    QuicProtocol::global().unregister(a.pathway.local(), &socket);
}

#[tokio::test(start_paused = true)]
async fn handoff_during_socket_wait_leaves_the_unsubmitted_batch_to_refresh() {
    let (socket, data, [a, b]) = pair();
    let paths = &data.paths;
    b.validation.grant().unwrap();
    let (_, mut writer) = data.spaces.data.streams.open_uni().await.unwrap().unwrap();
    writer.write_all(&[1; 16]).await.unwrap();
    stream(&data, &a, 0..16);
    writer.write_all(&[2; 16]).await.unwrap();
    let mut batch = [Datagram::default()];
    let mut frames = Vec::new();
    a.collect(&mut batch, &mut frames).await.unwrap();
    advance(a.cc.pto_base(Epoch::Data)).await;
    paths.schedule(&mut None);
    stream(&data, &b, 0..16);
    a.send(&mut batch, &paths.idle_timer()).await.unwrap();
    assert!(!batch[0].packets.is_empty());
    a.refresh(&mut batch, &mut frames);
    stream(&data, &b, 16..32);
    paths.retire_all();
    QuicProtocol::global().unregister(a.pathway.local(), &socket);
}
