use std::sync::Arc;

use bytes::BytesMut;
use futures::FutureExt;
use qbase::{
    Epoch,
    error::ErrorKind,
    frame::{AckFrame, io::WriteFrame},
    net::route::Link,
    packet::{DataHeader, Packet, PacketContent, PacketReader},
    token::{ArcTokenRegistry, handy::NoopTokenRegistry},
};
use qcongestion::{MSS, Transport as _};
use qtransport::{
    keys::{ArcOneRttKeys, Seal},
    packet::CipherPacket,
    path::Path,
    space::DataSpace,
};
use tokio::time::{Duration, Instant};

#[path = "../support/crypto.rs"]
mod crypto;
#[allow(dead_code)]
#[path = "../support/tls.rs"]
mod material;

fn packet(keys: &ArcOneRttKeys, pn: u64, reserved: bool, payload: &[u8]) -> BytesMut {
    let mut bytes = BytesMut::zeroed(5 + payload.len() + 16);
    bytes[0] = if reserved { 0x4b } else { 0x43 };
    bytes[1..5].copy_from_slice(&(pn as u32).to_be_bytes());
    bytes[5..5 + payload.len()].copy_from_slice(payload);
    keys.sealing_keys().unwrap().seal(pn, &mut bytes, 1, 5, 16).unwrap();
    bytes
}

fn data(receiver: &super::DataFixture, keys: ArcOneRttKeys) -> Arc<DataSpace> {
    Arc::new(DataSpace::new(
        Default::default(),
        keys,
        receiver.spaces.data.streams.clone(),
        receiver.spaces.data.reliable_frames.clone(),
        0,
        receiver.paths.progress.facts(),
        receiver.paths.mpbuf_states.clone(),
    ))
}

fn link(port: u16) -> Link {
    Link::new("127.0.0.1:48001".parse().unwrap(), ([127, 0, 0, 1], port).into())
}

fn registered_path(paths: &crate::Paths, port: u16) -> Arc<Path> {
    let path = crate::common::registered_path(
        paths,
        Path::new(
            paths.cid_registry.remote.apply_dcid(),
            link(port).into(),
            paths.progress.facts(),
            paths.mpbuf_states.clone(),
            paths.spaces.clone(),
            paths.resenders.clone(),
            qbase::time::heartbeat::ArcHeartbeat::new(),
            paths.terminator.clone(),
            paths.progress.clone(),
        ),
    );
    path.validation.grant().unwrap();
    path
}

fn record_sent(data: &DataSpace, path: &Path) -> u64 {
    let pn = data.next_pn().0;
    let mut cc = path.cc.lock();
    data.on_sent(pn, true, Duration::from_secs(3));
    cc.on_pkt_sent(Epoch::Data, pn, PacketContent::EffectivePayload, MSS, true, None);
    pn
}

async fn receive(data: Arc<DataSpace>, paths: Arc<crate::Paths>, buffers: Vec<BytesMut>) {
    let (tx, rx) = tokio::sync::mpsc::channel(buffers.len());
    let link = link(48002);
    for bytes in buffers {
        let Packet::Data(packet) = PacketReader::new(bytes, 0).next().unwrap().unwrap() else {
            panic!()
        };
        let DataHeader::Short(header) = packet.header else {
            panic!()
        };
        let credit = packet.bytes.len();
        tx.try_send((CipherPacket::new(header, packet.bytes, packet.offset, credit), link.into(), link)).unwrap();
    }
    drop(tx);
    crate::receiving::receive_1rtt_pkt_and_deliver_frames(
        (rx, 0, None),
        data,
        paths,
        ArcTokenRegistry::with_sink("localhost".into(), Arc::new(NoopTokenRegistry)),
        crate::ArcHandshakeDone::new_client(),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn data_ack_distinguishes_a_replacement_at_the_same_address() {
    let [_, receiver] = super::punch::pair();
    let paths = &receiver.paths;
    let data = &receiver.spaces.data;
    paths.progress.facts().on_handshake_done();
    let old = registered_path(paths, 48002);
    assert!(paths.del_path(&old));
    let replacement = registered_path(paths, 48002);
    let pn = record_sent(data, &replacement);
    let base = replacement.cc.pto_base(Epoch::Data);
    tokio::time::advance(Duration::from_millis(5)).await;
    let ack = AckFrame::new(pn.try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
    paths.on_data_ack(&old, data, ack, Instant::now()).unwrap();
    assert_eq!(replacement.cc.pto_base(Epoch::Data), base);
    tokio::time::advance(base).await;
    replacement.cc.do_tick().unwrap();
    assert_eq!(replacement.cc.need_probe(Epoch::Data), 0);
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn invalid_data_ack_cannot_credit_any_path() {
    let [_, receiver] = super::punch::pair();
    let paths = &receiver.paths;
    let data = &receiver.spaces.data;
    paths.progress.facts().on_handshake_done();
    let [a, b] = [48002, 48003].map(|port| registered_path(paths, port));
    record_sent(data, &a);
    record_sent(data, &b);
    // Includes both sent packets and one packet number that was never issued.
    let ack = AckFrame::new(2u32.into(), 0u32.into(), 2u32.into(), vec![], None);
    assert_eq!(paths.on_data_ack(&a, data, ack, Instant::now()).unwrap_err().kind(), ErrorKind::ProtocolViolation);
    tokio::time::advance(a.cc.get_pto(Epoch::Data)).await;
    for path in [&a, &b] {
        path.cc.do_tick().unwrap();
        assert_eq!(path.cc.need_probe(Epoch::Data), 1);
    }
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn cross_path_data_ack_waits_for_the_sending_paths_commit() {
    let [_, receiver] = super::punch::pair();
    let paths = &receiver.paths;
    let data = &receiver.spaces.data;
    paths.progress.facts().on_handshake_done();
    let [a, b] = [48002, 48003].map(|port| registered_path(paths, port));
    let submitted = record_sent(data, &b);
    let pending = data.next_pn().0;
    let ack = AckFrame::new(pending.try_into().unwrap(), 0u32.into(), 1u32.into(), vec![], None);

    std::thread::scope(|scope| {
        // A holds its CC from socket submission through journal and CC accounting.
        let mut cc = a.cc.lock();
        let worker = scope.spawn(|| paths.on_data_ack(&b, data, ack, Instant::now()));
        // Removal of B's packet proves the shared journal processed the ACK while A was pending.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while data.sent_journal.lock_guard().packet(submitted).is_some() {
            assert!(std::time::Instant::now() < deadline, "ACK did not reach the shared journal");
            std::thread::yield_now();
        }
        data.on_sent(pending, true, Duration::from_secs(3));
        cc.on_pkt_sent(Epoch::Data, pending, PacketContent::EffectivePayload, MSS, true, None);
        drop(cc);
        worker.join().unwrap().unwrap();
    });
    assert!(data.sent_journal.lock_guard().packet(pending).is_none());
    tokio::time::advance(a.cc.get_pto(Epoch::Data)).await;
    a.cc.do_tick().unwrap();
    assert_eq!(a.cc.need_probe(Epoch::Data), 0);
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn data_ack_reaches_every_sending_path_but_samples_only_the_return_path() {
    let [peer, receiver] = super::punch::pair();
    let paths = &receiver.paths;
    let data = &receiver.spaces.data;
    super::install_data(paths, &receiver);
    paths.progress.facts().on_handshake_done();
    let [a, b, c] = [48004, 48002, 48003].map(|port| registered_path(paths, port));
    for path in [&a, &b, &c, &a, &b] {
        record_sent(data, path);
    }
    c.disable();
    let base = b.cc.pto_base(Epoch::Data);
    tokio::time::advance(Duration::from_millis(5)).await;
    let mut payload = BytesMut::new();
    payload.put_frame(&AckFrame::new(4u32.into(), 0u32.into(), 4u32.into(), vec![], None));
    let packets = (0..2).map(|pn| packet(&peer.spaces.data.keys, pn, false, &payload)).collect();
    receive(data.clone(), paths.clone(), packets).await;
    assert!(data.rcvd_journal.covers_range(0..=1));
    assert_eq!(a.cc.pto_base(Epoch::Data), base);
    assert_ne!(b.cc.pto_base(Epoch::Data), base);
    assert_eq!(c.cc.pto_base(Epoch::Data), base);
    tokio::time::advance(base).await;
    for path in [&a, &b, &c] {
        path.cc.do_tick().unwrap();
        assert_eq!(path.cc.need_probe(Epoch::Data), 0, "spurious PTO on {:?}", path.pathway);
    }
    paths.retire_all();
}

#[tokio::test]
async fn reserved_bits_are_checked_only_after_authentication_and_empty_plaintext_is_rejected() {
    for empty in [false, true] {
        let [sender, receiver] = super::punch::pair();
        let data = receiver.spaces.data.clone();
        let paths = receiver.paths.clone();
        let pn = 0x10000;
        let valid = packet(&sender.spaces.data.keys, pn, !empty, if empty { b"" } else { b"\x01" });
        let mut forged = valid.clone();
        *forged.last_mut().unwrap() ^= 1;
        receive(data.clone(), paths.clone(), vec![forged]).await;
        assert!(paths.terminator.clone().now_or_never().is_none());
        assert_eq!(data.rcvd_journal.decode_pn(qbase::packet::PacketNumber::U16(1)), Ok(1));

        receive(data.clone(), paths.clone(), vec![valid]).await;
        let error = crate::common::observe_close(&paths.terminator).notified().unwrap();
        assert_eq!(error.kind(), ErrorKind::ProtocolViolation);
        assert_eq!(data.rcvd_journal.decode_pn(qbase::packet::PacketNumber::U16(1)), Ok(pn + 1));
        assert!(!data.rcvd_journal.covers_range(pn..=pn));
        paths.retire_all();
    }
}

#[tokio::test]
async fn malformed_packet_cannot_activate_legacy_traversal() {
    use qbase::{frame::AddAddressFrame, net::NatType};

    let [sender, receiver] = super::punch::pair();
    let paths = receiver.paths.clone();
    let mut payload = BytesMut::new();
    payload.put_frame(&AddAddressFrame::new(0, link(48002).dst, 0, NatType::FullCone));
    payload.extend_from_slice(&[0xff]); // Truncated type of the next frame.
    let bytes = packet(&sender.spaces.data.keys, 0, false, &payload);
    receive(receiver.spaces.data.clone(), paths.clone(), vec![bytes]).await;
    assert_eq!(crate::common::observe_close(&paths.terminator).notified().unwrap().kind(), ErrorKind::FrameEncoding);
    assert!(paths.puncher.wait_for_candidates().now_or_never().is_none());
    paths.retire_all();
}

#[tokio::test]
async fn authenticated_frame_failure_advances_decoding_without_acknowledging() {
    let [sender, receiver] = super::punch::pair();
    let data = receiver.spaces.data.clone();
    let paths = receiver.paths.clone();
    let pn = 0x10000;
    receive(data.clone(), paths.clone(), vec![packet(&sender.spaces.data.keys, pn, false, b"\xff")]).await;
    assert!(crate::common::observe_close(&paths.terminator).notified().is_some());
    assert_eq!(data.rcvd_journal.decode_pn(qbase::packet::PacketNumber::U16(1)), Ok(pn + 1));
    assert!(!data.rcvd_journal.covers_range(pn..=pn));
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn authentication_budget_spans_levels_paths_and_generations_and_stops_queued_crypto() {
    let [_, receiver] = super::punch::pair();
    let paths = receiver.paths.clone();
    // Two different encryption levels and paths contribute before Data is available.
    for epoch in [Epoch::Initial, Epoch::Handshake] {
        let keys = crate::common::initial_keys(false);
        let header = qbase::packet::LongHeaderBuilder::with_cid(Default::default(), Default::default());
        let journal = qrecovery::journal::ArcSentJournal::default();
        let mut ping = qbase::frame::PingFrame;
        let mut bytes = if epoch == Epoch::Initial {
            crate::common::seal(header.initial(vec![]), &keys.sealing, &journal, [&mut ping])
        } else {
            crate::common::seal(header.handshake(), &keys.sealing, &journal, [&mut ping])
        }
        .unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        let Packet::Data(packet) = PacketReader::new(bytes, 0).next().unwrap().unwrap() else {
            panic!()
        };
        let space = Arc::new(qtransport::space::Space::new(
            epoch,
            Default::default(),
            qtransport::keys::ArcKeys::new(Arc::new(crate::common::initial_keys(true))),
            paths.progress.facts(),
            paths.mpbuf_states.clone(),
        ));
        let link = Link::new("127.0.0.1:48001".parse().unwrap(), format!("127.0.0.1:{}", 49000 + epoch as u16).parse().unwrap());
        let credit = packet.bytes.len();
        match packet.header {
            DataHeader::Long(qbase::packet::long::DataHeader::Initial(header)) => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                tx.try_send((CipherPacket::new(header, packet.bytes, packet.offset, credit), link.into(), link)).unwrap();
                drop(tx);
                crate::receiving::recv_ih_pkt_and_deliver_frames((rx, Arc::new(3.into()), None), space, paths.clone()).await;
            }
            DataHeader::Long(qbase::packet::long::DataHeader::Handshake(header)) => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                tx.try_send((CipherPacket::new(header, packet.bytes, packet.offset, credit), link.into(), link)).unwrap();
                drop(tx);
                crate::receiving::recv_ih_pkt_and_deliver_frames((rx, Arc::new(3.into()), None), space, paths.clone()).await;
            }
            _ => panic!(),
        }
    }
    assert_eq!(paths.metrics.failed_opened(), 2);
    let ([client, server], _) = material::handshake_with(crypto::provider());
    let sending = ArcOneRttKeys::from(client);
    let data = data(&receiver, server.into());
    let mut old_forgery = packet(&sending, 0, false, b"\x01");
    *old_forgery.last_mut().unwrap() ^= 1;
    sending.allow_update();
    sending.update().unwrap();
    let valid = packet(&sending, 1, false, b"\x01");
    let mut new_forgery = packet(&sending, 2, false, b"\x01");
    *new_forgery.last_mut().unwrap() ^= 1;
    let queued = packet(&sending, 3, false, b"\x01");
    let before = crypto::opened();
    let start = tokio::time::Instant::now();
    receive(data.clone(), paths.clone(), vec![old_forgery, valid, new_forgery, queued]).await;
    assert_eq!(crypto::opened() - before, 3, "the queued valid packet must never reach AEAD");
    assert_eq!(paths.metrics.failed_opened(), crypto::LIMIT as usize);
    assert_eq!(paths.terminator.clone().now_or_never().unwrap().kind(), ErrorKind::AeadLimitReached);
    assert_eq!(tokio::time::Instant::now(), start);
    assert!(data.rcvd_journal.covers_range(1..=1));
    assert!(!data.rcvd_journal.covers_range(2..=3));
    paths.retire_all();
}
