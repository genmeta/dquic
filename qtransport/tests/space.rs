mod support {
    pub mod data;
    pub mod frames;
    pub mod path;
    pub mod tls;
}

use std::{
    sync::{Arc, atomic::AtomicU16},
    task::{Context, Waker},
    time::Duration,
};

use qbase::{
    Epoch,
    frame::{
        AckFrame, Frame, StreamCtlFrame,
        io::{ReceiveFrame, SendFrame},
    },
    handshake::HandshakeFacts,
    net::validate::ArcValidation,
    packet::PacketContent,
    role::Role,
};
use qcongestion::{Algorithm, ArcCC, MSS, Transport};
use qevent::quic::recovery::PacketLostTrigger;
use qtransport::{
    keys::ArcKeys,
    space::{ArcSpaces, DataSpace, HandshakeSpace, InitialSpace, Space},
};
use tokio::io::AsyncWriteExt;

fn handshake_facts(multipath: bool) -> Arc<HandshakeFacts> {
    let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
    if !multipath {
        facts.quit_mp_replaying();
    }
    facts
}

fn metadata(epoch: Epoch, frames: &[Frame]) -> qbase::packet::assemble::Metadata {
    use qbase::packet::{GetType, LongHeaderBuilder, OneRttHeader};
    let header = LongHeaderBuilder::with_cid(Default::default(), Default::default());
    let packet_type = match epoch {
        Epoch::Initial => header.initial(vec![]).get_type(),
        Epoch::Handshake => header.handshake().get_type(),
        Epoch::Data => OneRttHeader::new(Default::default(), Default::default()).get_type(),
    };
    let mut meta = qbase::packet::assemble::Metadata::new(packet_type);
    for frame in frames {
        meta.record(frame);
    }
    meta
}

fn record<K>(space: &Space<K>) -> u64 {
    let frames = support::frames::take_frames(&mut space.crypto.outgoing());
    assert_eq!(frames.len(), 1);
    let (pn, _) = space.next_pn();
    space.sent_journal.on_sealed(pn, None, 0, metadata(space.epoch, &frames), frames.into_iter().map(|frame| frame.try_into().unwrap()));
    space.on_sent(pn, true, Duration::from_secs(3));
    pn
}

fn initial_keys(side: tls_backend::Side) -> Arc<qtls::BidirectionalKeys> {
    let keys: qtls::BidirectionalKeys = qtls::default_provider()
        .cipher_suites
        .iter()
        .find_map(|suite| suite.tls13().and_then(|suite| suite.quic_suite()))
        .unwrap()
        .keys(b"original", side, tls_backend::quic::Version::V1)
        .into();
    Arc::new(keys)
}

#[tokio::test]
async fn retiring_early_spaces_preserves_data_and_is_idempotent() {
    let keys = initial_keys(tls_backend::Side::Client);
    let initial =
        Arc::new(InitialSpace::new(Default::default(), ArcKeys::new(keys.clone()), None, handshake_facts(false), Default::default()));
    let handshake = Arc::new(HandshakeSpace::new(Default::default(), ArcKeys::new(keys), handshake_facts(false), Default::default()));
    let data = support::data::data();
    let spaces = ArcSpaces::default();
    spaces.add(initial.clone());
    spaces.add(handshake.clone());
    spaces.add(data.clone());

    spaces.retire(Epoch::Handshake);
    spaces.retire(Epoch::Initial);
    spaces.retire(Epoch::Handshake);
    assert!(spaces.get(Epoch::Initial).is_none());
    assert!(spaces.get(Epoch::Handshake).is_none());
    assert!(Arc::ptr_eq(&spaces.get_as::<DataSpace>(Epoch::Data).unwrap(), &data));
    assert!(initial.keys.get().is_err());
    assert!(handshake.keys.get().is_err());
    assert!(data.keys.sealing_keys().is_ok());

    spaces.retire(Epoch::Data);
    spaces.retire(Epoch::Data);
    assert!(spaces.get(Epoch::Data).is_none());
}

fn initial_with_pending_ack(role: Role) -> (Arc<InitialSpace>, ArcCC) {
    let facts = Arc::new(HandshakeFacts::with_role(role));
    facts.quit_mp_replaying();
    let side = match role {
        Role::Client => tls_backend::Side::Client,
        Role::Server => tls_backend::Side::Server,
    };
    let initial =
        Arc::new(InitialSpace::new(Default::default(), ArcKeys::new(initial_keys(side)), None, facts.clone(), Default::default()));
    let validation = ArcValidation::new();
    validation.on_received(MSS);
    let cc = ArcCC::new(Algorithm::NewReno, Duration::ZERO, Default::default(), facts, validation, Arc::new(AtomicU16::new(MSS as u16)));
    initial.rcvd_journal.on_rcvd_pn(13, true, cc.get_pto(Epoch::Initial));
    cc.on_pkt_rcvd_at(Epoch::Initial, 13, PacketContent::JustPing, tokio::time::Instant::now());
    (initial, cc)
}

fn assemble_initial_ack(initial: Arc<InitialSpace>, cc: &ArcCC, capacity: usize) -> qbase::packet::assemble::Metadata {
    let mut cx = Context::from_waker(Waker::noop());
    cc.prepare_burst_budget(&mut cx).unwrap();
    assert_eq!(cc.need_probe(Epoch::Initial), 0);
    let mut ack = (Epoch::Initial, initial.rcvd_journal.ack_package(cc.need_ack(Epoch::Initial)));
    let spaces = ArcSpaces::default();
    spaces.add(initial);
    let mut bytes = [0; MSS];
    let (size, packets) = spaces.poll_dump(
        &mut cx,
        &mut cc.lock(),
        0,
        Default::default(),
        &mut bytes[..capacity],
        PacketContent::PathValidate,
        &mut Vec::new(),
        &mut [&mut ack],
    );
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].pktlen, size);
    assert_eq!(packets[0].ack, Some(13));
    packets[0]
}

#[tokio::test(start_paused = true)]
async fn initial_ack_only_requires_padding_on_the_client() {
    for role in [Role::Client, Role::Server] {
        let (initial, cc) = initial_with_pending_ack(role);
        let budget = cc.burst_budget();
        let packet = assemble_initial_ack(initial, &cc, MSS);
        assert!(!packet.content.is_ack_eliciting());
        assert_eq!(packet.in_flight, role == Role::Client);
        assert_eq!(packet.pktlen == MSS, role == Role::Client);
        let charged = if role == Role::Client { MSS } else { 0 };
        assert_eq!(cc.burst_budget(), budget - charged);
    }
}

#[tokio::test(start_paused = true)]
async fn server_initial_ack_does_not_wait_for_crypto_credit() {
    for (full_window, capacity) in [(true, MSS), (false, 128), (false, MSS)] {
        let (initial, cc) = initial_with_pending_ack(Role::Server);
        initial.crypto.writer().write_all(b"ServerHello").await.unwrap();
        let sent = if full_window { cc.burst_budget() } else { MSS };
        cc.on_pkt_sent(Epoch::Initial, record(&initial), PacketContent::EffectivePayload, sent, true, None);
        assert_eq!(cc.burst_budget() == 0, full_window);
        let packet = assemble_initial_ack(initial, &cc, capacity);
        if full_window || capacity < MSS {
            assert!(packet.pktlen < MSS);
            assert_eq!(packet.nframes, 1);
            assert!(!packet.in_flight);
        } else {
            assert_eq!(packet.pktlen, MSS);
            assert!(packet.content.is_effective_payload());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn initial_ack_carries_outstanding_handshake_crypto_without_a_probe() {
    use qbase::frame::GuaranteedFrame;

    let facts = Arc::new(HandshakeFacts::with_role(Role::Server));
    facts.quit_mp_replaying();
    facts.install_handshake_key();
    let keys = initial_keys(tls_backend::Side::Server);
    let initial = Arc::new(InitialSpace::new(Default::default(), ArcKeys::new(keys.clone()), None, facts.clone(), Default::default()));
    let handshake = Arc::new(HandshakeSpace::new(Default::default(), ArcKeys::new(keys), facts.clone(), Default::default()));
    let spaces = ArcSpaces::default();
    spaces.add(initial.clone());
    spaces.add(handshake.clone());
    let validation = ArcValidation::new();
    validation.on_received(MSS);
    let cc = ArcCC::new(Algorithm::NewReno, Duration::ZERO, Default::default(), facts, validation, Arc::new(AtomicU16::new(MSS as u16)));

    initial.crypto.writer().write_all(&[1; 90]).await.unwrap();
    handshake.crypto.writer().write_all(&[2; 805]).await.unwrap();
    let hello = record(&initial);
    let flight = record(&handshake);
    cc.on_pkt_sent(Epoch::Initial, hello, PacketContent::EffectivePayload, 140, true, None);
    cc.on_pkt_sent(Epoch::Handshake, flight, PacketContent::EffectivePayload, 1060, true, None);
    let ack = |pn: u64| AckFrame::new(pn.try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
    cc.prepare_burst_budget(&mut Context::from_waker(Waker::noop())).unwrap();
    assert!(!cc.lock().has_probe_quota());
    let assemble = |pn: Option<u64>| {
        spaces.poll_dump(
            &mut Context::from_waker(Waker::noop()),
            &mut cc.lock(),
            0,
            Default::default(),
            &mut [0; MSS],
            PacketContent::PathValidate,
            &mut Vec::new(),
            &mut [&mut (Epoch::Initial, pn.map(ack))],
        )
    };

    cc.on_pkt_sealed(cc.burst_budget());
    let (_, packets) = assemble(Some(12));
    assert_eq!(packets.len(), 1, "a short ACK must not give Handshake extra credit");
    assert!(!packets[0].in_flight);
    cc.prepare_burst_budget(&mut Context::from_waker(Waker::noop())).unwrap();
    for hello_acked in [false, true] {
        if hello_acked {
            initial.recv_frame(ack(hello)).unwrap();
        }
        let (size, packets) = assemble(Some(13));
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].ack, Some(13));
        assert_eq!(packets[0].content.is_ack_eliciting(), !hello_acked);
        assert_eq!(size == MSS, !hello_acked);
        assert_eq!(packets[1].epoch(), Epoch::Handshake);
        let journal = handshake.sent_journal.lock_guard();
        let mut frames = journal.frames(packets[1].pn);
        assert!(matches!(frames.next(), Some(GuaranteedFrame::Crypto(frame)) if frame.offset() == 0 && frame.len() == 805));
        assert!(frames.next().is_none());
    }
    assert_eq!(assemble(None).0, 0, "in-flight CRYPTO must not start a datagram");
    handshake.recv_frame(ack(flight)).unwrap();
    assert_eq!(assemble(Some(14)).1.len(), 1, "acknowledged CRYPTO must not be repeated");
}

#[tokio::test(start_paused = true)]
async fn handshake_probe_includes_server_hello_lost_before_pto() {
    use qbase::util::IndexDeque;
    use qcongestion::Resend;

    for hello_acked in [false, true] {
        let facts = Arc::new(HandshakeFacts::with_role(Role::Server));
        facts.quit_mp_replaying();
        facts.install_handshake_key();
        facts.on_handshake_sent();
        let keys = initial_keys(tls_backend::Side::Server);
        let initial = Arc::new(InitialSpace::new(Default::default(), ArcKeys::new(keys.clone()), None, facts.clone(), Default::default()));
        let handshake = Arc::new(HandshakeSpace::new(Default::default(), ArcKeys::new(keys), facts.clone(), Default::default()));
        let spaces = ArcSpaces::default();
        spaces.add(initial.clone());
        spaces.add(handshake.clone());
        let mut resenders = IndexDeque::<Arc<dyn Resend>, 2>::with_capacity(2);
        resenders.push_back(initial.clone()).unwrap();
        resenders.push_back(handshake.clone()).unwrap();
        let validation = ArcValidation::new();
        validation.on_received(1200);
        let cc = ArcCC::new(
            Algorithm::NewReno,
            Duration::from_millis(25),
            resenders.into(),
            facts,
            validation,
            Arc::new(AtomicU16::new(MSS as u16)),
        );

        initial.crypto.writer().write_all(b"ServerHello").await.unwrap();
        handshake.crypto.writer().write_all(b"handshake").await.unwrap();
        let hello = record(&initial);
        cc.on_pkt_sent(Epoch::Initial, hello, PacketContent::EffectivePayload, 140, true, None);
        cc.on_pkt_sent(Epoch::Handshake, record(&handshake), PacketContent::EffectivePayload, 1060, true, None);
        // Acknowledging a later padded Initial can declare ServerHello lost before the PTO.
        let (padded, _) = initial.next_pn();
        initial.on_sent(padded, true, Duration::from_secs(3));
        cc.on_pkt_sent(Epoch::Initial, padded, PacketContent::NonAckEliciting, 1200, true, Some(0));
        tokio::time::advance(cc.get_pto(Epoch::Initial) / 2).await;
        let ack = |pn: u64| AckFrame::new(pn.try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
        assert!(!initial.recv_frame(ack(padded)).unwrap().1);
        cc.on_ack_rcvd(Epoch::Initial, &ack(padded));
        if hello_acked {
            assert!(initial.recv_frame(ack(hello)).unwrap().1);
            cc.on_ack_rcvd(Epoch::Initial, &ack(hello));
        }

        tokio::time::advance(cc.get_pto(Epoch::Handshake)).await;
        let mut cx = Context::from_waker(Waker::noop());
        let quota = cc.burst_budget();
        assert!(quota >= MSS);
        cc.prepare_burst_budget(&mut cx).unwrap();
        assert_eq!(cc.burst_budget(), quota);
        assert_eq!(cc.lock().probe_quota(Epoch::Initial), 0, "ServerHello uses ordinary credit");
        assert_eq!(cc.need_probe(Epoch::Initial), 0);
        assert_eq!(cc.need_probe(Epoch::Handshake), 1);
        let mut assemble = || {
            spaces.poll_dump(
                &mut cx,
                &mut cc.lock(),
                0,
                Default::default(),
                &mut [0; MSS],
                PacketContent::PathValidate,
                &mut Vec::new(),
                &mut [],
            )
        };
        let (size, packets) = assemble();
        assert_eq!(packets.last().unwrap().epoch(), Epoch::Handshake);
        assert!(packets.iter().all(|packet| packet.content.is_effective_payload()));
        if hello_acked {
            assert_eq!(packets.len(), 1);
            assert!(size < 1200, "a Handshake-only probe needs no Initial padding");
        } else {
            assert_eq!(packets[0].epoch(), Epoch::Initial);
            assert!(packets[0].pktlen < 1200);
            assert_eq!(size, 1200);
        }
        assert_eq!(cc.burst_budget(), quota - size);
        handshake.crypto.writer().write_all(b"more").await.unwrap();
        let (next_size, next) = assemble();
        assert_eq!(next.len(), 1);
        assert!(next[0].content.is_effective_payload());
        assert_eq!(cc.burst_budget(), quota - size - next_size);
        assert_eq!(assemble().0, 0, "the next datagram must not repeat the probe PING");
        assert_eq!(cc.need_probe(Epoch::Handshake), 1, "only submission consumes the probe");
    }
}

async fn spaces_with_full_initial() -> (Arc<HandshakeFacts>, ArcSpaces) {
    let facts = handshake_facts(false);
    facts.install_handshake_key();
    let keys = initial_keys(tls_backend::Side::Client);
    let initial = Arc::new(InitialSpace::new(Default::default(), ArcKeys::new(keys.clone()), None, facts.clone(), Default::default()));
    // The CRYPTO fits in one Initial, leaving too little room for a Handshake header.
    initial.crypto.writer().write_all(&[1; 1154]).await.unwrap();
    let spaces = ArcSpaces::default();
    spaces.add(initial);
    spaces.add(Arc::new(HandshakeSpace::new(Default::default(), ArcKeys::new(keys), facts.clone(), Default::default())));
    (facts, spaces)
}

#[tokio::test(start_paused = true)]
async fn full_initial_datagram_leaves_the_handshake_probe_for_the_next_datagram() {
    use qbase::{cid::ArcRemoteCids, net::route::Pathway, time::heartbeat::ArcHeartbeat};
    use qtransport::{ArcReliableFrames, path::Datagram};

    for quota in [2 * MSS, MSS + 1, MSS, 0] {
        let (facts, spaces) = spaces_with_full_initial().await;
        let path = support::path::path(
            ArcRemoteCids::client(Default::default(), ArcReliableFrames::with_capacity(0)),
            Pathway::new("127.0.0.1:4400".parse().unwrap(), "127.0.0.1:5500".parse().unwrap()),
            facts,
            spaces,
            Default::default(),
            ArcHeartbeat::new(),
            Default::default(),
        );
        path.validation.exempt().unwrap();
        let cc = &path.cc;
        cc.on_pkt_sent(Epoch::Initial, 0, PacketContent::EffectivePayload, cc.burst_budget() - quota - MSS, true, None);
        cc.on_pkt_sent(Epoch::Handshake, 0, PacketContent::EffectivePayload, MSS, true, None);
        tokio::time::advance(cc.get_pto(Epoch::Initial)).await;
        let mut datagrams = std::array::from_fn::<_, 3, _>(|_| Datagram::default());
        let mut frames = Vec::new();
        for _ in 0..2 {
            let (count, _) = path.collect(&mut datagrams, &mut frames).await.unwrap();
            assert_eq!(count, 2, "ordinary credit {quota}");
            for epoch in [Epoch::Initial, Epoch::Handshake] {
                assert_eq!(cc.lock().probe_quota(epoch), 0);
                assert_eq!(cc.need_probe(epoch), 1);
            }
            // Cancel before submission. Both probes must be available again.
            path.refresh(&mut datagrams, &mut frames);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn only_an_initial_probe_can_exceed_ordinary_credit_for_initial_padding() {
    for epoch in [Epoch::Initial, Epoch::Handshake] {
        let (facts, spaces) = spaces_with_full_initial().await;
        let validation = ArcValidation::new();
        validation.exempt().unwrap();
        let cc =
            ArcCC::new(Algorithm::NewReno, Duration::ZERO, Default::default(), facts, validation, Arc::new(AtomicU16::new(MSS as u16)));
        cc.on_pkt_sent(epoch, 0, PacketContent::EffectivePayload, cc.burst_budget() - MSS, true, None);
        tokio::time::advance(cc.get_pto(epoch)).await;
        let mut cx = Context::from_waker(Waker::noop());
        cc.prepare_burst_budget(&mut cx).unwrap();
        assert_eq!(cc.burst_budget(), MSS);
        let overhead = 24;
        let (size, packets) = spaces.poll_dump(
            &mut cx,
            &mut cc.lock(),
            overhead,
            Default::default(),
            &mut [0; MSS],
            PacketContent::PathValidate,
            &mut Vec::new(),
            &mut [],
        );
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].epoch(), epoch);
        assert!(packets[0].content.is_ack_eliciting());
        if epoch == Epoch::Initial {
            assert_eq!(size, MSS);
        }
        assert_eq!(cc.burst_budget(), MSS.saturating_sub(size + overhead));
    }
}

#[tokio::test]
async fn crypto_acknowledgement_does_not_finish_path_selection() {
    use qbase::frame::PingFrame;

    for acknowledged in Epoch::EPOCHS {
        let facts = handshake_facts(true);
        let spaces = Epoch::EPOCHS.map(|epoch| Space::new(epoch, Default::default(), ArcKeys::new(()), facts.clone(), Default::default()));
        let space = &spaces[acknowledged];
        let (ping_pn, _) = space.next_pn();
        space.sent_journal.on_sealed(ping_pn, None, 0, metadata(acknowledged, &[Frame::Ping(PingFrame)]), std::iter::empty());
        space.on_sent(ping_pn, true, Duration::from_secs(3));
        let ack = |pn: u64| AckFrame::new(pn.try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
        assert!(!space.recv_frame(ack(ping_pn)).unwrap().1);
        assert!(facts.is_mp_replaying());

        let mut pns = [0; 3];
        for space in &spaces {
            space.crypto.writer().write_all(b"hello").await.unwrap();
            pns[space.epoch] = record(space);
        }
        let frame = ack(pns[acknowledged]);
        assert_eq!(space.recv_frame(frame.clone()).unwrap(), (frame, true));
        assert!(facts.is_mp_replaying());
        for other in &spaces {
            let frames = support::frames::take_frames(&mut other.crypto.outgoing());
            assert!(frames.is_empty());
            assert!(support::frames::take_frames(&mut other.crypto.outgoing()).is_empty());
        }
    }
}

#[tokio::test]
async fn shared_space_recovers_once_and_stops_after_key_retirement() {
    let space = Arc::new(Space::new(Epoch::Initial, Default::default(), ArcKeys::new(()), handshake_facts(false), Default::default()));
    let paths: [Arc<dyn qcongestion::Resend>; 2] = [space.clone(), space.clone()];
    space.crypto.writer().write_all(b"first").await.unwrap();
    let first = record(&space);
    paths[0].resend(PacketLostTrigger::TimeThreshold, &mut [first].into_iter());
    paths[1].resend(PacketLostTrigger::TimeThreshold, &mut [first].into_iter());
    assert_eq!(support::frames::take_frames(&mut space.crypto.outgoing()).len(), 1);
    assert!(support::frames::take_frames(&mut space.crypto.outgoing()).is_empty());

    space.crypto.writer().write_all(b"second").await.unwrap();
    let second = record(&space);
    paths[1].resend(PacketLostTrigger::PtoExpired, &mut [second].into_iter());
    assert_eq!(support::frames::take_frames(&mut space.crypto.outgoing()).len(), 1);

    space.crypto.writer().write_all(b"third").await.unwrap();
    let third = record(&space);
    space.keys.retire();
    paths[0].resend(PacketLostTrigger::TimeThreshold, &mut [third].into_iter());
    assert!(support::frames::take_frames(&mut space.crypto.outgoing()).is_empty());
}

#[tokio::test]
async fn late_ack_cancels_crypto_recovery() {
    use qcongestion::Resend as _;

    let space = HandshakeSpace::new(Default::default(), ArcKeys::new(()), handshake_facts(false), Default::default());
    space.crypto.writer().write_all(b"crypto").await.unwrap();
    let pn = record(&space);
    space.resend(PacketLostTrigger::TimeThreshold, &mut [pn].into_iter());
    let ack = AckFrame::new(pn.try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
    assert!(space.recv_frame(ack.clone()).unwrap().1);
    space.resend(PacketLostTrigger::TimeThreshold, &mut [pn].into_iter());
    assert!(support::frames::take_frames(&mut space.crypto.outgoing()).is_empty());
    assert!(!space.recv_frame(ack).unwrap().1);
}

#[tokio::test(start_paused = true)]
async fn batch_submission_allows_early_ack_and_leaves_suffix_pending() {
    for epoch in [Epoch::Initial, Epoch::Handshake] {
        let space = Space::new(epoch, Default::default(), ArcKeys::new(()), handshake_facts(false), Default::default());
        let mut pns = Vec::new();
        for bytes in [b"first".as_slice(), b"second", b"third"] {
            space.crypto.writer().write_all(bytes).await.unwrap();
            let pn = space.next_pn().0;
            let frames = support::frames::take_frames(&mut space.crypto.outgoing());
            space.sent_journal.on_sealed(pn, None, 0, metadata(epoch, &frames), frames.into_iter().map(|frame| frame.try_into().unwrap()));
            pns.push(pn);
        }
        let ack = AckFrame::new(pns[0].try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
        assert!(space.recv_frame(ack.clone()).unwrap().1);
        for &pn in &pns[..2] {
            space.on_sent(pn, true, Duration::from_secs(3));
        }
        qcongestion::Resend::resend(&space, PacketLostTrigger::TimeThreshold, &mut pns.iter().copied());
        let recovered = support::frames::take_frames(&mut space.crypto.outgoing());
        assert!(matches!(recovered.as_slice(), [Frame::Crypto(frame, _)] if frame.offset() == 5 && frame.len() == 6));
        space.cancel(pns[2]);
        let recovered = support::frames::take_frames(&mut space.crypto.outgoing());
        assert!(matches!(recovered.as_slice(), [Frame::Crypto(frame, _)] if frame.offset() == 11 && frame.len() == 5));
        assert!(!space.recv_frame(ack).unwrap().1);
    }
}

#[tokio::test(start_paused = true)]
async fn data_pending_ack_prevents_retransmission() {
    use qbase::frame::MaxDataFrame;
    use qtransport::space::Transmit;

    let data = support::data::data();
    let pn = data.next_pn().0;
    Transmit::on_sealed(
        data.as_ref(),
        pn,
        Some(0),
        0,
        metadata(Epoch::Data, &[Frame::StreamCtl(StreamCtlFrame::MaxData(MaxDataFrame::new(123u32.into())))]),
        &mut [qbase::frame::GuaranteedFrame::Reliable(StreamCtlFrame::MaxData(MaxDataFrame::new(123u32.into())).into())].into_iter(),
    );
    let ack = AckFrame::new(pn.try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
    let ack = data.recv_frame(ack).unwrap();
    data.on_sent(pn, true, Duration::from_secs(3));
    qcongestion::Resend::resend(data.as_ref(), PacketLostTrigger::TimeThreshold, &mut [pn].into_iter());
    assert!(support::frames::take_frames(&mut data.reliable_frames.clone()).is_empty());
    data.recv_frame(ack).unwrap();
}

#[tokio::test]
async fn data_ack_preserves_decoded_delay_ranges_and_ecn() {
    use qbase::frame::{EcnCounts, PingFrame};

    let data = support::data::data();
    for _ in 0..4 {
        let pn = data.next_pn().0;
        data.sent_journal.on_sealed(pn, Some(0), 0, metadata(Epoch::Data, &[Frame::Ping(PingFrame)]), []);
        data.on_sent(pn, true, Duration::from_secs(3));
    }
    let ranges = vec![(1u32.into(), 0u32.into())];
    let ecn = Some(EcnCounts::new(1u32.into(), 2u32.into(), 3u32.into()));
    let ack = AckFrame::new(3u32.into(), 56u32.into(), 0u32.into(), ranges, ecn);
    assert_eq!(data.recv_frame(ack.clone()).unwrap(), ack);
    let journal = data.sent_journal.lock_guard();
    assert!(journal.packet(0).is_none());
    assert!(journal.packet(1).is_some());
    assert!(journal.packet(2).is_some());
    assert!(journal.packet(3).is_none());
}

#[tokio::test]
async fn data_ack_only_authorizes_key_update_for_the_current_generation() {
    use qbase::frame::PingFrame;

    let data = support::data::data();
    let ack = |pn: u32| AckFrame::new(pn.into(), 0u32.into(), 0u32.into(), vec![], None);
    for generation in 0..=1 {
        let pn = data.next_pn().0;
        data.sent_journal.on_sealed(pn, Some(generation), 0, metadata(Epoch::Data, &[Frame::Ping(PingFrame)]), []);
        data.on_sent(pn, true, Duration::from_secs(3));
        if generation == 0 {
            data.keys.allow_update();
            data.keys.update().unwrap();
        }
    }
    data.recv_frame(ack(0)).unwrap();
    assert!(data.keys.update().is_err(), "old generation's ACK must not authorize another update");
    assert!(data.recv_frame(ack(2)).is_err(), "an unsent packet must not be acknowledged");
    assert!(data.keys.update().is_err());
    data.recv_frame(ack(1)).unwrap();
    data.keys.update().unwrap();
    data.recv_frame(ack(1)).unwrap();
    assert!(data.keys.update().is_err(), "a duplicate ACK must not authorize another update");
}

#[tokio::test]
async fn data_trait_cancel_recovers_staged_and_sealed_frames() {
    use qbase::frame::{GuaranteedFrame, MaxDataFrame};

    for sealed in [false, true] {
        let data = support::data::data();
        let space: &dyn qtransport::space::Encapsulate = data.as_ref();
        let (_, mut writer) = data.streams.open_uni().await.unwrap().unwrap();
        writer.write_all(b"stream").await.unwrap();
        data.crypto.writer().write_all(b"crypto").await.unwrap();
        data.reliable_frames.send_frame([StreamCtlFrame::MaxData(MaxDataFrame::new(123u32.into()))]);
        assert_eq!(data.streams.fresh_bytes(), 6);

        let prefix = Frame::StreamCtl(StreamCtlFrame::MaxData(MaxDataFrame::new(1u32.into())));
        let mut frames = vec![prefix.clone()];
        frames.extend(support::frames::take_frames(&mut data.crypto.outgoing()));
        frames.extend(support::frames::take_frames(&mut data.reliable_frames.clone()));
        frames.extend(support::frames::take_frames(&mut data.streams.clone()));
        assert_eq!(frames.len(), 4);
        assert_eq!(data.streams.fresh_bytes(), 0);
        let (pn, _) = space.pn_and_keys().unwrap();
        let meta = metadata(Epoch::Data, &frames[1..]);
        let mut frames: Vec<GuaranteedFrame> = frames.into_iter().map(|frame| frame.try_into().unwrap()).collect();
        if sealed {
            space.on_sealed(pn.0, Some(0), 128, meta, &mut frames.drain(1..));
        }
        space.cancel(pn.0, &mut frames.drain(1..));
        assert_eq!(frames, vec![prefix.try_into().unwrap()]);
        assert_eq!(data.streams.fresh_bytes(), 0);
        assert!(matches!(
            support::frames::take_frames(&mut data.crypto.outgoing()).as_slice(),
            [Frame::Crypto(frame, _)] if frame.offset() == 0 && frame.len() == 6
        ));
        assert!(matches!(
            support::frames::take_frames(&mut data.reliable_frames.clone()).as_slice(),
            [Frame::StreamCtl(StreamCtlFrame::MaxData(_))]
        ));
        assert!(matches!(
            support::frames::take_frames(&mut data.streams.clone()).as_slice(),
            [Frame::Stream(frame, _)] if frame.offset() == 0 && frame.len() == 6
        ));
    }
}

#[tokio::test]
async fn data_trait_unregister_removes_all_source_waiters() {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Wake, Waker},
    };

    use bytes::BytesMut;
    use qbase::{
        frame::MaxDataFrame,
        packet::{GetType, OneRttHeader, Package, PacketBuffer, assemble::Metadata},
    };

    #[derive(Default)]
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    for unregister in [false, true] {
        let data = support::data::data();
        let space: &dyn qtransport::space::Encapsulate = data.as_ref();
        let (_, mut writer) = data.streams.open_uni().await.unwrap().unwrap();
        let counter = Arc::new(Counter::default());
        let waker = Waker::from(counter.clone());
        let mut crypto = data.crypto.outgoing();
        let mut ack = data.rcvd_journal.clone();
        let mut reliable = data.reliable_frames.clone();
        let mut streams = data.streams.clone();
        let sources: [&mut dyn for<'b> Package<bytes::buf::Limit<&'b mut BytesMut>>; 4] =
            [&mut crypto, &mut ack, &mut reliable, &mut streams];
        for source in sources {
            let mut bytes = BytesMut::new();
            let limits_quota = 1200;
            let limits_length = 1200;
            let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
            let mut writer_0 = bytes::BufMut::limit(&mut bytes, limits_length);
            assert!(
                source
                    .poll_dump(
                        &mut Context::from_waker(&waker),
                        &mut PacketBuffer::new(&mut writer_0, false, limits_quota, &mut Vec::new(), Metadata::new(ty), 0),
                    )
                    .is_pending()
            );
        }
        if unregister {
            space.unregister(&waker);
        }
        data.crypto.writer().write_all(b"crypto").await.unwrap();
        data.rcvd_journal.on_rcvd_pn(0, true, Duration::ZERO);
        assert_eq!(counter.0.load(Ordering::Relaxed), usize::from(!unregister));
        data.reliable_frames.send_frame([StreamCtlFrame::MaxData(MaxDataFrame::new(123u32.into()))]);
        writer.write_all(b"stream").await.unwrap();
        assert_eq!(counter.0.load(Ordering::Relaxed), if unregister { 0 } else { 3 });
    }
}
