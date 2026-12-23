use std::{sync::Arc, time::Duration};

use qbase::{
    Epoch,
    cid::ConnectionId,
    error::ErrorKind,
    frame::{Frame, NewConnectionIdFrame, PathChallengeFrame, io::ReceiveFrame},
    net::{addr::EndpointAddr, route::Pathway},
    packet::PacketContent,
    role::Role,
};
use qprotocol::{QuicProtocol, UdpSocket};

use crate::{
    Paths,
    common::path_fixtures::{paths, paths_with_timeouts, pathway},
    path::{Datagram, Path},
};

mod handoff;

fn registered(paths: &Paths, route: Pathway) -> Arc<Path> {
    crate::common::registered_path(
        paths,
        Path::new(
            paths.cid_registry.remote.apply_dcid(),
            route,
            paths.progress.facts(),
            paths.mpbuf_states.clone(),
            paths.spaces.clone(),
            paths.resenders.clone(),
            qbase::time::heartbeat::ArcHeartbeat::new(),
            paths.terminator.clone(),
            paths.progress.clone(),
        ),
    )
}

fn issue_cid(paths: &Paths, sequence: u32) {
    let cid = ConnectionId::from_slice(&sequence.to_be_bytes());
    paths.cid_registry.remote.recv_frame(NewConnectionIdFrame::new(cid, sequence.into(), 0u32.into())).unwrap();
}

pub(super) fn local_socket() -> (Arc<UdpSocket>, EndpointAddr) {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap());
    let local = EndpointAddr::direct(socket.address());
    QuicProtocol::global().register(local, &socket).unwrap();
    (socket, local)
}

#[tokio::test(start_paused = true)]
async fn schedule_ranks_ready_paths_by_remote_scope_directness_and_next_hop_family() {
    let (paths, data) = super::send::data_spaces(Role::Server, Duration::ZERO);
    let local = EndpointAddr::direct("10.0.0.1:30001".parse().unwrap());
    let direct = |addr: &str| Pathway::new(local, EndpointAddr::direct(addr.parse().unwrap()));
    let relay = EndpointAddr::mediate("[2606:4700::1]:443".parse().unwrap(), "10.0.0.2:443".parse().unwrap());
    let (socket, bound) = local_socket();
    QuicProtocol::global().register(local, &socket).unwrap();
    QuicProtocol::global().register(relay, &socket).unwrap();
    let slow =
        registered(&paths, Pathway::new(local, EndpointAddr::mediate("8.8.8.8:443".parse().unwrap(), "10.0.0.3:443".parse().unwrap())));
    paths.progress.on_path_selected(&paths, &slow);
    super::install_data(&paths, &data);
    super::confirm_handshake(&paths);
    let preferred = [
        direct("127.0.0.1:443"),
        direct("[fd00::2]:443"),
        direct("[::ffff:10.0.0.2]:443"),
        direct("[2606:4700::2]:443"),
        direct("8.8.8.8:443"),
        Pathway::new(local, relay),
        Pathway::new(relay, EndpointAddr::direct("[fd00::2]:443".parse().unwrap())),
    ];
    let candidates = preferred.map(|route| registered(&paths, route));
    for path in &candidates {
        path.validation.grant().unwrap();
    }
    paths.schedule(&mut None);
    assert!(slow.is_active(), "unassigned CID slots cannot take over");
    for seq in 1..=candidates.len() {
        issue_cid(&paths, seq as u32);
    }
    for best in candidates {
        paths.schedule(&mut None);
        assert!(best.is_active(), "expected {:?}", best.pathway);
        assert_eq!(paths.entries.lock().unwrap().values().filter(|path| path.is_active()).count(), 1);
        paths.del_path(&best);
    }
    paths.schedule(&mut None);
    assert!(slow.is_active());
    paths.retire_all();
    for endpoint in [local, relay, bound] {
        QuicProtocol::global().unregister(endpoint, &socket);
    }
}

#[tokio::test(start_paused = true)]
async fn schedule_adds_one_path_per_base_pto_of_sustained_backlog() {
    use qcongestion::{MSS, Transport as _};
    use qtransport::CancelStream;
    use tokio::{io::AsyncWriteExt, time::advance};

    let (paths, data) = super::send::data_spaces(Role::Server, Duration::ZERO);
    let (socket, local) = local_socket();
    let [a, b, c] = [30002, 30003, 30004].map(|port| registered(&paths, Pathway::new(local, pathway(port).remote())));
    paths.schedule(&mut None);
    assert!(a.is_active() && b.is_active() && c.is_active());
    paths.progress.on_path_selected(&paths, &a);
    super::install_data(&paths, &data);
    issue_cid(&paths, 1);
    issue_cid(&paths, 2);
    b.validation.grant().unwrap();
    c.validation.grant().unwrap();
    super::confirm_handshake(&paths);
    let pto = a.cc.pto_base(Epoch::Data);
    let window = a.cc.lock().path_stats().congestion_window;
    let mut backlog_since = None;
    let mut check = |expected| {
        paths.schedule(&mut backlog_since);
        assert_eq!([&a, &b, &c].map(|path| path.is_active()), expected);
    };
    check([true, false, false]);
    let streams = &data.spaces.data.streams;
    let (_, mut burst) = streams.open_uni().await.unwrap().unwrap();
    burst.write_all(&vec![0; 64 * 1024]).await.unwrap();
    check([true, false, false]);
    advance(pto).await;
    check([true, false, false]);
    burst.cancel(0u32.into());

    let (_, mut small) = streams.open_uni().await.unwrap().unwrap();
    small.write_all(&vec![0; window]).await.unwrap();
    let (_, mut medium) = streams.open_uni().await.unwrap().unwrap();
    medium.write_all(&vec![0; window]).await.unwrap();
    check([true, false, false]);
    let (_, mut large) = streams.open_uni().await.unwrap().unwrap();
    large.write_all(&vec![0; (1 << 20) - 2 * window]).await.unwrap();
    check([true, false, false]);
    advance(pto).await;
    check([true, false, false]);

    let (_, mut extra) = streams.open_uni().await.unwrap().unwrap();
    extra.write_all(&[1]).await.unwrap();
    check([true, false, false]);
    advance(pto / 2).await;
    extra.cancel(0u32.into());
    check([true, false, false]);
    large.write_all(&[1]).await.unwrap();
    check([true, false, false]);
    advance(pto - Duration::from_millis(1)).await;
    check([true, false, false]);
    advance(Duration::from_millis(1)).await;
    check([true, true, false]);
    check([true, true, false]);
    advance(pto).await;
    check([true, true, true]);
    check([true, true, true]);
    large.cancel(0u32.into());
    // A and B have two windows of work left, but B's window is partly occupied.
    b.cc.on_pkt_sent(Epoch::Data, 0, PacketContent::EffectivePayload, MSS, true, None);
    check([true, true, true]);
    medium.cancel(0u32.into());
    check([true, true, false]);
    check([true, false, false]);
    small.cancel(0u32.into());
    paths.metrics.add_pending((1 << 20) + 1);
    check([true, false, false]);
    advance(pto).await;
    check([true, false, false]);
    paths.retire_all();
    QuicProtocol::global().unregister(local, &socket);
}

#[tokio::test(start_paused = true)]
async fn schedule_yields_on_pto_but_keeps_a_sender_until_its_socket_is_removed() {
    use qcongestion::{MSS, Transport as _};

    let (paths, data) = super::send::data_spaces(Role::Server, Duration::ZERO);
    let (first, local) = local_socket();
    let (second, other) = local_socket();
    let a = registered(&paths, Pathway::new(local, pathway(30002).remote()));
    paths.progress.on_path_selected(&paths, &a);
    super::install_data(&paths, &data);
    super::confirm_handshake(&paths);
    let b = registered(&paths, Pathway::new(other, "8.8.8.8:443".parse().unwrap()));
    issue_cid(&paths, 1);
    paths.schedule(&mut None);
    a.cc.on_pkt_sent(Epoch::Data, 0, PacketContent::EffectivePayload, MSS, true, None);
    tokio::time::advance(a.cc.pto_base(Epoch::Data)).await;
    paths.schedule(&mut None);
    assert!(a.is_active() && !b.is_active(), "unvalidated alternative");
    b.validation.grant().unwrap();
    paths.schedule(&mut None);
    assert!(!a.is_active() && b.is_active());
    assert_eq!(a.cc.lock().path_stats().bytes_in_flight, MSS);
    b.cc.on_pkt_sent(Epoch::Data, 1, PacketContent::EffectivePayload, MSS, true, None);
    tokio::time::advance(b.cc.pto_base(Epoch::Data)).await;
    paths.schedule(&mut None);
    assert!(b.is_active(), "all paths are probing");
    QuicProtocol::global().unregister(local, &first);
    paths.schedule(&mut None);
    assert!(a.validation.is_cancelled(), "a standby sender may never poll UDP again");
    a.enable();
    assert!(!a.is_active(), "a stale scheduling decision cannot reopen a closed path");
    assert!(b.is_active());
    paths.retire_all();
    QuicProtocol::global().unregister(other, &second);
}

#[tokio::test(start_paused = true)]
async fn exempt_client_path_probes_once_and_needs_delivery_before_taking_over() {
    use futures::FutureExt;
    use qbase::frame::AckFrame;
    use tokio::time::Instant;

    let (paths, data) = super::send::data_spaces(Role::Client, Duration::ZERO);
    let (socket, local) = local_socket();
    let main = registered(&paths, Pathway::new(local, "8.8.8.8:443".parse().unwrap()));
    paths.progress.on_path_selected(&paths, &main);
    super::install_data(&paths, &data);
    super::confirm_handshake(&paths);
    let candidate = registered(&paths, Pathway::new(local, pathway(30002).remote()));
    candidate.validation.exempt().unwrap();
    issue_cid(&paths, 1);
    paths.schedule(&mut None);
    assert!(main.is_active() && !candidate.is_active());
    let mut datagrams = [Datagram::default(), Datagram::default()];
    let mut frames = Vec::new();
    let (count, _) = candidate.collect(&mut datagrams, &mut frames).now_or_never().unwrap().unwrap();
    assert_eq!(count, 1);
    let meta = datagrams[0].packets.pop().unwrap();
    assert_eq!(meta.content, PacketContent::JustPing);
    data.spaces.data.on_sent(meta.pn, true, Duration::from_secs(3));
    candidate.on_sent(&mut candidate.cc.lock(), [None, None, Some(meta)]);
    candidate.refresh(&mut datagrams, &mut frames);
    paths.schedule(&mut None);
    assert!(candidate.collect(&mut datagrams, &mut frames).now_or_never().is_none());
    assert!(main.is_active() && !candidate.is_active());
    let ack = AckFrame::new(meta.pn.try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
    paths.on_data_ack(&main, &data.spaces.data, ack, Instant::now()).unwrap();
    paths.schedule(&mut None);
    assert!(!main.is_active() && candidate.is_active());
    paths.retire_all();
    QuicProtocol::global().unregister(local, &socket);
}

#[tokio::test(start_paused = true)]
async fn confirmation_keeps_only_the_selected_path_active_while_others_validate() {
    for role in [Role::Client, Role::Server] {
        let (paths, data) = super::send::data_spaces(role, Duration::ZERO);
        let selected = registered(&paths, pathway(30002));
        let other = registered(&paths, pathway(30003));
        assert!(selected.is_active());
        assert!(other.is_active());
        assert!(paths.progress.on_path_selected(&paths, &selected));
        assert!(selected.is_active());
        assert!(!other.is_active());
        let later = paths.add_path(pathway(30004));
        assert!(!later.is_active());
        super::install_data(&paths, &data);
        super::confirm_handshake(&paths);
        assert!(selected.is_active());
        assert!(!other.is_active());
        assert!(!later.is_active());
        assert!(selected.validation.is_validated());
        assert!(!paths.add_path(pathway(30005)).is_active());
        tokio::task::yield_now().await;
        if role == Role::Server {
            assert!(!other.validation.is_validated());
            assert!(matches!(super::take_validation_frames(&other).as_slice(), [Frame::PathChallenge(_)]));
        }
        other.enable();
        paths.progress.on_handshake_done(&paths);
        assert!(other.is_active(), "duplicate confirmation must preserve later path management");
        paths.retire_all();
    }
}

#[tokio::test(start_paused = true)]
async fn deactivation_returns_unsubmitted_responses_to_the_same_path_and_streams_to_the_next() {
    use futures::FutureExt;
    use qbase::frame::GuaranteedFrame;
    use tokio::io::AsyncWriteExt;

    let (socket, local) = local_socket();
    let peer = UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap();
    let (paths, data) = super::send::data_spaces(Role::Server, Duration::ZERO);
    let old = registered(&paths, Pathway::new(local, EndpointAddr::direct(peer.address())));
    paths.progress.on_path_selected(&paths, &old);
    super::install_data(&paths, &data);
    super::confirm_handshake(&paths);
    issue_cid(&paths, 1);
    let next = registered(&paths, pathway(30004));
    next.validation.grant().unwrap();
    let (_, mut writer) = data.spaces.data.streams.open_uni().await.unwrap().unwrap();
    writer.write_all(b"stream").await.unwrap();
    old.validation.recv_frame(PathChallengeFrame::from_slice(&[7; 8])).unwrap();
    let mut batch = [Datagram::default()];
    let mut frames = Vec::new();
    let has_stream = |pn| data.spaces.data.sent_journal.lock_guard().frames(pn).any(|frame| matches!(frame, GuaranteedFrame::Stream(_)));
    old.collect(&mut batch, &mut frames).await.unwrap();
    let mixed = batch[0].packets[0];
    assert_eq!(mixed.content, PacketContent::PathValidate);
    assert!(has_stream(mixed.pn));
    next.enable();
    old.disable();
    old.send(&mut batch, &paths.idle_timer()).await.unwrap();
    assert!(!batch[0].packets.is_empty(), "mixed datagram was submitted");
    old.refresh(&mut batch, &mut frames);

    old.collect(&mut batch, &mut frames).now_or_never().expect("PATH_RESPONSE was lost").unwrap();
    let response = batch[0].packets[0];
    assert_eq!(response.content, PacketContent::PathValidate);
    assert!(!has_stream(response.pn));
    old.send(&mut batch, &paths.idle_timer()).await.unwrap();
    assert!(batch[0].packets.is_empty(), "standby failed to submit PATH_RESPONSE");
    old.refresh(&mut batch, &mut frames);
    assert!(super::take_validation_frames(&old).is_empty());
    next.collect(&mut batch, &mut frames).now_or_never().unwrap().unwrap();
    assert!(has_stream(batch[0].packets[0].pn));
    next.refresh(&mut batch, &mut frames);
    paths.retire_all();
    QuicProtocol::global().unregister(local, &socket);
}

#[tokio::test(start_paused = true)]
async fn partial_submission_removes_only_the_responses_in_the_submitted_prefix() {
    use qbase::frame::PathResponseFrame;

    let (socket, local) = local_socket();
    let peer = UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap();
    let (paths, data) = super::send::data_spaces(Role::Server, Duration::ZERO);
    let path = registered(&paths, Pathway::new(local, EndpointAddr::direct(peer.address())));
    paths.progress.on_path_selected(&paths, &path);
    super::install_data(&paths, &data);
    super::confirm_handshake(&paths);
    path.disable();
    let challenge = |i| PathChallengeFrame::from_slice(&[i; 8]);
    for i in 0..140 {
        path.validation.recv_frame(challenge(i)).unwrap();
    }
    let mut batch = [Datagram::default(), Datagram::default()];
    let mut frames = Vec::new();
    let (count, _) = path.collect(&mut batch, &mut frames).await.unwrap();
    assert_eq!(count, 2);
    let submitted = batch[0].packets[0].nframes as u8;
    path.send(&mut batch[..1], &paths.idle_timer()).await.unwrap();
    path.validation.recv_frame(challenge(140)).unwrap();
    path.refresh(&mut batch, &mut frames);
    let expected: Vec<_> = (submitted..=140).map(|i| Frame::PathResponse(PathResponseFrame::from(challenge(i)))).collect();
    assert_eq!(super::take_validation_frames(&path), expected);
    paths.retire_all();
    QuicProtocol::global().unregister(local, &socket);
}

#[tokio::test(start_paused = true)]
async fn standby_answers_a_challenge_without_taking_shared_data() {
    use futures::FutureExt;
    use tokio::io::AsyncWriteExt;

    let (paths, data) = super::send::data_spaces(Role::Server, Duration::ZERO);
    let selected = registered(&paths, pathway(30002));
    paths.progress.on_path_selected(&paths, &selected);
    super::install_data(&paths, &data);
    super::confirm_handshake(&paths);
    issue_cid(&paths, 1);
    let standby = registered(&paths, pathway(30003));
    standby.disable();
    standby.validation.on_received(400);
    standby.validation.recv_frame(PathChallengeFrame::from_slice(&[7; 8])).unwrap();
    data.spaces.data.crypto.writer().write_all(b"queued").await.unwrap();
    let (_, mut writer) = data.spaces.data.streams.open_uni().await.unwrap().unwrap();
    writer.write_all(b"stream").await.unwrap();

    let mut datagrams = [Datagram::default()];
    let mut frames = Vec::new();
    let collected = standby.collect(&mut datagrams, &mut frames).now_or_never();
    assert!(matches!(collected, Some(Ok((1, _)))));
    let meta = super::send::datagram_metadata(&datagrams[0], Epoch::Data).unwrap();
    assert_eq!(meta.content, PacketContent::PathValidate);
    assert!(data.spaces.data.sent_journal.lock_guard().frames(meta.pn).next().is_none());
    assert_eq!(data.spaces.data.streams.fresh_bytes(), 6);
    assert!(super::take_validation_frames(&standby).is_empty());
    standby.refresh(&mut datagrams, &mut frames);
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn existing_and_new_paths_observe_shared_handshake_progress_on_tick() {
    use qcongestion::Transport as _;

    let paths = paths(Role::Client);
    let first = paths.add_path(pathway(30002));
    first.cc.on_pkt_rcvd_at(Epoch::Initial, 0, PacketContent::EffectivePayload, tokio::time::Instant::now());
    first.cc.on_pkt_rcvd_at(Epoch::Handshake, 0, PacketContent::EffectivePayload, tokio::time::Instant::now());
    assert!(first.cc.need_ack(Epoch::Initial).is_some());
    assert!(first.cc.need_ack(Epoch::Handshake).is_some());

    paths.progress.on_handshake_sent();
    first.cc.do_tick().unwrap();
    assert!(first.cc.need_ack(Epoch::Initial).is_none());
    assert!(first.cc.need_ack(Epoch::Handshake).is_some());
    let second = paths.add_path(pathway(30003));
    second.cc.do_tick().unwrap();
    second.cc.on_pkt_rcvd_at(Epoch::Initial, 0, PacketContent::EffectivePayload, tokio::time::Instant::now());
    second.cc.on_pkt_rcvd_at(Epoch::Handshake, 0, PacketContent::EffectivePayload, tokio::time::Instant::now());
    assert!(second.cc.need_ack(Epoch::Initial).is_none());
    assert!(second.cc.need_ack(Epoch::Handshake).is_some());

    paths.progress.facts().on_handshake_done();
    for path in [&first, &second] {
        path.cc.do_tick().unwrap();
        assert!(path.cc.need_ack(Epoch::Initial).is_none());
        assert!(path.cc.need_ack(Epoch::Handshake).is_none());
    }
    let third = paths.add_path(pathway(30004));
    third.cc.do_tick().unwrap();
    for epoch in [Epoch::Initial, Epoch::Handshake] {
        third.cc.on_pkt_rcvd_at(epoch, 0, PacketContent::EffectivePayload, tokio::time::Instant::now());
        assert!(third.cc.need_ack(epoch).is_none());
    }
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn clean_stops_idle_expiry_and_releases_paths_spaces_and_recovery() {
    use qcongestion::Transport as _;
    use tokio::time::Instant;

    let paths = paths_with_timeouts(Role::Server, Duration::from_secs(5), Duration::ZERO);
    let initial = crate::common::initial_space(&paths.spaces);
    let first = paths.add_path(pathway(30002));
    let second = paths.add_path(pathway(30003));
    let response = first.validation.respond();
    for path in [&first, &second] {
        for epoch in [Epoch::Initial, Epoch::Handshake] {
            path.cc.on_pkt_sent(epoch, 0, PacketContent::EffectivePayload, 1200, true, None);
        }
    }
    paths.clean();
    paths.clean();

    assert!(paths.entries.lock().unwrap().is_empty());
    assert!(crate::common::space_epochs(&paths.spaces).is_empty());
    assert!(paths.resenders.read_guard().is_empty());
    assert!(initial.keys.get().is_err());
    assert!(paths.idle_timer().timeout().await.is_err());
    assert!(response.await.is_err());
    tokio::time::advance(Duration::from_secs(10)).await;
    for path in [&first, &second] {
        assert!(paths.validations.get(&path.pathway).is_none());
        assert!(path.validation.credit().is_err());
        assert!(matches!(super::borrow(path), std::task::Poll::Ready(None)));
        assert!(path.heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).is_err());
        path.cc.do_tick().unwrap();
        assert_eq!(path.cc.need_probe(Epoch::Initial), 0);
        assert_eq!(path.cc.need_probe(Epoch::Handshake), 0);
    }
    paths.terminator.terminate();
    crate::common::wait_for_sender_exit(&first).await;
    crate::common::wait_for_sender_exit(&second).await;
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_notifies_close_without_a_path_or_tick_task() {
    let paths = paths_with_timeouts(Role::Server, Duration::from_secs(5), Duration::ZERO);
    let start = tokio::time::Instant::now();
    paths.idle_timer().on_rcvd_at(start).unwrap().unwrap();
    let reason = paths.terminator.clone().await;
    assert!(matches!(reason, crate::Error::Quic(error)
        if error.kind() == ErrorKind::None && error.reason() == "connection idle timeout"));
    assert_eq!(tokio::time::Instant::now() - start, Duration::from_secs(8));
}

#[tokio::test(start_paused = true)]
async fn cancelled_idle_timer_does_not_request_close() {
    let paths = paths_with_timeouts(Role::Server, Duration::from_secs(5), Duration::ZERO);
    let notification = crate::common::observe_close(&paths.terminator.clone());
    let idle = paths.idle_timer();
    idle.on_rcvd_at(tokio::time::Instant::now()).unwrap().unwrap();
    tokio::task::yield_now().await;
    idle.cancel();
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert!(notification.notified().is_none());
}

#[tokio::test]
async fn client_paths_are_exempt_without_local_challenges() {
    let (paths, mature) = super::send::data_spaces(Role::Client, Duration::ZERO);
    let first = paths.add_path(pathway(30002));
    let second = paths.add_path(pathway(30003));
    let incoming = paths.get_or_create_path(&pathway(30004));
    for path in [&first, &second, &incoming] {
        assert!(path.validation.is_validated());
        assert_eq!(crate::common::path_credit(path), None);
        assert_eq!(super::selection(&paths, path), u8::MAX);
    }
    paths.progress.on_path_selected(&paths, &first);
    assert_eq!(super::selection(&paths, &first), 1);
    assert_eq!(super::selection(&paths, &second), 0);
    assert_eq!(super::selection(&paths, &incoming), 0);
    assert!(second.validation.is_validated());
    super::install_data(&paths, &mature);
    assert!(paths.add_path(pathway(30005)).validation.is_validated());
    assert!(matches!(super::borrow(&first), std::task::Poll::Ready(Some(cid)) if cid == mature.peer_cid()));
    assert!(super::borrow(&second).is_pending());
    super::confirm_handshake(&paths);
    let added = paths.add_path(pathway(30006));
    assert!(Arc::ptr_eq(&added, &paths.add_path(added.pathway)));
    paths.start_validation(&added);
    tokio::task::yield_now().await;
    let current: Vec<_> = paths.entries.lock().unwrap().values().cloned().collect();
    for path in current {
        assert_eq!(super::selection(&paths, &path), 2);
        assert!(path.validation.is_validated());
        assert_eq!(crate::common::path_credit(&path), None);
        assert!(super::take_validation_frames(&path).is_empty());
        assert!(paths.validations.get(&path.pathway).unwrap().is_validated());
    }
    paths.validations.recv_frame((added.pathway, PathChallengeFrame::from_slice(&[7; 8]))).unwrap();
    assert!(matches!(super::take_validation_frames(&added).as_slice(), [Frame::PathResponse(_)]));
    paths.del_path(&first);
    assert!(paths.add_path(pathway(30008)).validation.is_validated());
    paths.retire_all();
}

#[tokio::test]
async fn selecting_a_live_handshake_path_stops_crypto_replay() {
    for role in [Role::Client, Role::Server] {
        let facts = crate::common::handshake_facts(role, true);
        let paths = crate::common::initial_paths_with_timeouts(
            role,
            qbase::cid::ConnectionId::from_slice(b"localcid"),
            qbase::cid::ConnectionId::from_slice(b"original"),
            crate::common::initial_keys(role == Role::Server),
            Duration::ZERO,
            Duration::ZERO,
            facts.clone(),
        );
        let stale = paths.add_path(pathway(30002));
        paths.del_path(&stale);
        let selected = paths.add_path(pathway(30002));
        paths.progress.on_path_selected(&paths, &stale);
        assert!(facts.is_mp_replaying());
        paths.progress.on_path_selected(&paths, &selected);
        assert!(!facts.is_mp_replaying());
        paths.retire_all();
    }
}

#[tokio::test]
async fn removed_undecided_path_cannot_override_selection() {
    let paths = paths(Role::Client);
    let stale = paths.add_path(pathway(30002));
    let selected = paths.add_path(pathway(30003));
    paths.del_path(&stale);
    paths.progress.on_path_selected(&paths, &selected);
    paths.progress.on_path_selected(&paths, &stale);
    assert_eq!(super::selection(&paths, &selected), 1);
    paths.retire_all();
}

#[tokio::test]
async fn reserved_initial_cell_is_bound_only_after_path_selection() {
    let (paths, mature) = super::send::data_spaces(Role::Server, Duration::ZERO);
    let first = paths.add_path(pathway(30002));
    let second = paths.add_path(pathway(30003));
    super::install_data(&paths, &mature);
    assert!(matches!(super::borrow(&first), std::task::Poll::Ready(Some(cid)) if cid == mature.peer_cid()));
    assert!(matches!(super::borrow(&second), std::task::Poll::Ready(Some(cid)) if cid == mature.peer_cid()));
    paths.progress.on_path_selected(&paths, &second);
    assert!(super::borrow(&first).is_pending());
    assert!(matches!(super::borrow(&second), std::task::Poll::Ready(Some(cid)) if cid == mature.peer_cid()));
    paths.retire_all();
}

#[tokio::test]
async fn removing_selected_path_does_not_allow_suspended_paths_to_reselect() {
    let paths = paths(Role::Client);
    let first = paths.add_path(pathway(30002));
    let second = paths.add_path(pathway(30003));
    paths.progress.on_path_selected(&paths, &first);
    paths.del_path(&first);
    let added = paths.add_path(pathway(30004));
    assert_eq!(super::selection(&paths, &added), 0);
    paths.progress.on_path_selected(&paths, &second);
    paths.progress.on_path_selected(&paths, &added);
    let remaining: Vec<_> = paths.entries.lock().unwrap().values().cloned().collect();
    assert!(paths.progress.facts().is_handshake_done() || remaining.iter().all(|path| !path.dcid.is_allocated()));
    paths.retire_all();
}

#[tokio::test]
async fn server_paths_start_guarded_and_responses_are_dispatched_by_pathway() {
    let paths = paths(Role::Server);
    let first = paths.add_path(pathway(30002));
    let second = paths.add_path(pathway(30003));
    assert_eq!(crate::common::path_credit(&first), Some(0));
    paths.start_validation(&first);
    confirm_validation(&paths);
    paths.start_validation(&first);
    tokio::task::yield_now().await;
    let [Frame::PathChallenge(challenge)] = super::take_validation_frames(&first)[..] else {
        panic!("expected one challenge");
    };
    paths.validations.recv_frame((second.pathway, qbase::frame::PathResponseFrame::from(challenge))).unwrap();
    assert!(!second.validation.is_validated());
    paths.validations.recv_frame((first.pathway, qbase::frame::PathResponseFrame::from(challenge))).unwrap();
    tokio::task::yield_now().await;
    assert!(first.validation.is_validated());
    assert_eq!(crate::common::path_credit(&first), None);
    assert_eq!(crate::common::path_credit(&second), Some(0));
    assert!(paths.validations.get(&first.pathway).unwrap().is_validated());
    paths.retire_all();
}

#[tokio::test]
async fn first_mismatched_response_fails_even_if_a_matching_response_follows() {
    let paths = paths(Role::Server);
    let path = paths.add_path(pathway(30002));
    confirm_validation(&paths);
    paths.start_validation(&path);
    tokio::task::yield_now().await;
    let [Frame::PathChallenge(challenge)] = super::take_validation_frames(&path)[..] else {
        panic!("expected one challenge");
    };
    let mut mismatched = *challenge;
    mismatched[0] ^= 1;
    let mismatch = qbase::frame::PathResponseFrame::from(PathChallengeFrame::from_slice(&mismatched));
    paths.validations.recv_frame((path.pathway, mismatch)).unwrap();
    paths.validations.recv_frame((path.pathway, qbase::frame::PathResponseFrame::from(challenge))).unwrap();
    tokio::task::yield_now().await;
    assert!(path.validation.is_cancelled());
    assert!(!path.validation.is_validated());
    assert!(!paths.entries.lock().unwrap().contains_key(&path.pathway));
    assert!(paths.validations.get(&path.pathway).is_none());
    assert!(matches!(paths.terminator.clone().await, crate::Error::Quic(error) if error.kind() == ErrorKind::NoViablePath));
}

#[tokio::test(start_paused = true)]
async fn failed_validation_removes_its_path_and_stops_its_sender_without_closing_other_paths() {
    let paths = paths(Role::Server);
    let live = paths.add_path(pathway(30002));
    live.validation.grant().unwrap();
    let failed = paths.add_path(pathway(30003));
    confirm_validation(&paths);
    let close = crate::common::observe_close(&paths.terminator);
    paths.start_validation(&failed);
    tokio::task::yield_now().await;
    let [Frame::PathChallenge(challenge)] = super::take_validation_frames(&failed)[..] else {
        panic!("expected one challenge");
    };
    let mut mismatched = *challenge;
    mismatched[0] ^= 1;
    paths
        .validations
        .recv_frame((failed.pathway, qbase::frame::PathResponseFrame::from(PathChallengeFrame::from_slice(&mismatched))))
        .unwrap();

    crate::common::wait_for_sender_exit(&failed).await;
    assert!(!paths.entries.lock().unwrap().contains_key(&failed.pathway));
    assert!(paths.validations.get(&failed.pathway).is_none());
    assert!(Arc::ptr_eq(&paths.entries.lock().unwrap().get(&live.pathway).cloned().unwrap(), &live));
    assert!(close.notified().is_none());
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn failed_validation_stops_the_last_sender_before_connection_termination() {
    use futures::FutureExt;

    let paths = paths(Role::Server);
    let path = paths.add_path(pathway(30002));
    confirm_validation(&paths);
    paths.start_validation(&path);
    tokio::task::yield_now().await;
    let [Frame::PathChallenge(challenge)] = super::take_validation_frames(&path)[..] else {
        panic!("expected one challenge");
    };
    let mut mismatched = *challenge;
    mismatched[0] ^= 1;
    paths
        .validations
        .recv_frame((path.pathway, qbase::frame::PathResponseFrame::from(PathChallengeFrame::from_slice(&mismatched))))
        .unwrap();
    let started = tokio::time::Instant::now();
    crate::common::wait_for_sender_exit(&path).await;
    assert!(tokio::time::Instant::now() - started < path.cc.pto_base(Epoch::Data));
    assert!(paths.entries.lock().unwrap().is_empty());
    assert!(paths.validations.get(&path.pathway).is_none());
    assert!(paths.terminator.clone().now_or_never().is_none());
    assert_eq!(paths.terminator.clone().await.kind(), ErrorKind::NoViablePath);
}

#[tokio::test(start_paused = true)]
async fn validation_retransmits_the_same_challenge_three_times_and_retirement_cancels_waiting() {
    let paths = paths(Role::Server);
    let path = paths.add_path(pathway(30002));
    confirm_validation(&paths);
    paths.start_validation(&path);
    tokio::task::yield_now().await;
    let mut expected = None;
    for _ in 0..4 {
        let [Frame::PathChallenge(challenge)] = super::take_validation_frames(&path)[..] else {
            panic!("expected a retransmitted challenge");
        };
        assert_eq!(*expected.get_or_insert(challenge), challenge);
        assert!(Arc::ptr_eq(&path, &paths.get_or_create_path(&path.pathway)));
        tokio::task::yield_now().await;
        assert!(super::take_validation_frames(&path).is_empty());
        tokio::time::advance(path.cc.pto_base(Epoch::Data) * 3).await;
        tokio::task::yield_now().await;
    }
    assert!(path.validation.is_cancelled());
    assert!(!paths.entries.lock().unwrap().contains_key(&path.pathway));
    assert!(paths.validations.get(&path.pathway).is_none());
    assert!(matches!(paths.terminator.clone().await, crate::Error::Quic(error) if error.kind() == ErrorKind::NoViablePath));

    let paths = self::paths(Role::Server);
    let replacement = paths.add_path(pathway(30002));
    confirm_validation(&paths);
    paths.start_validation(&replacement);
    tokio::task::yield_now().await;
    let response = replacement.validation.respond();
    paths.del_path(&replacement);
    assert!(response.await.is_err());
    tokio::task::yield_now().await;
    assert!(paths.validations.get(&replacement.pathway).is_none());
}

#[tokio::test]
async fn revalidation_starts_a_new_task_on_the_registered_validation() {
    let paths = paths(Role::Server);
    let path = paths.add_path(pathway(30002));
    confirm_validation(&paths);
    for round in 0..2 {
        if round == 1 {
            let previous = path.validation.respond();
            crate::common::revalidate(&path);
            assert_eq!(previous.await.unwrap(), None);
            assert_eq!(crate::common::path_credit(&path), Some(0));
            assert!(!paths.validations.get(&path.pathway).unwrap().is_validated());
        }
        paths.start_validation(&path);
        tokio::task::yield_now().await;
        let [Frame::PathChallenge(challenge)] = super::take_validation_frames(&path)[..] else {
            panic!("expected this round's challenge");
        };
        paths.validations.recv_frame((path.pathway, qbase::frame::PathResponseFrame::from(challenge))).unwrap();
        tokio::task::yield_now().await;
        assert!(path.validation.is_validated());
        assert!(paths.validations.get(&path.pathway).unwrap().is_validated());
    }
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn old_validation_and_sending_tasks_cannot_remove_a_replacement_at_the_same_pathway() {
    let paths = paths(Role::Server);
    let previous = paths.add_path(pathway(30002));
    confirm_validation(&paths);
    paths.start_validation(&previous);
    tokio::task::yield_now().await;
    paths.del_path(&previous);
    let replacement = paths.add_path(previous.pathway);
    assert!(!paths.del_path(&previous), "an old task must not delete its replacement");
    crate::common::wait_for_sender_exit(&previous).await;
    assert!(Arc::ptr_eq(&paths.entries.lock().unwrap().get(&replacement.pathway).cloned().unwrap(), &replacement));
    assert!(paths.validations.get(&replacement.pathway).is_some());
    let [Frame::PathChallenge(challenge)] = super::take_validation_frames(&replacement)[..] else {
        panic!("expected the replacement's challenge");
    };
    paths.validations.recv_frame((replacement.pathway, qbase::frame::PathResponseFrame::from(challenge))).unwrap();
    tokio::task::yield_now().await;
    assert!(replacement.validation.is_validated());
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn disabled_negotiated_timeout_remains_cancellable_after_activity() {
    let paths = paths(Role::Server);
    paths.idle_timer().set_peer_timeout(Duration::MAX);
    assert_eq!(paths.idle_timer().heartbeat_config().0, Duration::ZERO);
    paths.idle_timer().on_rcvd_at(tokio::time::Instant::now()).unwrap().unwrap();
    let waiting = paths.idle_timer().timeout();
    tokio::pin!(waiting);
    assert!(futures::poll!(&mut waiting).is_pending());
    paths.idle_timer().cancel();
    assert!(tokio::time::timeout(Duration::from_millis(200), waiting).await.unwrap().is_err());
}

// Validation tests do not run TLS or a real handshake sender. Finish a separate
// handshake path so the tested paths remain unvalidated and wait for extra CIDs.
fn confirm_validation(paths: &Arc<Paths>) {
    let selected = crate::common::registered_path(
        paths,
        qtransport::path::Path::new(
            paths.cid_registry.remote.apply_dcid(),
            pathway(39999),
            paths.progress.facts(),
            paths.mpbuf_states.clone(),
            paths.spaces.clone(),
            paths.resenders.clone(),
            qbase::time::heartbeat::ArcHeartbeat::new(),
            paths.terminator.clone(),
            paths.progress.clone(),
        ),
    );
    paths.progress.on_path_selected(paths, &selected);
    paths.progress.facts().on_handshake_done();
    paths.progress.on_initial_received(crate::common::cid_value(&paths.cid_registry.remote.apply_dcid()));
    paths.cid_registry.remote.upgrade();
    for path in paths.entries.lock().unwrap().values() {
        path.dcid.upgrade();
    }
    paths.del_path(&selected);
}

#[tokio::test(start_paused = true)]
async fn last_paths_owner_retires_shared_resources_and_clears_retained_local_cids() {
    let paths = paths(Role::Server);
    let retained = paths.clone();
    let spaces = paths.spaces.clone();
    let resenders = paths.resenders.clone();
    let local_cids = paths.cid_registry.local.clone();
    let initial = crate::common::initial_space(&paths.spaces);
    let puncher = paths.puncher.clone();
    let idle = paths.idle_timer();
    paths.terminator.terminate();
    drop(paths);
    assert!(initial.keys.get().is_ok(), "a remaining owner postpones Drop");
    assert!(local_cids.initial_scid().is_some());
    drop(retained);
    assert!(spaces.get(Epoch::Initial).is_none());
    assert!(resenders.read_guard().is_empty());
    assert!(initial.keys.get().is_err());
    assert!(local_cids.initial_scid().is_none());
    assert!(idle.timeout().await.is_err());
    drop(puncher);
}
