use std::{sync::Arc, time::Duration};

use bytes::BytesMut;
use futures::FutureExt;
use qbase::{
    Epoch,
    cid::ConnectionId,
    error::{ErrorKind, QuicError},
    frame::{Frame, FrameReader},
    net::{addr::EndpointAddr, route::Pathway},
    packet::{DataHeader, Packet as ParsedPacket, PacketContent, PacketReader, long},
    role::Role,
};
use qcongestion::Transport as _;
use qtransport::packet::CipherPacket;
use tokio::io::AsyncWriteExt;

use crate::common::{self, initial_keys as keys, opening::PacketOpen as _};

#[tokio::test(start_paused = true)]
async fn idle_sending_loop_waits_for_sources_and_exits_when_retired() {
    let paths = crate::common::initial_paths(
        Role::Client,
        ConnectionId::from_slice(b"clientid"),
        ConnectionId::from_slice(b"original"),
        keys(false),
    );
    let pathway =
        Pathway::new(EndpointAddr::direct("127.0.0.1:30001".parse().unwrap()), EndpointAddr::direct("127.0.0.1:30002".parse().unwrap()));
    let path = paths.add_path(pathway);
    let watchdog = std::thread::spawn({
        let path = path.clone();
        move || {
            std::thread::sleep(Duration::from_millis(50));
            path.close();
        }
    });
    tokio::task::yield_now().await;
    assert!(paths.entries.lock().unwrap().contains_key(&path.pathway));
    watchdog.join().unwrap();
    common::wait_for_sender_exit(&path).await;
    assert!(paths.entries.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn failed_submission_stops_the_sender_before_connection_termination() {
    let paths = crate::common::initial_paths(
        Role::Client,
        ConnectionId::from_slice(b"clientid"),
        ConnectionId::from_slice(b"original"),
        keys(false),
    );
    let space = crate::common::initial_space(&paths.spaces);
    space.crypto.writer().write_all(b"hello").await.unwrap();
    // No registered socket: collect succeeds, but submitting the batch fails.
    let path = paths.add_path(Pathway::new(
        EndpointAddr::direct("127.0.0.1:0".parse().unwrap()),
        EndpointAddr::direct("127.0.0.1:35002".parse().unwrap()),
    ));
    paths.progress.on_initial_received(crate::common::cid_value(&paths.cid_registry.remote.apply_dcid()));
    paths.progress.on_path_selected(&paths, &path);
    let started = tokio::time::Instant::now();
    common::wait_for_sender_exit(&path).await;
    assert!(tokio::time::Instant::now() - started < path.cc.pto_base(Epoch::Data));
    assert!(paths.entries.lock().unwrap().is_empty());
    assert!(path.validation.is_cancelled());

    assert!(space.crypto.writer().write_all(b"after close").await.is_err());
    assert!(paths.terminator.clone().now_or_never().is_none(), "sender exit must not wait for the connection timer");
    let error = paths.terminator.clone().await;
    assert_eq!(error.kind(), ErrorKind::NoViablePath);
}

#[tokio::test(start_paused = true)]
async fn closing_a_credit_blocked_path_stops_its_detached_sender_before_termination() {
    let paths = crate::common::initial_paths(
        Role::Server,
        ConnectionId::from_slice(b"serverid"),
        ConnectionId::from_slice(b"original"),
        keys(true),
    );
    let path = paths.add_path(Pathway::new(
        EndpointAddr::direct("127.0.0.1:35101".parse().unwrap()),
        EndpointAddr::direct("127.0.0.1:35102".parse().unwrap()),
    ));
    tokio::task::yield_now().await;
    let started = tokio::time::Instant::now();
    path.close();
    common::wait_for_sender_exit(&path).await;
    assert!(tokio::time::Instant::now() - started < path.cc.pto_base(Epoch::Data));
    assert!(paths.entries.lock().unwrap().is_empty());
    assert!(paths.validations.get(&path.pathway).is_none());
    assert!(paths.terminator.clone().now_or_never().is_none());
    assert_eq!(paths.terminator.clone().await.kind(), ErrorKind::NoViablePath);
}

#[tokio::test(start_paused = true)]
async fn server_waits_for_the_first_initial_poll_to_finish_before_collecting() {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        task::Context,
    };

    use qbase::token::{ArcTokenRegistry, handy::NoopTokenRegistry};
    use qtransport::{packet::channel, path::Datagram, space::InitialSpace};

    struct WakeFlag(AtomicBool);
    impl futures::task::ArcWake for WakeFlag {
        fn wake_by_ref(flag: &Arc<Self>) {
            flag.0.store(true, Ordering::Relaxed);
        }
    }

    let (paths, _) = common::paths(Role::Server);
    let initial = paths.spaces.get_as::<InitialSpace>(Epoch::Initial).unwrap();
    let (_inbox, packets) = channel::new();
    let token = ArcTokenRegistry::with_provider(Arc::new(NoopTokenRegistry));
    let growing = qconnection::server_growing(initial.clone(), packets, paths.clone(), token);
    tokio::pin!(growing);
    // An empty poll must not release the first send.
    assert!(growing.as_mut().now_or_never().is_none());

    // Run the sender between recv registering the ACK and grow polling TLS.
    let path = paths.add_path(common::path_fixtures::pathway(35103));
    path.validation.on_received(1200);
    paths.progress.on_initial_received(common::cid_value(&path.dcid));
    initial.rcvd_journal.on_rcvd_pn(0, true, Duration::from_secs(1));
    path.cc.on_pkt_rcvd_at(Epoch::Initial, 0, PacketContent::EffectivePayload, tokio::time::Instant::now());
    path.wake_sender();
    let mut datagrams = [Datagram::default()];
    let mut frames = Vec::new();
    {
        let woke = Arc::new(WakeFlag(AtomicBool::new(false)));
        let waker = futures::task::waker(woke.clone());
        let mut collect = std::pin::pin!(path.collect(&mut datagrams, &mut frames));
        assert!(collect.as_mut().poll(&mut Context::from_waker(&waker)).is_pending(), "sender collected the ACK before TLS was polled");
        assert!(!woke.0.load(Ordering::Relaxed));

        // An incomplete ClientHello must not hold the ACK past this poll.
        assert!(growing.as_mut().now_or_never().is_none());
        assert!(woke.0.load(Ordering::Relaxed));
        assert!(matches!(collect.now_or_never(), Some(Ok((1, _)))));
    }
    path.refresh(&mut datagrams, &mut frames);
    path.close();
    common::wait_for_sender_exit(&path).await;
}

#[tokio::test(start_paused = true)]
async fn only_an_ack_eliciting_send_starts_the_connection_idle_timer() {
    use qbase::net::route::{Line, Link};
    use qprotocol::{QuicProtocol, UdpSocket};
    use tokio::time::Instant;

    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap());
    let peer = UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap();
    let local = EndpointAddr::direct(socket.address());
    QuicProtocol::global().register(local, &socket).unwrap();
    let paths = crate::common::initial_paths_with_timeouts(
        Role::Server,
        ConnectionId::from_slice(b"server00"),
        ConnectionId::from_slice(b"original"),
        keys(true),
        Duration::from_secs(5),
        Duration::ZERO,
        crate::common::handshake_facts(Role::Server, true),
    );
    let space = crate::common::initial_space(&paths.spaces);
    let path = paths.add_path(Pathway::new(local, EndpointAddr::direct(peer.address())));
    path.validation.grant().unwrap();
    paths.progress.on_initial_received(crate::common::cid_value(&paths.cid_registry.remote.apply_dcid()));
    paths.progress.on_path_selected(&paths, &path);
    space.rcvd_journal.on_rcvd_pn(0, true, Duration::from_secs(1));
    path.cc.on_pkt_rcvd_at(Epoch::Initial, 0, PacketContent::EffectivePayload, Instant::now());
    let mut buffers = [BytesMut::zeroed(1500)];
    let mut lines = [Line::new(Link::new(local.addr(), peer.address()), 64, None, 1500)];
    tokio::time::timeout(Duration::from_secs(1), peer.receive(&mut buffers, &mut lines)).await.unwrap().unwrap();
    buffers[0].truncate(lines[0].seg_size as usize);
    let ParsedPacket::Data(packet) = PacketReader::new(buffers[0].clone(), 8).next().unwrap().unwrap() else {
        panic!()
    };
    let DataHeader::Long(long::DataHeader::Initial(header)) = packet.header else {
        panic!()
    };
    let opened = CipherPacket::new(header, packet.bytes, packet.offset, 0).open_long(&keys(false).opening, |_| Ok(0)).unwrap().unwrap();
    use qbase::packet::GetType;
    assert!(
        FrameReader::new(opened.body(), opened.get_type(), 3).all(|frame| matches!(frame.unwrap().0, Frame::Ack(_) | Frame::Padding(_)))
    );
    assert!(tokio::time::timeout(Duration::from_secs(6), paths.idle_timer().timeout()).await.is_err());

    let start = Instant::now();
    space.crypto.writer().write_all(b"hello").await.unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(9), paths.terminator.clone()).await.unwrap();
    assert!(matches!(reason, qconnection::Error::Quic(error) if error.reason() == "connection idle timeout"));
    assert!(Instant::now() >= start + Duration::from_secs(5));
    assert!(!common::take_heartbeat(&path));
    path.close();
    common::wait_for_sender_exit(&path).await;
    QuicProtocol::global().unregister(local, &socket);
}

#[tokio::test(start_paused = true)]
async fn credit_blocked_sender_keeps_path_until_termination() {
    let paths = crate::common::initial_paths(
        Role::Server,
        ConnectionId::from_slice(b"localcid"),
        ConnectionId::from_slice(b"original"),
        keys(true),
    );
    let terminator = paths.terminator.clone();
    let path = paths.add_path(Pathway::new(
        EndpointAddr::direct("127.0.0.1:49001".parse().unwrap()),
        EndpointAddr::direct("127.0.0.1:49002".parse().unwrap()),
    ));
    tokio::task::yield_now().await;
    let pto = path.cc.pto_base(Epoch::Data);
    terminator
        .close(qconnection::CloseReason::Internal(QuicError::with_default_fty(ErrorKind::Internal, "closed while credit blocked")), pto);
    tokio::task::yield_now().await;
    assert!(paths.entries.lock().unwrap().contains_key(&path.pathway));
    assert!(!path.validation.is_cancelled());
    tokio::time::advance(3 * pto).await;
    terminator.await;
    tokio::task::yield_now().await;
    assert!(!paths.entries.lock().unwrap().contains_key(&path.pathway));
    assert!(path.validation.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn closed_source_does_not_stop_sending_close_responses_before_termination() {
    use qbase::{
        error::AppError,
        net::route::{Line, Link},
        packet::GetType,
    };
    use qprotocol::{QuicProtocol, UdpSocket};

    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap());
    let peer = UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap();
    let local = EndpointAddr::direct(socket.address());
    QuicProtocol::global().register(local, &socket).unwrap();
    let paths = crate::common::initial_paths(
        Role::Client,
        ConnectionId::from_slice(b"clientid"),
        ConnectionId::from_slice(b"original"),
        keys(false),
    );
    let path = paths.add_path(Pathway::new(local, EndpointAddr::direct(peer.address())));
    paths.progress.on_initial_received(crate::common::cid_value(&paths.cid_registry.remote.apply_dcid()));
    paths.progress.on_path_selected(&paths, &path);
    let terminator = paths.terminator.clone();
    let error: qconnection::Error = AppError::new(42u32.into(), "closed").into();
    // Component failure is observable to its writer, not a fresh send-task error.
    crate::common::initial_space(&paths.spaces).crypto.on_error(&error);
    tokio::task::yield_now().await;
    assert!(paths.entries.lock().unwrap().contains_key(&path.pathway));
    assert!(crate::common::observe_close(&terminator).notified().is_none());
    let pto = Duration::from_secs(10);
    terminator.close(error.clone().into(), pto);
    for retransmit in [false, true] {
        if retransmit {
            for _ in 0..5 {
                terminator.on_rcvd_packet(tokio::time::Instant::now());
            }
        }
        let mut bytes = [BytesMut::zeroed(1500)];
        let mut lines = [Line::new(Link::new(local.addr(), peer.address()), 64, None, 1500)];
        tokio::time::timeout(Duration::from_secs(1), peer.receive(&mut bytes, &mut lines)).await.unwrap().unwrap();
        bytes[0].truncate(lines[0].seg_size as usize);
        let ParsedPacket::Data(packet) = PacketReader::new(bytes[0].clone(), 8).next().unwrap().unwrap() else {
            panic!()
        };
        let DataHeader::Long(long::DataHeader::Initial(header)) = packet.header else {
            panic!()
        };
        let opened = CipherPacket::new(header, packet.bytes, packet.offset, 0)
            .open_long(&keys(true).opening, |pn| Ok(pn.decode(0)))
            .unwrap()
            .unwrap();
        let decoded = FrameReader::new(opened.body(), opened.get_type(), 3).collect::<Result<Vec<_>, _>>().unwrap();
        assert!(decoded.iter().any(|(frame, _)| matches!(frame, Frame::Close(_))));
        assert!(decoded.iter().all(|(frame, _)| matches!(frame, Frame::Close(_) | Frame::Padding(_))));
        assert!(paths.entries.lock().unwrap().contains_key(&path.pathway));
    }
    tokio::time::advance(3 * pto).await;
    common::wait_for_sender_exit(&path).await;
    assert_eq!(terminator.await, error);
    assert!(paths.entries.lock().unwrap().is_empty());
    QuicProtocol::global().unregister(local, &socket);
}

#[tokio::test(start_paused = true)]
async fn sending_runs_again_when_woken_and_exits_on_path_failure() {
    use qbase::{
        net::route::{Line, Link},
        packet::GetType,
    };
    use qprotocol::{QuicProtocol, UdpSocket};

    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap());
    let peer = UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap();
    let local = EndpointAddr::direct(socket.address());
    QuicProtocol::global().register(local, &socket).unwrap();
    let paths = crate::common::initial_paths_with_timeouts(
        Role::Client,
        ConnectionId::from_slice(b"clientid"),
        ConnectionId::from_slice(b"original"),
        keys(false),
        Duration::ZERO,
        Duration::ZERO,
        crate::common::handshake_facts(Role::Client, false),
    );
    let space = crate::common::initial_space(&paths.spaces);
    let path = paths.add_path(Pathway::new(local, EndpointAddr::direct(peer.address())));
    paths.progress.on_initial_received(crate::common::cid_value(&paths.cid_registry.remote.apply_dcid()));
    paths.progress.on_path_selected(&paths, &path);
    for message in [b"first".as_slice(), b"second".as_slice()] {
        tokio::task::yield_now().await;
        assert!(paths.entries.lock().unwrap().contains_key(&path.pathway));
        space.crypto.writer().write_all(message).await.unwrap();
        let mut bytes = [BytesMut::zeroed(1500)];
        let mut lines = [Line::new(Link::new(local.addr(), peer.address()), 64, None, 1500)];
        tokio::time::timeout(Duration::from_secs(1), peer.receive(&mut bytes, &mut lines)).await.unwrap().unwrap();
        bytes[0].truncate(lines[0].seg_size as usize);
        let ParsedPacket::Data(packet) = PacketReader::new(bytes[0].clone(), 8).next().unwrap().unwrap() else {
            panic!("expected an Initial packet");
        };
        let DataHeader::Long(long::DataHeader::Initial(header)) = packet.header else {
            panic!()
        };
        let opened = CipherPacket::new(header, packet.bytes, packet.offset, 0)
            .open_long(&keys(true).opening, |pn| Ok(pn.decode(0)))
            .unwrap()
            .unwrap();
        assert!(
            FrameReader::new(opened.body(), opened.get_type(), 3)
                .any(|frame| matches!(frame.unwrap().0, Frame::Crypto(_, bytes) if bytes.as_ref() == message))
        );
    }
    path.close();
    common::wait_for_sender_exit(&path).await;
    assert!(paths.entries.lock().unwrap().is_empty());
    QuicProtocol::global().unregister(local, &socket);
}
