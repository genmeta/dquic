use std::{sync::Arc, time::Duration};

use bytes::BytesMut;
use futures::FutureExt;
use qbase::{
    Epoch,
    error::ErrorKind,
    frame::{
        AddAddressFrame, ConnectionCloseFrame, Frame, FrameReader, HandshakeDoneFrame, NewCandidateFrame, PingFrame, PunchDoneFrame,
        PunchHelloFrame, PunchMeNowFrame, RetireCandidateFrame,
    },
    net::{
        NatType,
        addr::EndpointAddr,
        route::{Line, Link, Pathway},
    },
    packet::{DataHeader, OneRttHeader, Packet, PacketContent, PacketNumber, PacketReader},
    param::{ArcParameters, ClientParameters, ServerParameters},
    role::Role,
    time::heartbeat::ArcHeartbeat,
    token::{ArcTokenRegistry, handy::NoopTokenRegistry},
};
use qtransport::{path::Path, punch::ProbeEncoder};
use qtraversal::punch::PunchPacketEncoder;

pub(super) use crate::common::spaces::pair;
use crate::{
    ArcHandshakeDone, Paths, Scopes, common,
    common::{opening::ShortOpen as _, spaces::take_reliable},
    receiving::receive_1rtt_pkt_and_deliver_frames,
};

fn encoder(phase: &super::DataFixture) -> ProbeEncoder {
    let spaces = qtransport::space::ArcSpaces::default();
    spaces.retire(Epoch::Handshake);
    spaces.add(phase.spaces.data.clone());
    ProbeEncoder::new(spaces, phase.paths.cid_registry.remote.apply_dcid())
}

#[tokio::test]
async fn early_probe_encoder_uses_published_data_and_the_updated_peer_cid() {
    use qbase::{cid::ConnectionId, packet::GetDcid};

    let [client, _] = pair();
    let paths = common::initial_paths(
        Role::Client,
        ConnectionId::from_slice(b"client00"),
        ConnectionId::from_slice(b"original"),
        common::initial_keys(false),
    );
    let encoder = ProbeEncoder::new(paths.spaces.clone(), paths.cid_registry.remote.apply_dcid());
    let frame = PunchHelloFrame::new(1, 2, 3);
    assert_eq!(encoder.encode_probe(frame).unwrap_err().kind(), std::io::ErrorKind::NotConnected);
    paths.progress.on_initial_received(client.peer_cid());
    super::install_data(&paths, &client);
    let Packet::Data(packet) = PacketReader::new(encoder.encode_probe(frame).unwrap(), 8).next().unwrap().unwrap() else {
        panic!("expected Data packet");
    };
    assert_eq!(*packet.header.dcid(), client.peer_cid());
    paths.retire_all();
}

fn encode_frame(phase: &super::DataFixture, mut frame: impl for<'b> qbase::packet::Package<&'b mut [u8]>) -> BytesMut {
    encode_frames(phase, [&mut frame])
}

fn encode_frames<const N: usize>(
    phase: &super::DataFixture,
    frames: [&mut dyn for<'b> qbase::packet::Package<&'b mut [u8]>; N],
) -> BytesMut {
    let space = &phase.spaces.data;
    use qtransport::space::{Allocate, Keys};
    let (pn, Keys::Short(key)) = space.pn_and_keys().unwrap() else {
        unreachable!();
    };
    let mut bytes = BytesMut::zeroed(1200);
    let mut recorded = Vec::new();
    let mut sending =
        crate::send::Packet::new(qbase::packet::DataHeader::Short(OneRttHeader::new(Default::default(), phase.peer_cid())), pn, &key);
    assert!(matches!(
        sending.assemble(
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
            &mut std::io::Cursor::new(bytes.as_mut()), 1200, PacketContent::PathValidate, &mut recorded,
            &mut frames.map(|frame| frame as &mut dyn qbase::packet::Package<&mut [u8]>),
        ),
        std::task::Poll::Ready((n, _)) if n > 0
    ));
    bytes.resize(sending.len(), 0);
    sending.seal(&mut bytes);
    bytes
}

fn empty_paths(phase: &super::DataFixture) -> Arc<Paths> {
    // Shared packet spaces must have one Paths owner for their whole lifetime.
    let paths = phase.paths.clone();
    super::install_data(&paths, phase);
    let terminator = paths.terminator.clone();
    terminator.register(Arc::new(phase.spaces.data.crypto.clone()));
    terminator.register(Arc::new(phase.spaces.data.streams.clone()));
    paths
}

async fn receive(phase: &Arc<super::DataFixture>, packets: Vec<BytesMut>, pathway: Pathway, link: Link) {
    let paths = empty_paths(phase);
    // Preinstall a path without a sender so responses stay inspectable in the queue.
    let path = Arc::new(Path::new(
        paths.cid_registry.remote.apply_dcid(),
        pathway,
        paths.progress.facts(),
        paths.mpbuf_states.clone(),
        paths.spaces.clone(),
        paths.resenders.clone(),
        ArcHeartbeat::new(),
        paths.terminator.clone(),
        paths.progress.clone(),
    ));
    paths.entries.lock().unwrap().insert(pathway, path);
    receive_on_paths(phase, &paths, packets, pathway, link, Scopes::ALL).await;
}

async fn receive_on_paths(
    phase: &Arc<super::DataFixture>,
    paths: &Arc<Paths>,
    packets: Vec<BytesMut>,
    pathway: Pathway,
    link: Link,
    scopes: Scopes,
) -> ArcHandshakeDone {
    let (tx, rx) = tokio::sync::mpsc::channel(packets.len());
    for bytes in packets {
        let Packet::Data(packet) = PacketReader::new(bytes, 8).next().unwrap().unwrap() else {
            panic!("expected Data packet");
        };
        let DataHeader::Short(header) = packet.header else {
            panic!("expected 1-RTT packet");
        };
        let credit = packet.bytes.len();
        tx.try_send((qtransport::packet::CipherPacket::new(header, packet.bytes, packet.offset, credit), pathway, link)).unwrap();
    }
    drop(tx);
    let closed = paths.terminator.clone();
    let notification = crate::common::observe_close(&closed);
    let tokens = ArcTokenRegistry::with_sink("localhost".into(), Arc::new(NoopTokenRegistry));
    let role = phase.parameters.role();
    let handshake = ArcHandshakeDone::new(role, phase.spaces.data.reliable_frames.clone());
    receive_1rtt_pkt_and_deliver_frames(
        (rx, phase.parameters.remote::<u64>(qbase::param::ParameterId::AckDelayExponent) as u32, (role == Role::Server).then_some(scopes)),
        phase.spaces.data.clone(),
        paths.clone(),
        tokens,
        handshake.clone(),
    )
    .await;
    assert!(notification.notified().is_none(), "received frames must not close the connection");
    handshake
}

#[tokio::test]
async fn data_reception_delivers_crypto_and_streams_to_the_data_space() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let pair = pair();
    for (sender, receiver) in [(&pair[0], &pair[1]), (&pair[1], &pair[0])] {
        let data = &sender.spaces.data;
        data.crypto.writer().write_all(b"ticket").await.unwrap();
        let (_, mut writer) = data.streams.open_uni().await.unwrap().unwrap();
        writer.write_all(b"stream").await.unwrap();
        let mut crypto = data.crypto.outgoing();
        let mut streams = data.streams.clone();
        let bytes = encode_frames(sender, [&mut crypto, &mut streams]);
        let link = Link::new("127.0.0.1:47001".parse().unwrap(), "127.0.0.1:47002".parse().unwrap());
        receive(receiver, vec![bytes.clone(), bytes], link.into(), link).await;

        let mut body = [0; 6];
        receiver.spaces.data.crypto.reader().read_exact(&mut body).now_or_never().unwrap().unwrap();
        assert_eq!(&body, b"ticket");
        for space in [receiver.spaces.initial.as_ref(), &receiver.spaces.handshake.0] {
            assert!(space.crypto.reader().read(&mut body).now_or_never().is_none());
        }
        let (_, mut reader) = receiver.spaces.data.streams.accept_uni().now_or_never().unwrap().unwrap();
        reader.read_exact(&mut body).now_or_never().unwrap().unwrap();
        assert_eq!(&body, b"stream");
        assert!(reader.read(&mut body).now_or_never().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn closing_data_receiver_processes_peer_close_after_business_frames_and_waits() {
    use qbase::{
        error::{AppError, QuicError},
        frame::{CryptoFrame, Len, MaxDataFrame, StreamFrame},
        sid::{Dir, StreamId},
        varint::VarInt,
    };

    let [sender, receiver] = pair();
    let paths = empty_paths(&receiver);
    let link = Link::new("127.0.0.1:47011".parse().unwrap(), "127.0.0.1:47012".parse().unwrap());
    let pathway = link.into();
    let path = Arc::new(Path::new(
        paths.cid_registry.remote.apply_dcid(),
        pathway,
        paths.progress.facts(),
        paths.mpbuf_states.clone(),
        paths.spaces.clone(),
        paths.resenders.clone(),
        ArcHeartbeat::new(),
        paths.terminator.clone(),
        paths.progress.clone(),
    ));
    paths.entries.lock().unwrap().insert(pathway, path);
    let terminator = paths.terminator.clone();
    terminator.close(crate::CloseReason::App(AppError::new(42u32.into(), "local close")), Duration::from_secs(1));
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let task = tokio::spawn(receive_1rtt_pkt_and_deliver_frames(
        (rx, receiver.parameters.remote::<u64>(qbase::param::ParameterId::AckDelayExponent) as u32, None),
        receiver.spaces.data.clone(),
        paths.clone(),
        ArcTokenRegistry::with_sink("localhost".into(), Arc::new(NoopTokenRegistry)),
        ArcHandshakeDone::new(Role::Server, receiver.spaces.data.reliable_frames.clone()),
    ));
    let peer_error: crate::Error = QuicError::with_default_fty(ErrorKind::None, "peer close").into();
    let mut crypto = (CryptoFrame::new(0u32.into(), 1u32.into()), b"x".as_slice());
    let mut stream = (StreamFrame::new(StreamId::new(Role::Client, Dir::Uni, 0), 0, 1), b"x".as_slice());
    stream.0.set_len_bit(Len::Explicit);
    let limit = receiver.parameters.remote::<u64>(qbase::param::ParameterId::InitialMaxData) + 100;
    let mut max_data = MaxDataFrame::new(VarInt::from_u64(limit).unwrap());
    let mut close = ConnectionCloseFrame::from(peer_error.clone());
    let bytes = encode_frames(&sender, [&mut crypto, &mut stream, &mut max_data, &mut close]);
    let Packet::Data(packet) = PacketReader::new(bytes, 8).next().unwrap().unwrap() else {
        panic!()
    };
    let DataHeader::Short(header) = packet.header else {
        panic!()
    };
    let credit = packet.bytes.len();
    tx.send((qtransport::packet::CipherPacket::new(header, packet.bytes, packet.offset, credit), pathway, link)).await.unwrap();
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    assert!(terminator.clone().now_or_never().is_none());
    // Late registration observes Draining's peer reason only if CLOSE was delivered.
    assert_eq!(crate::common::observe_close(&terminator).notified(), Some(peer_error.clone()));
    tokio::time::advance(Duration::from_secs(3)).await;
    task.await.unwrap();
    assert_eq!(terminator.await, peer_error);
    paths.retire_all();
}

#[tokio::test]
async fn handshake_done_confirms_the_shared_client_handshake() {
    let [receiver, sender] = pair();
    let paths = empty_paths(&receiver);
    let link = Link::new("127.0.0.1:45001".parse().unwrap(), "127.0.0.1:45002".parse().unwrap());
    let handshake = receive_on_paths(
        &receiver,
        &paths,
        vec![encode_frame(&sender, HandshakeDoneFrame), encode_frame(&sender, HandshakeDoneFrame)],
        link.into(),
        link,
        Scopes::ALL,
    )
    .await;
    assert!(handshake.is_handshake_done());
    assert_eq!(handshake.now_or_never(), Some(()));
    paths.retire_all();
}

#[tokio::test]
async fn data_close_follows_frame_order_and_reception_continues_after_errors() {
    use tokio::io::AsyncReadExt;

    let close = ConnectionCloseFrame::new_app(7u32.into(), "peer closed");
    for (role, bundled_close) in [(Role::Client, true), (Role::Server, true), (Role::Server, false)] {
        let pair = pair();
        let (receiver, sender) = if role == Role::Client {
            (&pair[0], &pair[1])
        } else {
            (&pair[1], &pair[0])
        };
        let paths = empty_paths(receiver);
        let closed = paths.terminator.clone();
        let notification = crate::common::observe_close(&closed);
        let first = if bundled_close {
            encode_frames(sender, [&mut HandshakeDoneFrame, &mut close.clone()])
        } else {
            encode_frame(sender, HandshakeDoneFrame)
        };
        let link = Link::new("127.0.0.1:46001".parse().unwrap(), "127.0.0.1:46002".parse().unwrap());
        let (tx, rx) = tokio::sync::mpsc::channel(3);
        for bytes in [first, encode_frame(sender, close.clone()), encode_frame(sender, PingFrame)] {
            let Packet::Data(packet) = PacketReader::new(bytes, 8).next().unwrap().unwrap() else {
                panic!("expected Data packet");
            };
            let DataHeader::Short(header) = packet.header else {
                panic!("expected 1-RTT packet");
            };
            let credit = packet.bytes.len();
            tx.try_send((qtransport::packet::CipherPacket::new(header, packet.bytes, packet.offset, credit), link.into(), link)).unwrap();
        }
        drop(tx);
        let handshake = ArcHandshakeDone::new(receiver.parameters.role(), receiver.spaces.data.reliable_frames.clone());
        receive_1rtt_pkt_and_deliver_frames(
            (rx, receiver.parameters.remote::<u64>(qbase::param::ParameterId::AckDelayExponent) as u32, Some(Scopes::ALL)),
            receiver.spaces.data.clone(),
            paths.clone(),
            ArcTokenRegistry::with_sink("localhost".into(), Arc::new(NoopTokenRegistry)),
            handshake.clone(),
        )
        .await;
        let stream_error = receiver.spaces.data.streams.accept_uni().await.unwrap_err();
        assert_eq!(notification.notified(), Some(stream_error.clone()));
        if role == Role::Client {
            assert_eq!(stream_error, close.clone().into());
        } else {
            assert_eq!(stream_error.kind(), ErrorKind::ProtocolViolation);
        }
        assert!(futures::poll!(std::pin::pin!(closed.clone())).is_pending());
        assert_eq!(handshake.is_handshake_done(), role == Role::Client);
        assert!(receiver.spaces.data.streams.accept_uni().await.is_err());
        assert!(receiver.spaces.data.streams.accept_bi().await.is_err());
        assert!(receiver.spaces.data.crypto.reader().read(&mut [0; 1]).now_or_never().unwrap().is_err());
        let journal = &receiver.spaces.data.rcvd_journal;
        for pn in [0, 1] {
            assert_eq!(journal.decode_pn(PacketNumber::encode(pn, 0)), Ok(pn));
        }
        assert_eq!(journal.decode_pn(PacketNumber::encode(2, 0)), Err(qbase::packet::InvalidPacketNumber::Duplicate));
        paths.retire_all();
        assert_eq!(closed.await, close.clone().into());
    }
}

#[tokio::test]
async fn authentication_controls_path_admission_but_not_known_path_credit() {
    for receiving in [0, 1] {
        let pair = pair();
        let (receiver, sender) = (&pair[receiving], &pair[1 - receiving]);
        let paths = empty_paths(receiver);
        let link = Link::new("127.0.0.1:43001".parse().unwrap(), "127.0.0.1:43002".parse().unwrap());
        let packet = encoder(sender).encode_probe(PunchDoneFrame::new(1, 2, 3)).unwrap();
        let mut forged = packet.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(paths.pto_for(&link.into(), Epoch::Data), Duration::from_secs(1));
        assert!(paths.entries.lock().unwrap().is_empty());
        receive_on_paths(receiver, &paths, vec![forged.clone()], link.into(), link, Scopes::ALL).await;
        assert!(paths.entries.lock().unwrap().is_empty(), "forged 1-RTT must not start a path sender");

        receive_on_paths(receiver, &paths, vec![packet.clone()], link.into(), link, Scopes::ALL).await;
        assert_eq!(paths.entries.lock().unwrap().len(), 1);
        let path = &paths.entries.lock().unwrap().get(&link.into()).cloned().unwrap();
        assert_eq!(path.pathway, link.into());
        let expected = if receiver.parameters.role() == Role::Client {
            None
        } else {
            Some(packet.len() * 3)
        };
        assert_eq!(crate::common::path_credit(path), expected);
        assert!(!path.validation.is_blocking(), "one authenticated punch probe must fund path validation");

        // An existing path counts received datagrams even if their packets are discarded.
        receive_on_paths(receiver, &paths, vec![forged, packet.clone()], link.into(), link, Scopes::ALL).await;
        assert!(Arc::ptr_eq(&paths.entries.lock().unwrap().get(&link.into()).cloned().unwrap(), path));
        assert_eq!(crate::common::path_credit(path), expected.map(|credit| credit * 3));

        // A replay with a new source address must not create a second path.
        let replay_link = Link::new(link.src, "127.0.0.1:43003".parse().unwrap());
        receive_on_paths(receiver, &paths, vec![packet], replay_link.into(), replay_link, Scopes::ALL).await;
        assert_eq!(paths.entries.lock().unwrap().len(), 1);
        paths.retire_all();
    }
}

#[tokio::test]
async fn server_rejects_out_of_scope_sources_before_path_admission() {
    use qbase::net::route::Scope;

    let [sender, receiver] = pair();
    let paths = empty_paths(&receiver);
    let scopes = Scope::Loopback.into();
    let link = Link::new("127.0.0.1:44001".parse().unwrap(), "127.0.0.1:44002".parse().unwrap());
    let outside = Pathway::new(link.src.into(), EndpointAddr::direct("192.0.2.1:44002".parse().unwrap()));
    let packet = encoder(&sender).encode_probe(PunchDoneFrame::new(1, 2, 3)).unwrap();
    receive_on_paths(&receiver, &paths, vec![packet.clone()], outside, link, scopes).await;
    assert!(paths.entries.lock().unwrap().is_empty());
    receive_on_paths(&receiver, &paths, vec![packet], link.into(), link, scopes).await;
    assert_eq!(paths.entries.lock().unwrap().len(), 1);
    paths.retire_all();
}

#[tokio::test]
async fn authenticated_packets_start_validation_on_new_post_handshake_paths() {
    for receiver in [0, 1] {
        let pair = pair();
        let (receiver, sender) = (&pair[receiver], &pair[1 - receiver]);
        let paths = empty_paths(receiver);
        paths.progress.on_initial_received(receiver.peer_cid());
        let socket = Arc::new(qprotocol::UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap());
        let local = EndpointAddr::direct(socket.address());
        qprotocol::QuicProtocol::global().register(local, &socket).unwrap();
        let original = paths.add_path(Pathway::new(local, "127.0.0.1:44502".parse().unwrap()));
        paths.progress.on_path_selected(&paths, &original);
        super::install_data(&paths, receiver);
        super::confirm_handshake(&paths);
        let link = Link::new(local.addr(), "127.0.0.1:44503".parse().unwrap());
        let packet = encoder(sender).encode_probe(PunchDoneFrame::new(1, 2, 3)).unwrap();
        let mut forged = packet.clone();
        *forged.last_mut().unwrap() ^= 1;
        receive_on_paths(receiver, &paths, vec![forged], link.into(), link, Scopes::ALL).await;
        assert!(!paths.entries.lock().unwrap().contains_key(&link.into()), "forged packet admitted a path");
        receive_on_paths(receiver, &paths, vec![packet], link.into(), link, Scopes::ALL).await;
        tokio::task::yield_now().await;
        let path = paths.entries.lock().unwrap().get(&link.into()).cloned().unwrap();
        assert_eq!(super::selection(&paths, &path), 2);
        if receiver.parameters.role() == Role::Client {
            assert!(path.validation.is_validated());
            assert!(super::take_validation_frames(&path).is_empty());
        } else {
            assert!(matches!(super::take_validation_frames(&path).as_slice(), [Frame::PathChallenge(_)]));
            assert!(!path.validation.is_validated());
        }
        assert!(original.validation.is_validated());
        paths.retire_all();
        qprotocol::QuicProtocol::global().unregister(local, &socket);
    }
}

#[tokio::test]
async fn only_authenticated_legacy_addresses_enable_punching_for_a_peer_without_parameters() {
    let pair = pair();
    for (receiver, sender) in [(&pair[0], &pair[1]), (&pair[1], &pair[0])] {
        let params = match receiver.parameters.role() {
            Role::Client => ArcParameters::new(Role::Client, Arc::default(), Arc::new(ServerParameters::new())),
            Role::Server => ArcParameters::new(Role::Server, Arc::new(ClientParameters::new()), Arc::default()),
        };
        let puncher = &receiver.paths.puncher;
        puncher.negotiate(&params);
        let link = Link::new("127.0.0.1:42001".parse().unwrap(), "127.0.0.1:42002".parse().unwrap());
        let mut hello = PunchHelloFrame::new(1, 2, 3);
        let mut address = AddAddressFrame::new(100, link.dst, 0, NatType::FullCone);
        let packet = encode_frames(sender, [&mut address, &mut hello]);
        let mut corrupted = packet.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        receive(receiver, vec![corrupted, encode_frame(sender, hello)], link.into(), link).await;
        assert!(puncher.wait_for_candidates().now_or_never().is_none());
        assert!(take_reliable(receiver).is_empty());

        receive(receiver, vec![packet, encode_frame(sender, address)], link.into(), link).await;
        assert_eq!(puncher.wait_for_candidates().now_or_never(), Some(true));
        puncher.on_local_added(link, 0, NatType::FullCone);
        assert!(matches!(take_reliable(receiver).as_slice(),
            [Frame::PunchDone(done), Frame::AddAddress(frame)]
            if *done == PunchDoneFrame::respond_to(&hello) && frame.seq_num() == 0));
    }
}

#[tokio::test]
async fn disabled_traversal_preserves_the_stream_in_the_same_packet() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let pair = pair();
    for (receiver, sender) in [(&pair[0], &pair[1]), (&pair[1], &pair[0])] {
        let params = ArcParameters::new(receiver.parameters.role(), Arc::new(ClientParameters::new()), Arc::new(ServerParameters::new()));
        receiver.paths.puncher.negotiate(&params);
        let link = Link::new("127.0.0.1:42001".parse().unwrap(), "127.0.0.1:42002".parse().unwrap());
        let mut streams = sender.spaces.data.streams.clone();
        let (_, mut writer) = streams.open_uni().await.unwrap().unwrap();
        writer.write_all(b"stream").await.unwrap();
        let bytes = encode_frames(
            sender,
            [
                &mut AddAddressFrame::new(100, link.dst, 0, NatType::FullCone),
                &mut PunchHelloFrame::new(1, 2, 3),
                &mut NewCandidateFrame::new(7u32.into(), 0u32.into(), link.dst, 0u32.into(), NatType::FullCone),
                &mut streams,
            ],
        );
        receive(receiver, vec![bytes], link.into(), link).await;
        assert!(take_reliable(receiver).is_empty());
        let (_, mut reader) = receiver.spaces.data.streams.accept_uni().now_or_never().unwrap().unwrap();
        let mut body = [0; 6];
        reader.read_exact(&mut body).now_or_never().unwrap().unwrap();
        assert_eq!(&body, b"stream");
    }
}

#[tokio::test]
async fn both_roles_dispatch_all_five_authenticated_punch_frames() {
    let pair = pair();
    for (receiver, sender) in [(&pair[0], &pair[1]), (&pair[1], &pair[0])] {
        receiver.paths.puncher.negotiate(&receiver.parameters);
        let encoder = encoder(sender);
        let hello = PunchHelloFrame::new(11, 22, 33);
        let packets = vec![
            encoder
                .encode_probe(NewCandidateFrame::new(
                    11u32.into(),
                    11u32.into(),
                    "127.0.0.1:41002".parse().unwrap(),
                    0u32.into(),
                    NatType::FullCone,
                ))
                .unwrap(),
            encoder.encode_probe(PunchMeNowFrame::new(11, 22, "127.0.0.1:41002".parse().unwrap(), 0, NatType::FullCone)).unwrap(),
            encoder.encode_probe(hello).unwrap(),
            encoder.encode_probe(PunchDoneFrame::new(11, 22, 33)).unwrap(),
            encoder.encode_probe(RetireCandidateFrame { seq_num: 11u32.into() }).unwrap(),
        ];
        let link = Link::new("127.0.0.1:41001".parse().unwrap(), "127.0.0.1:41002".parse().unwrap());
        receive(receiver, packets, link.into(), link).await;
        assert!(matches!(take_reliable(receiver).as_slice(), [Frame::PunchDone(done)]
            if *done == PunchDoneFrame::respond_to(&hello)));
    }
}

#[tokio::test]
async fn unauthenticated_hello_does_not_reach_puncher() {
    let pair = pair();
    for (receiver, sender) in [(&pair[0], &pair[1]), (&pair[1], &pair[0])] {
        receiver.paths.puncher.negotiate(&receiver.parameters);
        let hello = PunchHelloFrame::new(1, 2, 3);
        let packet = encoder(sender).encode_probe(hello).unwrap();
        let mut corrupted = packet.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        let link = Link::new("127.0.0.1:42001".parse().unwrap(), "127.0.0.1:42002".parse().unwrap());
        receive(receiver, vec![corrupted], link.into(), link).await;
        assert!(take_reliable(receiver).is_empty());
        receive(receiver, vec![packet], link.into(), link).await;
        assert!(matches!(take_reliable(receiver).as_slice(), [Frame::PunchDone(done)]
            if *done == PunchDoneFrame::respond_to(&hello)));
    }
}

#[tokio::test]
async fn hello_replies_on_received_link_using_connection_keys_and_packet_numbers() {
    let [receiver, sender] = pair();
    receiver.paths.puncher.negotiate(&receiver.parameters);
    let local = qprotocol::Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = qprotocol::UdpSocket::bind("127.0.0.1:0".parse().unwrap(), crate::common::loopback_ifindex()).unwrap();
    let link = Link::new(local.socket().address(), peer.address());
    // The advertised peer differs from the datagram source. Replies must use Link.
    let pathway = Pathway::new(link.src.into(), EndpointAddr::direct("192.0.2.1:9".parse().unwrap()));
    let hello = PunchHelloFrame::new(1, 2, 3);
    let prior = receiver.spaces.data.next_pn().0;
    qtransport::space::Recover::cancel(receiver.spaces.data.as_ref(), prior, &mut std::iter::empty());
    receive(&receiver, vec![encoder(&sender).encode_probe(hello).unwrap()], pathway, link).await;
    let mut buffers = [BytesMut::with_capacity(1500)];
    buffers[0].resize(1500, 0);
    let mut lines = [Line::new(link.flip(), 64, None, 1500)];
    tokio::time::timeout(Duration::from_secs(1), peer.receive(&mut buffers, &mut lines)).await.unwrap().unwrap();
    buffers[0].truncate(lines[0].seg_size as usize);
    let Packet::Data(packet) = PacketReader::new(buffers[0].clone(), 8).next().unwrap().unwrap() else {
        panic!()
    };
    let DataHeader::Short(header) = packet.header else {
        panic!()
    };
    let opened = sender
        .spaces
        .data
        .keys
        .open_packet(
            qtransport::packet::CipherPacket::new(header, packet.bytes, packet.offset, 0),
            |pn| sender.spaces.data.rcvd_journal.decode_pn(pn),
            Duration::from_secs(1),
        )
        .unwrap()
        .unwrap();
    assert_eq!(opened.pn(), prior + 1);
    use qbase::packet::GetType;
    assert!(
        FrameReader::new(opened.body(), opened.get_type(), 3)
            .any(|frame| matches!(frame.unwrap().0, Frame::PunchDone(done) if done == PunchDoneFrame::respond_to(&hello)))
    );
    // Let the finite direct-confirmation task finish before releasing its socket.
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[tokio::test(start_paused = true)]
async fn data_packets_update_shared_idle_and_only_effective_payload_starts_heartbeat() {
    use qbase::frame::{AckFrame, CryptoFrame};
    use tokio::time::Instant;

    for kind in 0..3 {
        let [sender, receiver] = pair();
        let paths = empty_paths(&receiver);
        paths.idle_timer().set_peer_timeout(Duration::from_secs(5));
        let link = Link::new("127.0.0.1:47001".parse().unwrap(), "127.0.0.1:47002".parse().unwrap());
        let path = Arc::new(Path::new(
            paths.cid_registry.remote.apply_dcid(),
            link.into(),
            paths.progress.facts(),
            paths.mpbuf_states.clone(),
            paths.spaces.clone(),
            paths.resenders.clone(),
            ArcHeartbeat::new(),
            paths.terminator.clone(),
            paths.progress.clone(),
        ));
        paths.entries.lock().unwrap().insert(path.pathway, path.clone());
        let data = &receiver.spaces.data;
        let pn = data.next_pn().0;
        qtransport::space::Transmit::on_sealed(
            data.as_ref(),
            pn,
            Some(0),
            0,
            qbase::packet::assemble::Metadata::new(qbase::packet::GetType::get_type(&OneRttHeader::new(
                Default::default(),
                Default::default(),
            ))),
            &mut std::iter::empty(),
        );
        data.on_sent(pn, false, Duration::from_secs(3));
        let bytes = match kind {
            0 => encode_frame(&sender, AckFrame::new(0u32.into(), 0u32.into(), 0u32.into(), vec![], None)),
            1 => encode_frame(&sender, PingFrame),
            _ => encode_frame(&sender, (CryptoFrame::new(0u32.into(), 1u32.into()), b"x".as_slice())),
        };
        let start = Instant::now();
        receive_on_paths(&receiver, &paths, vec![bytes], path.pathway, link, Scopes::ALL).await;
        path.heartbeat.start(Duration::ZERO, Duration::from_secs(60));
        let closing_duration = path.cc.pto_base(Epoch::Data) * 3;
        let reason = paths.terminator.clone().await;
        assert!(matches!(reason, crate::Error::Quic(error) if error.reason() == "connection idle timeout"));
        assert_eq!(Instant::now() - start, Duration::from_secs(5) + closing_duration);
        tokio::time::advance(Duration::from_secs(15)).await;
        assert_eq!(super::take_heartbeat(&path), kind == 2);
        paths.retire_all();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_observation_keeps_paths_alive_until_its_current_event_finishes() {
    use std::sync::{Arc, Mutex, mpsc};

    use qbase::{
        cid::ConnectionId,
        frame::{ReliableFrame, io::SendFrame},
        net::{
            NatType,
            route::{Link, Scopes},
        },
        packet::assemble::Package,
        role::Role,
    };
    use qprotocol::addr_book::Candidate;
    use qtraversal::punch::{ArcPuncher, PunchPacketEncoder};

    #[derive(Clone)]
    struct BlockingFrames(Arc<tokio::sync::Notify>, Arc<Mutex<mpsc::Receiver<()>>>);

    impl SendFrame<ReliableFrame> for BlockingFrames {
        fn send_frame<I: IntoIterator<Item = ReliableFrame>>(&self, _: I) {
            self.0.notify_one();
            self.1.lock().unwrap().recv_timeout(Duration::from_secs(3)).unwrap();
        }
    }

    #[derive(Clone)]
    struct UnusedEncoder;

    impl PunchPacketEncoder for UnusedEncoder {
        fn encode_probe<P>(&self, _: P) -> std::io::Result<bytes::BytesMut>
        where
            P: for<'b> Package<&'b mut [u8]>,
        {
            unreachable!("no remote candidates are registered");
        }
    }

    let paths = common::initial_paths(
        Role::Server,
        ConnectionId::from_slice(b"serverid"),
        ConnectionId::from_slice(b"original"),
        common::initial_keys(true),
    );
    let weak = Arc::downgrade(&paths);
    let local_cids = paths.cid_registry.local.clone();
    let initial = common::initial_space(&paths.spaces);
    let terminator = paths.terminator.clone();
    let (events, received) = tokio::sync::mpsc::unbounded_channel();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (resume, blocked) = mpsc::channel();
    let puncher = ArcPuncher::new(BlockingFrames(entered.clone(), Arc::new(Mutex::new(blocked))), UnusedEncoder);
    puncher.set_candidate_limits(2, 2);
    let observer = puncher.observe_candidates(received, Scopes::ALL, {
        let paths = paths.clone();
        async move {
            paths.terminator.clone().await;
            drop(paths);
        }
    });
    let bound = "127.0.0.1:45001".parse().unwrap();
    events.send(Candidate::New { link: Link::new(bound, bound), nat: NatType::FullCone }).unwrap();
    tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.unwrap();
    terminator.terminate();
    drop(paths);
    assert!(weak.upgrade().is_some(), "the current address event still owns the lifetime");
    assert!(local_cids.initial_scid().is_some());
    resume.send(()).unwrap();
    observer.await.unwrap();
    assert!(weak.upgrade().is_none());
    assert!(local_cids.initial_scid().is_none());
    assert!(initial.keys.get().is_err());
}
