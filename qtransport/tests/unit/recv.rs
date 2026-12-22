use std::{sync::Arc, task::Poll, time::Duration};

use bytes::BytesMut;
use qbase::{
    Epoch,
    cid::ConnectionId,
    error::{ErrorKind, QuicError},
    frame::{AckFrame, PingFrame},
    net::{
        addr::EndpointAddr,
        route::{Link, Pathway},
    },
    packet::{DataHeader, LongHeaderBuilder, Packet, PacketContent, PacketReader, long},
    role::Role,
};
use qrecovery::journal::ArcSentJournal;
use qtransport::{
    keys::ArcKeys,
    packet::CipherPacket,
    path::Path,
    space::{HandshakeSpace, Space},
};

use crate::{Paths, common::initial_keys as keys, receiving::recv_ih_pkt_and_deliver_frames};

fn seal<H, const N: usize>(
    header: H,
    keys: &qtls::DirectionalKeys,
    journal: &ArcSentJournal,
    sources: [&mut dyn for<'b> qbase::packet::assemble::Package<&'b mut [u8]>; N],
) -> Result<BytesMut, crate::Error>
where
    H: qbase::packet::HeaderSize + qbase::packet::GetType + Into<qbase::packet::long::DataHeader>,
    for<'a> &'a mut BytesMut: qbase::packet::header::io::WriteHeader<H>,
{
    let mut buffer = BytesMut::zeroed(1200);
    let pn = journal.next_pn().unwrap();
    let mut frames = Vec::new();
    let mut packet = crate::send::Packet::new(qbase::packet::DataHeader::Long(header.into()), pn, keys);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        matches!(packet.assemble(&mut cx, &mut std::io::Cursor::new(buffer.as_mut()), 1200, PacketContent::EffectivePayload, &mut frames, &mut sources.map(|source| source as &mut dyn qbase::packet::Package<&mut [u8]>)), Poll::Ready((n, _)) if n > 0)
    );
    buffer.resize(1200, 0);
    packet.padding(&mut buffer, 1200 - packet.len());
    packet.seal(&mut buffer);
    journal.on_sealed(pn.0, None, buffer.len(), packet.meta, frames.drain(..));
    Ok(buffer)
}

async fn receive_ping(role: Role, epoch: Epoch, corrupt: bool, paths: &Arc<Paths>, path: &Arc<Path>) {
    let space = Arc::new(Space::<ArcKeys>::new(
        epoch,
        Default::default(),
        ArcKeys::new(Arc::new(keys(role == Role::Server))),
        paths.progress.facts(),
        paths.mpbuf_states.clone(),
    ));
    let keys = keys(role != Role::Server);
    let header = LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"localcid"), ConnectionId::from_slice(b"peercid0"));
    let journal = ArcSentJournal::default();
    let mut ping = PingFrame;
    let packet = if epoch == Epoch::Initial {
        seal(header.initial(vec![]), &keys.sealing, &journal, [&mut ping])
    } else {
        seal(header.handshake(), &keys.sealing, &journal, [&mut ping])
    }
    .unwrap();
    let mut bytes = BytesMut::from(packet.as_ref());
    if corrupt {
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
    }
    receive_bytes(bytes, space, paths, path).await
}

pub(super) async fn receive_bytes(bytes: BytesMut, space: Arc<Space<ArcKeys>>, paths: &Arc<Paths>, path: &Arc<Path>) {
    let credit = bytes.len();
    let Packet::Data(packet) = PacketReader::new(bytes, 8).next().unwrap().unwrap() else {
        panic!()
    };
    let link = Link::new("127.0.0.1:30001".parse().unwrap(), "127.0.0.1:30002".parse().unwrap());
    match packet.header {
        DataHeader::Long(long::DataHeader::Initial(header)) => {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            tx.try_send((CipherPacket::new(header, packet.bytes, packet.offset, credit), path.pathway, link)).unwrap();
            drop(tx);
            recv_ih_pkt_and_deliver_frames((rx, Arc::new(3.into()), None), space, paths.clone()).await;
        }
        DataHeader::Long(long::DataHeader::Handshake(header)) => {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            tx.try_send((CipherPacket::new(header, packet.bytes, packet.offset, credit), path.pathway, link)).unwrap();
            drop(tx);
            recv_ih_pkt_and_deliver_frames((rx, Arc::new(3.into()), None), space, paths.clone()).await;
        }
        _ => panic!(),
    }
}

fn paths(role: Role) -> (Arc<Paths>, Arc<Path>, Arc<Path>) {
    let paths = crate::common::initial_paths(
        role,
        ConnectionId::from_slice(b"localcid"),
        ConnectionId::from_slice(b"original"),
        keys(role == Role::Server),
    );
    let local = EndpointAddr::direct("127.0.0.1:30001".parse().unwrap());
    let first = paths.add_path(Pathway::new(local, EndpointAddr::direct("127.0.0.1:30002".parse().unwrap())));
    let second = paths.add_path(Pathway::new(local, EndpointAddr::direct("127.0.0.1:30003".parse().unwrap())));
    (paths, first, second)
}

#[tokio::test(start_paused = true)]
async fn initial_receiver_picks_up_peer_ack_delay_exponent_between_packets() {
    use std::sync::atomic::{AtomicU8, Ordering};

    use qbase::packet::{GetType, assemble::Metadata};
    use qcongestion::Transport as _;

    let (paths, path, reference) = paths(Role::Client);
    let space = crate::common::initial_space(&paths.spaces);
    let (inbox, packets) = qtransport::packet::channel::new();
    let exponent = Arc::new(AtomicU8::new(3));
    let mut recv = std::pin::pin!(recv_ih_pkt_and_deliver_frames((packets.initial, exponent.clone(), None), space.clone(), paths.clone()));
    let link = Link::new("127.0.0.1:30001".parse().unwrap(), "127.0.0.1:30002".parse().unwrap());
    let header =
        || LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"localcid"), ConnectionId::from_slice(b"peercid0")).initial(vec![]);
    let journal = ArcSentJournal::default();

    // Establish min_rtt, then compare the same wire delay before and after the peer advertises 0.
    for (exp, elapsed_ms, encoded, micros) in [(3, 10, 0, 0), (3, 20, 1000, 8000), (0, 20, 1000, 1000)] {
        exponent.store(exp, Ordering::Relaxed);
        let pn = space.next_pn().0;
        space.sent_journal.on_sealed(pn, None, 1200, Metadata::new(header().get_type()), []);
        space.on_sent(pn, true, Duration::from_secs(3));
        for p in [&path, &reference] {
            p.cc.on_pkt_sent(Epoch::Initial, pn, PacketContent::EffectivePayload, 1200, true, None);
        }
        tokio::time::advance(Duration::from_millis(elapsed_ms)).await;
        let ack = |delay: u32| AckFrame::new(pn.try_into().unwrap(), delay.into(), 0u32.into(), vec![], None);
        let bytes = seal(header(), &keys(true).sealing, &journal, [&mut ack(encoded)]).unwrap();
        let packet = PacketReader::new(bytes, 8).next().unwrap().unwrap();
        assert!(inbox.try_send(packet, path.pathway, link, 1200));
        assert!(futures::poll!(&mut recv).is_pending());
        reference.cc.on_ack_rcvd(Epoch::Initial, &ack(micros));
        assert_eq!(path.cc.pto_base(Epoch::Initial), reference.cc.pto_base(Epoch::Initial));
    }
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn handshake_ack_delay_includes_time_waiting_for_keys() {
    use std::task::{Context, Waker};

    use qbase::{
        frame::{Frame, FrameReader},
        packet::{GetType, Package, PacketBuffer, assemble::Metadata},
    };
    use qcongestion::Transport as _;

    let (inbox, packets) = qtransport::packet::channel::new();
    let link = Link::new("127.0.0.1:30001".parse().unwrap(), "127.0.0.1:30002".parse().unwrap());
    let header = LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"localcid"), ConnectionId::from_slice(b"peercid0")).handshake();
    let ty = header.get_type();
    let bytes = seal(header, &keys(true).sealing, &ArcSentJournal::default(), [&mut PingFrame]).unwrap();
    let packet = PacketReader::new(bytes, 8).next().unwrap().unwrap();
    assert!(inbox.try_send(packet, link.into(), link, 1200));
    drop(inbox);

    tokio::time::advance(Duration::from_millis(2200)).await;
    let (paths, path, _) = paths(Role::Client);
    let space = Arc::new(HandshakeSpace::new(
        Default::default(),
        ArcKeys::new(Arc::new(keys(false))),
        paths.progress.facts(),
        paths.mpbuf_states.clone(),
    ));
    super::install_handshake(&paths, space.clone());
    recv_ih_pkt_and_deliver_frames((packets.handshake, Arc::new(3.into()), None), space.clone(), paths.clone()).await;

    let trigger = path.cc.need_ack(Epoch::Handshake).unwrap();
    assert_eq!(trigger.1.elapsed(), Duration::from_millis(2200));
    let mut ack = space.rcvd_journal.ack_package(Some(trigger));
    let mut bytes = BytesMut::new();
    let mut frames = Vec::new();
    let mut buffer = bytes::BufMut::limit(&mut bytes, 64);
    let mut packet = PacketBuffer::new(&mut buffer, false, 64, &mut frames, Metadata::new(ty), 0);
    assert_eq!(ack.poll_dump(&mut Context::from_waker(Waker::noop()), &mut packet), Poll::Ready(1));
    let Frame::Ack(ack) = FrameReader::new(bytes.freeze(), ty, 3).next().unwrap().unwrap().0 else {
        panic!("expected ACK")
    };
    assert_eq!(ack.delay(), 2_200_000);
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn handshake_packet_wakes_the_validated_path_once() {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Wake, Waker},
    };

    use qcongestion::Transport;

    #[derive(Default)]
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    for role in [Role::Client, Role::Server] {
        let (paths, path, _) = paths(role);
        paths.progress.on_path_selected(&paths, &path);
        path.validation.grant().unwrap();
        let counter = Arc::new(Counter::default());
        path.send_waker.register(&Waker::from(counter.clone()));
        path.send_waker.refresh(false);

        receive_ping(role, Epoch::Handshake, false, &paths, &path).await;

        assert!(path.validation.is_validated());
        assert!(path.cc.need_ack(Epoch::Handshake).is_some());
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        paths.retire_all();
    }
}

#[tokio::test]
async fn initial_and_handshake_close_enter_draining_through_paths_terminator() {
    use tokio::io::AsyncReadExt;

    for role in [Role::Client, Role::Server] {
        for epoch in [Epoch::Initial, Epoch::Handshake] {
            let (paths, path, _) = paths(role);
            let space = if epoch == Epoch::Initial {
                crate::common::initial_space(&paths.spaces)
            } else {
                let space = Arc::new(Space::new(
                    Epoch::Handshake,
                    Default::default(),
                    ArcKeys::new(Arc::new(keys(role == Role::Server))),
                    paths.progress.facts(),
                    paths.mpbuf_states.clone(),
                ));
                paths.terminator.clone().register(Arc::new(space.crypto.clone()));
                super::install_handshake(&paths, Arc::new(HandshakeSpace(space.as_ref().clone())));
                space
            };
            let peer_keys = keys(role != Role::Server);
            let header = LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"localcid"), ConnectionId::from_slice(b"peercid0"));
            let mut close = qbase::frame::ConnectionCloseFrame::from(crate::Error::from(QuicError::with_default_fty(
                ErrorKind::ConnectionRefused,
                "peer closed",
            )));
            let journal = ArcSentJournal::default();
            let mut crypto = (qbase::frame::CryptoFrame::new(0u32.into(), 4u32.into()), b"data".as_slice());
            let bytes = if epoch == Epoch::Initial {
                seal(header.initial(vec![]), &peer_keys.sealing, &journal, [&mut crypto, &mut close])
            } else {
                seal(header.handshake(), &peer_keys.sealing, &journal, [&mut crypto, &mut close])
            }
            .unwrap();
            receive_bytes(bytes, space.clone(), &paths, &path).await;
            let mut received = [0; 4];
            assert!(space.crypto.reader().read_exact(&mut received).await.is_err());
            assert!(futures::poll!(std::pin::pin!(paths.terminator.clone())).is_pending());
            paths.retire_all();
            assert_eq!(paths.terminator.clone().await, close.into());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn closing_receives_crypto_and_ping_and_retransmits_close_until_peer_close() {
    use std::task::{Context, Waker};

    use qbase::{
        frame::{ConnectionCloseFrame, CryptoFrame},
        packet::{GetType, Package, PacketBuffer, PacketNumber, assemble::Metadata},
    };
    use tokio::io::AsyncReadExt;

    for epoch in [Epoch::Initial, Epoch::Handshake] {
        let (paths, path, _) = paths(Role::Server);
        let terminator = paths.terminator.clone();
        let space = if epoch == Epoch::Initial {
            crate::common::initial_space(&paths.spaces)
        } else {
            let space = Arc::new(Space::new(
                epoch,
                Default::default(),
                ArcKeys::new(Arc::new(keys(true))),
                paths.progress.facts(),
                paths.mpbuf_states.clone(),
            ));
            terminator.register(Arc::new(space.crypto.clone()));
            super::install_handshake(&paths, Arc::new(HandshakeSpace(space.as_ref().clone())));
            space
        };
        terminator.close(crate::CloseReason::Internal(QuicError::with_default_fty(ErrorKind::Internal, "local")), Duration::from_secs(1));
        assert!(space.crypto.reader().read(&mut [0; 1]).await.is_err());
        paths.del_path(&path);
        let header = || LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"localcid"), ConnectionId::from_slice(b"peercid0"));
        let poll_close = || {
            let mut bytes = BytesMut::new();
            let mut frames = Vec::new();
            let limits_quota = 1200;
            let limits_length = 1200;
            let mut writer_0 = bytes::BufMut::limit(&mut bytes, limits_length);
            (&terminator).poll_dump(
                &mut Context::from_waker(Waker::noop()),
                &mut PacketBuffer::new(
                    &mut writer_0,
                    false,
                    limits_quota,
                    &mut frames,
                    Metadata::new(header().initial(vec![]).get_type()),
                    0,
                ),
            )
        };
        assert!(matches!(poll_close(), Poll::Ready(n) if n > 0));
        let peer = keys(false);
        let journal = ArcSentJournal::default();
        for pn in 0..5 {
            let mut crypto = (CryptoFrame::new(0u32.into(), 1u32.into()), b"x".as_slice());
            let mut ping = PingFrame;
            let bytes = if epoch == Epoch::Initial {
                seal(header().initial(vec![]), &peer.sealing, &journal, [&mut crypto, &mut ping])
            } else {
                seal(header().handshake(), &peer.sealing, &journal, [&mut crypto, &mut ping])
            }
            .unwrap();
            receive_bytes(bytes, space.clone(), &paths, &path).await;
            assert_eq!(space.rcvd_journal.decode_pn(PacketNumber::encode(pn, 0)), Err(qbase::packet::InvalidPacketNumber::Duplicate));
            if pn < 4 {
                assert!(poll_close().is_pending());
            }
        }
        assert!(matches!(poll_close(), Poll::Ready(n) if n > 0));
        let local = keys(true);
        let mut ping = PingFrame;
        if epoch == Epoch::Initial {
            seal(header().initial(vec![]), &local.sealing, &space.sent_journal, [&mut ping])
        } else {
            seal(header().handshake(), &local.sealing, &space.sent_journal, [&mut ping])
        }
        .unwrap();
        space.on_sent(0, true, Duration::from_secs(3));
        assert!(space.sent_journal.lock_guard().packet(0).is_some());
        let mut close =
            ConnectionCloseFrame::from(crate::Error::from(QuicError::with_default_fty(ErrorKind::ConnectionRefused, "peer closed")));
        // Closing still delivers valid ACKs before processing the peer CLOSE.
        let mut ack = AckFrame::new(0u32.into(), 0u32.into(), 0u32.into(), vec![], None);
        let bytes = if epoch == Epoch::Initial {
            seal(header().initial(vec![]), &peer.sealing, &journal, [&mut ack, &mut close])
        } else {
            seal(header().handshake(), &peer.sealing, &journal, [&mut ack, &mut close])
        }
        .unwrap();
        receive_bytes(bytes, space.clone(), &paths, &path).await;
        assert!(space.sent_journal.lock_guard().packet(0).is_none());
        assert_eq!(poll_close(), Poll::Ready(0));
        assert!(futures::poll!(std::pin::pin!(terminator.clone())).is_pending());
        paths.retire_all();
        assert_eq!(terminator.await, close.into());
    }
}

#[tokio::test]
async fn handshake_reception_admits_unknown_paths_only_after_authentication() {
    for role in [Role::Client, Role::Server] {
        for epoch in [Epoch::Initial, Epoch::Handshake] {
            let (paths, first, second) = paths(role);
            paths.del_path(&first);
            paths.del_path(&second);
            assert!(paths.entries.lock().unwrap().is_empty());

            receive_ping(role, epoch, true, &paths, &first).await;
            assert!(paths.entries.lock().unwrap().is_empty(), "forged packet admitted a path");

            receive_ping(role, epoch, false, &paths, &first).await;
            assert_eq!(paths.entries.lock().unwrap().len(), 1);
            let admitted = paths.entries.lock().unwrap().get(&first.pathway).cloned().unwrap();
            assert!(!Arc::ptr_eq(&admitted, &first));
            if epoch == Epoch::Initial {
                assert_eq!(
                    crate::common::path_credit(&admitted),
                    if role == Role::Client {
                        None
                    } else {
                        Some(3600)
                    }
                );
            } else {
                assert!(admitted.validation.is_validated());
                assert_eq!(crate::common::path_credit(&admitted), None);
            }
            paths.retire_all();
        }
    }
}

#[tokio::test]
async fn only_authenticated_initial_packets_update_the_peer_cid() {
    for role in [Role::Client, Role::Server] {
        for epoch in [Epoch::Initial, Epoch::Handshake] {
            for corrupt in [true, false] {
                let (paths, first, _) = paths(role);
                let dcid = paths.cid_registry.remote.apply_dcid();
                receive_ping(role, epoch, corrupt, &paths, &first).await;
                assert_eq!(paths.progress.facts().has_received_initial(), !corrupt && epoch == Epoch::Initial);
                assert!(!paths.progress.facts().has_handshake_key());
                assert_eq!(
                    crate::common::cid_value(&dcid),
                    ConnectionId::from_slice(if role == Role::Client && !corrupt && epoch == Epoch::Initial {
                        b"peercid0"
                    } else {
                        b"original"
                    })
                );
                paths.retire_all();
            }
        }
    }
}

#[tokio::test]
async fn client_selects_handshake_but_not_initial_ping() {
    for epoch in [Epoch::Initial, Epoch::Handshake] {
        let (paths, first, second) = paths(Role::Client);
        let dcid = paths.cid_registry.remote.apply_dcid();
        assert!(!paths.progress.facts().has_handshake_key());
        let original_dcid = crate::common::cid_value(&dcid);
        assert_eq!((super::selection(&paths, &first), super::selection(&paths, &second)), (u8::MAX, u8::MAX));
        receive_ping(Role::Client, epoch, true, &paths, &first).await;
        assert!(paths.progress.facts().is_mp_replaying());
        assert_eq!((super::selection(&paths, &first), super::selection(&paths, &second)), (u8::MAX, u8::MAX));
        assert_eq!(crate::common::cid_value(&dcid), original_dcid);
        receive_ping(Role::Client, epoch, false, &paths, &second).await;
        assert_eq!(paths.progress.facts().is_mp_replaying(), epoch == Epoch::Initial);
        let expected = if epoch == Epoch::Handshake {
            (0, 1)
        } else {
            (u8::MAX, u8::MAX)
        };
        assert_eq!((super::selection(&paths, &first), super::selection(&paths, &second)), expected);
        if epoch == Epoch::Initial {
            assert_eq!(crate::common::cid_value(&dcid), ConnectionId::from_slice(b"peercid0"));
        }
        receive_ping(Role::Client, epoch, false, &paths, &first).await;
        assert_eq!((super::selection(&paths, &first), super::selection(&paths, &second)), expected);
        paths.retire_all();
    }
}

#[tokio::test]
async fn client_keeps_ipv6_ack_candidate_until_ipv4_initial_crypto_arrives() {
    use qbase::{
        frame::CryptoFrame,
        packet::{InvalidPacketNumber, PacketNumber},
    };
    use qcongestion::Transport as _;
    use tokio::io::AsyncReadExt;

    let paths = crate::common::initial_paths(
        Role::Client,
        ConnectionId::from_slice(b"localcid"),
        ConnectionId::from_slice(b"original"),
        keys(false),
    );
    let ipv6 = paths.add_path(Pathway::new("[::1]:30001".parse::<EndpointAddr>().unwrap(), "[::1]:30002".parse().unwrap()));
    let ipv4 = paths.add_path(Pathway::new("127.0.0.1:30001".parse::<EndpointAddr>().unwrap(), "127.0.0.1:30002".parse().unwrap()));
    let space = crate::common::initial_space(&paths.spaces);
    let header =
        || LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"localcid"), ConnectionId::from_slice(b"peercid0")).initial(vec![]);
    // Give the peer a submitted packet to acknowledge.
    seal(header(), &keys(false).sealing, &space.sent_journal, [&mut PingFrame]).unwrap();
    space.on_sent(0, true, Duration::from_secs(3));
    let peer = keys(true);
    let journal = ArcSentJournal::default();
    let mut ack = AckFrame::new(0u32.into(), 0u32.into(), 0u32.into(), vec![], None);
    let bytes = seal(header(), &peer.sealing, &journal, [&mut ack]).unwrap();
    receive_bytes(bytes, space.clone(), &paths, &ipv6).await;
    assert!(paths.progress.facts().is_mp_replaying());

    assert_eq!((super::selection(&paths, &ipv6), super::selection(&paths, &ipv4)), (u8::MAX, u8::MAX));
    assert!(space.sent_journal.lock_guard().packet(0).is_none());
    assert_eq!(space.rcvd_journal.decode_pn(PacketNumber::encode(0, 0)), Err(InvalidPacketNumber::Duplicate));
    assert!(ipv6.cc.need_ack(Epoch::Initial).is_none());
    assert_eq!(crate::common::cid_value(&paths.cid_registry.remote.apply_dcid()), ConnectionId::from_slice(b"peercid0"));

    let mut crypto = (CryptoFrame::new(0u32.into(), 4u32.into()), b"data".as_slice());
    let bytes = seal(header(), &peer.sealing, &journal, [&mut crypto]).unwrap();
    receive_bytes(bytes, space.clone(), &paths, &ipv4).await;
    assert!(!paths.progress.facts().is_mp_replaying());
    assert_eq!((super::selection(&paths, &ipv6), super::selection(&paths, &ipv4)), (0, 1));
    let mut received = [0; 4];
    space.crypto.reader().read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"data");
    assert!(ipv4.cc.need_ack(Epoch::Initial).is_some());
    paths.retire_all();
}

#[tokio::test]
async fn server_initial_does_not_select_but_authenticated_handshake_does() {
    let (paths, first, second) = paths(Role::Server);
    receive_ping(Role::Server, Epoch::Initial, false, &paths, &first).await;
    assert!(paths.progress.facts().is_mp_replaying());
    assert_eq!((super::selection(&paths, &first), super::selection(&paths, &second)), (u8::MAX, u8::MAX));
    receive_ping(Role::Server, Epoch::Handshake, true, &paths, &first).await;
    assert!(paths.progress.facts().is_mp_replaying());
    assert_eq!((super::selection(&paths, &first), super::selection(&paths, &second)), (u8::MAX, u8::MAX));
    receive_ping(Role::Server, Epoch::Handshake, false, &paths, &second).await;
    assert!(!paths.progress.facts().is_mp_replaying());
    assert_eq!((super::selection(&paths, &first), super::selection(&paths, &second)), (0, 1));
    paths.retire_all();
}
#[tokio::test]
async fn server_selects_initial_ack_of_crypto_but_not_ack_of_ping() {
    use qcongestion::Transport as _;
    use tokio::io::AsyncWriteExt;

    let (paths, first, second) = paths(Role::Server);
    let space = crate::common::initial_space(&paths.spaces);
    let server_keys = keys(true);
    first.validation.grant().unwrap();
    let header = || LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"peercid0"), ConnectionId::from_slice(b"localcid"));
    space.crypto.writer().write_all(b"server hello").await.unwrap();
    let mut ping = PingFrame;
    let packet = seal(header().initial(vec![]), &server_keys.sealing, &space.sent_journal, [&mut ping]).unwrap();
    drop(packet);
    let mut crypto = space.crypto.outgoing();
    let packet = seal(header().initial(vec![]), &server_keys.sealing, &space.sent_journal, [&mut crypto]).unwrap();
    drop(packet);
    for pn in [0, 1] {
        space.sent_journal.on_sent(pn, true, Duration::from_secs(3));
    }
    let client_keys = keys(false);
    let journal = ArcSentJournal::default();
    for pn in [0u32, 1] {
        let mut ack = AckFrame::new(pn.into(), 0u32.into(), 0u32.into(), vec![], None);
        let packet = seal(header().initial(vec![]), &client_keys.sealing, &journal, [&mut ack]).unwrap();
        receive_bytes(BytesMut::from(packet.as_ref()), space.clone(), &paths, &second).await;
        assert_eq!(paths.progress.facts().is_mp_replaying(), pn == 0);
        assert_eq!(
            (super::selection(&paths, &first), super::selection(&paths, &second)),
            if pn == 1 { (0, 1) } else { (u8::MAX, u8::MAX) }
        );
    }
    assert!(second.cc.need_ack(Epoch::Initial).is_none());
    paths.retire_all();
}

#[tokio::test]
async fn client_initial_crypto_ack_keeps_replay_until_path_selection() {
    use tokio::io::AsyncWriteExt;

    let (paths, first, second) = paths(Role::Client);
    let space = crate::common::initial_space(&paths.spaces);
    let header =
        || LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"localcid"), ConnectionId::from_slice(b"peercid0")).initial(vec![]);
    space.crypto.writer().write_all(b"client hello").await.unwrap();
    seal(header(), &keys(false).sealing, &space.sent_journal, [&mut space.crypto.outgoing()]).unwrap();
    space.on_sent(0, true, Duration::from_secs(3));
    assert!(paths.progress.facts().is_mp_replaying());

    let mut ack = AckFrame::new(0u32.into(), 0u32.into(), 0u32.into(), vec![], None);
    let packet = seal(header(), &keys(true).sealing, &ArcSentJournal::default(), [&mut ack]).unwrap();
    receive_bytes(packet, space, &paths, &first).await;
    assert!(paths.progress.facts().is_mp_replaying());
    assert_eq!(super::selection(&paths, &first), u8::MAX);
    assert_eq!(super::selection(&paths, &second), u8::MAX);
    paths.retire_all();
}

#[tokio::test]
async fn server_handshake_path_receives_cid_after_initial_crypto_ack() {
    use std::task::{Context, Waker};

    use qbase::time::heartbeat::ArcHeartbeat;
    use tokio::io::AsyncWriteExt;

    use super::send::{datagram_metadata, poll_collect};
    use crate::path::Datagram;

    let (paths, mature) = super::send::data_spaces(Role::Server, Duration::ZERO);
    paths.progress.on_initial_received(mature.peer_cid());
    super::install_handshake(&paths, mature.spaces.handshake.clone());
    let make_path = |port| {
        let path = crate::common::registered_path(
            &paths,
            Path::new(
                paths.cid_registry.remote.apply_dcid(),
                Pathway::new(EndpointAddr::direct(([127, 0, 0, 1], port).into()), "127.0.0.1:34300".parse().unwrap()),
                paths.progress.facts(),
                paths.mpbuf_states.clone(),
                paths.spaces.clone(),
                paths.resenders.clone(),
                ArcHeartbeat::new(),
                paths.terminator.clone(),
                paths.progress.clone(),
            ),
        );
        path.validation.grant().unwrap();
        paths.entries.lock().unwrap().insert(path.pathway, path.clone());
        path
    };
    let first = make_path(34301);
    let second = make_path(34302);
    // Data keys are prepared locally while the server is still completing TLS.
    mature.spaces.data.crypto.writer().write_all(b"application crypto").await.unwrap();
    assert!(paths.progress.facts().has_handshake_key());
    assert!(matches!(super::borrow(&first), Poll::Ready(Some(cid)) if cid == mature.peer_cid()));
    assert!(matches!(super::borrow(&second), Poll::Ready(Some(cid)) if cid == mature.peer_cid()));
    assert_eq!((super::selection(&paths, &first), super::selection(&paths, &second)), (u8::MAX, u8::MAX));

    mature.spaces.initial.crypto.writer().write_all(b"server hello").await.unwrap();
    let mut datagrams = std::array::from_fn::<_, 8, _>(|_| Datagram::default());
    let mut frames = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(poll_collect(&second, &mut datagrams, &mut frames, &mut cx), Poll::Ready(Ok(n)) if n > 0));
    assert!(datagrams.iter().all(|p| datagram_metadata(p, Epoch::Data).is_none()));
    let initial = datagram_metadata(&datagrams[0], Epoch::Initial).unwrap();
    datagrams[0].packets.retain(|meta| meta.epoch() != Epoch::Initial);
    mature.spaces.initial.on_sent(initial.pn, initial.in_flight, Duration::from_secs(3));
    second.refresh(&mut datagrams, &mut frames);

    // The client's ACK of that CRYPTO flight selects the second path.
    let mut ack = AckFrame::new(initial.pn.try_into().unwrap(), 0u32.into(), 0u32.into(), vec![], None);
    let bytes = seal(
        LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"server00"), mature.peer_cid()).initial(vec![]),
        &keys(false).sealing,
        &ArcSentJournal::default(),
        [&mut ack],
    )
    .unwrap();
    receive_bytes(bytes, mature.spaces.initial.clone(), &paths, &second).await;
    assert_eq!((super::selection(&paths, &first), super::selection(&paths, &second)), (0, 1));
    assert!(matches!(super::borrow(&second), Poll::Ready(Some(cid)) if cid == mature.peer_cid()));

    // Publish Data only after the server has completed TLS.
    paths.progress.install_data(mature.spaces.data.clone());
    assert!(paths.spaces.get(Epoch::Data).is_some());
    assert!(super::borrow(&first).is_pending());
    assert!(matches!(super::borrow(&second),
        Poll::Ready(Some(cid)) if cid == mature.peer_cid()));
    mature.spaces.handshake.crypto.writer().write_all(b"remaining handshake").await.unwrap();
    assert!(
        matches!(poll_collect(&second, &mut datagrams, &mut frames, &mut cx), Poll::Ready(Ok(n)) if n > 0),
        "the selected path must have its CID before Data is published"
    );
    assert!(datagrams.iter().any(|p| datagram_metadata(p, Epoch::Handshake).is_some()));
    assert!(datagrams.iter().any(|p| datagram_metadata(p, Epoch::Data).is_some()));
    second.refresh(&mut datagrams, &mut frames);
    paths.retire_all();
}

#[tokio::test(start_paused = true)]
async fn handshake_packets_update_shared_idle_and_only_effective_payload_starts_heartbeat() {
    use qbase::{
        frame::CryptoFrame,
        packet::{GetType, Package, assemble::Metadata},
        time::heartbeat::ArcHeartbeat,
    };
    use tokio::time::Instant;

    for epoch in [Epoch::Initial, Epoch::Handshake] {
        for kind in 0..3 {
            let paths = crate::common::initial_paths_with_timeouts(
                Role::Server,
                ConnectionId::from_slice(b"localcid"),
                ConnectionId::from_slice(b"original"),
                keys(true),
                Duration::from_secs(5),
                Duration::from_secs(60),
                crate::common::handshake_facts(Role::Server, true),
            );
            let link = Link::new("127.0.0.1:30001".parse().unwrap(), "127.0.0.1:30002".parse().unwrap());
            let path = crate::common::registered_path(
                &paths,
                Path::new(
                    paths.cid_registry.remote.apply_dcid(),
                    link.into(),
                    paths.progress.facts(),
                    paths.mpbuf_states.clone(),
                    paths.spaces.clone(),
                    paths.resenders.clone(),
                    ArcHeartbeat::new(),
                    paths.terminator.clone(),
                    paths.progress.clone(),
                ),
            );
            paths.entries.lock().unwrap().insert(path.pathway, path.clone());
            let space = Arc::new(Space::new(
                epoch,
                Default::default(),
                ArcKeys::new(Arc::new(keys(true))),
                paths.progress.facts(),
                paths.mpbuf_states.clone(),
            ));
            let pn = space.next_pn().0;
            let header = LongHeaderBuilder::with_cid(Default::default(), Default::default());
            let packet_type = if epoch == Epoch::Initial {
                header.initial(vec![]).get_type()
            } else {
                header.handshake().get_type()
            };
            space.sent_journal.on_sealed(pn, None, 0, Metadata::new(packet_type), []);
            space.on_sent(pn, false, Duration::from_secs(3));
            let mut ack = AckFrame::new(0u32.into(), 0u32.into(), 0u32.into(), vec![], None);
            let mut ping = PingFrame;
            let mut crypto = (CryptoFrame::new(0u32.into(), 1u32.into()), b"x".as_slice());
            let source: &mut dyn for<'b> Package<&'b mut [u8]> = match kind {
                0 => &mut ack,
                1 => &mut ping,
                _ => &mut crypto,
            };
            let header = LongHeaderBuilder::with_cid(ConnectionId::from_slice(b"localcid"), ConnectionId::from_slice(b"peercid0"));
            let peer = keys(false);
            let journal = ArcSentJournal::default();
            let bytes = if epoch == Epoch::Initial {
                seal(header.initial(vec![]), &peer.sealing, &journal, [source])
            } else {
                seal(header.handshake(), &peer.sealing, &journal, [source])
            }
            .unwrap();
            let start = Instant::now();
            receive_bytes(bytes, space, &paths, &path).await;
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
}

#[tokio::test(start_paused = true)]
async fn blocked_receivers_and_tick_wait_until_termination() {
    let paths = crate::common::initial_paths(
        Role::Server,
        ConnectionId::from_slice(b"localcid"),
        ConnectionId::from_slice(b"original"),
        keys(true),
    );
    let space = crate::common::initial_space(&paths.spaces);
    let terminator = paths.terminator.clone();
    let (_initial_tx, initial_rx) = tokio::sync::mpsc::channel(1);
    let (_handshake_tx, handshake_rx) = tokio::sync::mpsc::channel(1);
    let exponent = Arc::new(std::sync::atomic::AtomicU8::new(3));
    let first = tokio::spawn(recv_ih_pkt_and_deliver_frames::<qbase::packet::InitialHeader>(
        (initial_rx, exponent.clone(), None),
        space.clone(),
        paths.clone(),
    ));
    let second = tokio::spawn(recv_ih_pkt_and_deliver_frames::<qbase::packet::HandshakeHeader>(
        (handshake_rx, exponent, None),
        space.clone(),
        paths.clone(),
    ));
    let tick = tokio::spawn(crate::receiving::tick(paths));
    terminator.close(crate::CloseReason::Internal(QuicError::with_default_fty(ErrorKind::Internal, "closed")), Duration::from_secs(1));
    tokio::task::yield_now().await;
    assert!(!first.is_finished());
    assert!(!second.is_finished());
    assert!(!tick.is_finished());
    assert!(space.keys.get().is_ok());
    assert!(tokio::io::AsyncReadExt::read(&mut space.crypto.reader(), &mut [0; 1]).await.is_err());
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::time::timeout(Duration::from_millis(1), async {
        first.await.unwrap();
        second.await.unwrap();
        tick.await.unwrap();
    })
    .await
    .unwrap();
    assert!(futures::poll!(std::pin::pin!(terminator)).is_ready());
}
