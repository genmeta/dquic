#[cfg(target_os = "linux")]
mod network_tests;
mod observation_tests;
mod support;
mod transaction_tests;

use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::BytesMut;
use qbase::{
    error::ErrorKind,
    frame::{AddAddressFrame, NewCandidateFrame, PunchDoneFrame, PunchHelloFrame, ReliableFrame, io::SendFrame},
    net::{
        NatType,
        route::{Link, Scopes},
    },
    packet::assemble::Package,
    param::{ArcParameters, ClientParameters, ParameterId, ServerParameters},
    role::Role,
};
use qprotocol::{ArcAddrBook, Dock};
use qtraversal::punch::{ArcPuncher, PunchPacketEncoder};

#[derive(Clone, Default)]
struct RecordedFrames(Arc<Mutex<Vec<ReliableFrame>>>);

impl SendFrame<ReliableFrame> for RecordedFrames {
    fn send_frame<I: IntoIterator<Item = ReliableFrame>>(&self, iter: I) {
        self.0.lock().unwrap().extend(iter);
    }
}

#[derive(Clone)]
struct UnusedEncoder;

impl PunchPacketEncoder for UnusedEncoder {
    fn encode_probe<P>(&self, _: P) -> io::Result<BytesMut>
    where
        P: for<'b> Package<&'b mut [u8]>,
    {
        unreachable!("this test only sends reliable address frames")
    }
}

#[tokio::test]
async fn pending_puncher_does_not_announce_candidates_or_answer_hello() {
    let frames = RecordedFrames::default();
    let puncher = ArcPuncher::new(frames.clone(), UnusedEncoder);
    let params = ArcParameters::new(Role::Client, Arc::default(), Arc::new(ServerParameters::new())).with_remembered(Some(Arc::default()));
    puncher.negotiate(&params);
    let link = Link::new("127.0.0.1:5000".parse().unwrap(), "127.0.0.1:6000".parse().unwrap());
    let book = ArcAddrBook::global();
    book.add_candidate(link, NatType::RestrictedCone);
    let (close, closed) = tokio::sync::oneshot::channel();
    let observer = puncher.observe_addr_book(Scopes::ALL, closed);
    tokio::pin!(observer);
    assert!(tokio::time::timeout(Duration::ZERO, &mut observer).await.is_err());
    puncher.on_local_added(link, 0, NatType::FullCone);
    puncher.recv_punch_hello(link.into(), link, PunchHelloFrame::new(1, 2, 3));
    puncher.recv_retire_candidate(100);
    let current = NewCandidateFrame::new(0u32.into(), 0u32.into(), link.dst, 0u32.into(), NatType::FullCone);
    assert_eq!(puncher.recv_new_candidate(current).unwrap_err().kind(), ErrorKind::ProtocolViolation);
    assert!(tokio::time::timeout(Duration::ZERO, puncher.wait_for_candidates()).await.is_err());
    assert!(frames.0.lock().unwrap().is_empty());

    book.add_candidate(link, NatType::FullCone);
    let legacy = AddAddressFrame::new(101, link.dst, 0, NatType::FullCone);
    puncher.recv_add_address(legacy).unwrap();
    assert!(tokio::time::timeout(Duration::ZERO, puncher.wait_for_candidates()).await.unwrap());
    assert!(tokio::time::timeout(Duration::ZERO, &mut observer).await.is_err());
    puncher.recv_add_address(legacy).unwrap();
    book.del_candidate(link);
    assert!(tokio::time::timeout(Duration::ZERO, &mut observer).await.is_err());
    close.send(()).unwrap();
    observer.await.unwrap();
    assert!(matches!(frames.0.lock().unwrap().as_slice(),
        [ReliableFrame::AddAddress(frame), ReliableFrame::RetireCandidate(retire)]
        if frame.seq_num() == 0 && frame.nat_type() == NatType::FullCone && retire.seq_num.inner() == 0));
    assert_eq!(puncher.recv_new_candidate(current).unwrap_err().kind(), ErrorKind::ProtocolViolation);
}

#[tokio::test]
async fn explicit_limit_of_two_selects_current_only_when_both_endpoints_send_it() {
    let bound = "127.0.0.1:5000".parse().unwrap();
    for (client_limit, server_limit) in [(true, true), (false, true), (true, false), (false, false)] {
        let mut client = ClientParameters::new();
        let mut server = ServerParameters::new();
        client.set(ParameterId::EnableNatTraversal, true).unwrap();
        server.set(ParameterId::EnableNatTraversal, true).unwrap();
        if client_limit {
            client.set(ParameterId::ActiveCandidateLimit, 2u32).unwrap();
        }
        if server_limit {
            server.set(ParameterId::ActiveCandidateLimit, 2u32).unwrap();
        }
        for role in [Role::Client, Role::Server] {
            let frames = RecordedFrames::default();
            let puncher = ArcPuncher::new(frames.clone(), UnusedEncoder);
            puncher.negotiate(&ArcParameters::new(role, Arc::new(client.clone()), Arc::new(server.clone())));
            assert!(tokio::time::timeout(Duration::ZERO, puncher.wait_for_candidates()).await.unwrap());
            puncher.on_local_added(Link::new(bound, bound), 0, NatType::FullCone);
            let legacy = AddAddressFrame::new(100, bound, 0, NatType::FullCone);
            let current =
                |retire_prior_to: u32| NewCandidateFrame::new(2u32.into(), retire_prior_to.into(), bound, 0u32.into(), NatType::FullCone);
            if client_limit && server_limit {
                assert!(matches!(frames.0.lock().unwrap().as_slice(), [ReliableFrame::NewCandidate(_)]));
                assert_eq!(puncher.recv_add_address(legacy).unwrap_err().kind(), ErrorKind::ProtocolViolation);
                assert_eq!(puncher.recv_new_candidate(current(0)).unwrap_err().kind(), ErrorKind::ProtocolViolation);
                puncher.recv_new_candidate(current(1)).unwrap();
            } else {
                assert!(matches!(frames.0.lock().unwrap().as_slice(), [ReliableFrame::AddAddress(_)]));
                puncher.recv_add_address(legacy).unwrap();
                assert_eq!(puncher.recv_new_candidate(current(0)).unwrap_err().kind(), ErrorKind::ProtocolViolation);
            }
        }
    }
}

#[tokio::test]
async fn local_opt_out_or_a_peer_limit_alone_disables_traversal() {
    let mut client = ClientParameters::default();
    client.set(ParameterId::EnableNatTraversal, false).unwrap();
    let client = Arc::new(client);
    for role in [Role::Client, Role::Server] {
        let frames = RecordedFrames::default();
        let puncher = ArcPuncher::new(frames.clone(), UnusedEncoder);
        puncher.negotiate(&ArcParameters::new(role, client.clone(), Arc::default()));
        let link = Link::new("127.0.0.1:5000".parse().unwrap(), "127.0.0.1:6000".parse().unwrap());
        puncher.recv_add_address(AddAddressFrame::new(0, link.dst, 0, NatType::FullCone)).unwrap();
        puncher.recv_new_candidate(NewCandidateFrame::new(0u32.into(), 0u32.into(), link.dst, 0u32.into(), NatType::FullCone)).unwrap();
        puncher.on_local_added(link, 0, NatType::FullCone);
        puncher.recv_punch_hello(link.into(), link, PunchHelloFrame::new(1, 2, 3));
        assert!(!tokio::time::timeout(Duration::ZERO, puncher.wait_for_candidates()).await.unwrap());
        assert!(frames.0.lock().unwrap().is_empty());
    }
}

#[test]
fn local_addresses_are_announced_when_added_on_the_reliable_queue() {
    let frames = RecordedFrames::default();
    let puncher = ArcPuncher::new(frames.clone(), UnusedEncoder);
    puncher.set_candidate_limits(2, 2);
    let link = Link::new("127.0.0.1:5000".parse().unwrap(), "198.51.100.1:5000".parse().unwrap());
    puncher.on_local_added(link, 1, NatType::RestrictedCone);
    assert!(matches!(
        frames.0.lock().unwrap().as_slice(),
        [ReliableFrame::NewCandidate(frame)] if frame.sequence() == 0
    ));
    puncher.on_local_removed(link);
    assert!(matches!(
        frames.0.lock().unwrap().last(),
        Some(ReliableFrame::RetireCandidate(frame)) if frame.seq_num.inner() == 0
    ));
}

#[tokio::test]
async fn adding_another_default_group_binding_probes_that_specific_socket() {
    let first = Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let second = Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let first_addr = first.socket().address();
    let second_addr = second.socket().address();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let puncher = ArcPuncher::new(RecordedFrames::default(), support::Encoder::default());
    puncher.set_candidate_limits(2, 2);
    puncher.on_local_added(Link::new(first_addr, first_addr), 0, NatType::FullCone);
    puncher
        .recv_new_candidate(NewCandidateFrame::new(9u32.into(), 9u32.into(), peer.local_addr().unwrap(), 0u32.into(), NatType::FullCone))
        .unwrap();
    puncher.on_local_added(Link::new(second_addr, second_addr), 0, NatType::FullCone);
    let mut received = std::collections::HashSet::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while received.len() < 2 {
            let mut bytes = [0; 128];
            let (len, source) = peer.recv_from(&mut bytes).await.unwrap();
            let qbase::frame::Frame::PunchHello(hello) = support::decode(BytesMut::from(&bytes[..len])).remove(0) else {
                panic!("expected HELLO");
            };
            assert_eq!(hello.remote_seq(), 9);
            assert_eq!(
                source,
                if hello.local_seq() == 0 {
                    first_addr
                } else {
                    second_addr
                }
            );
            received.insert(hello.local_seq());
        }
    })
    .await
    .expect("both bindings must send their own probe");
    assert_eq!(received, [0, 1].into_iter().collect());
    puncher.abort_transactions();
}

#[tokio::test]
async fn unsolicited_direct_hello_gets_a_reliable_done_response() {
    let frames = RecordedFrames::default();
    let puncher = ArcPuncher::new(frames.clone(), UnusedEncoder);
    puncher.set_candidate_limits(2, 2);
    let link = Link::new("127.0.0.1:5000".parse().unwrap(), "127.0.0.1:6000".parse().unwrap());
    let hello = PunchHelloFrame::new(1, 2, 3);
    puncher.recv_punch_hello(link.into(), link, hello);
    assert!(matches!(
        frames.0.lock().unwrap().as_slice(),
        [ReliableFrame::PunchDone(done)] if *done == PunchDoneFrame::respond_to(&hello)
    ));
}
