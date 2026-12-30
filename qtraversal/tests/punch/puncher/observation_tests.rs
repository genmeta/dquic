use std::{
    collections::HashMap,
    future::pending,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::BytesMut;
use qbase::{
    frame::{Frame, NewCandidateFrame, PunchDoneFrame, PunchHelloFrame, PunchMeNowFrame, ReliableFrame, io::SendFrame},
    net::{
        NatType,
        addr::EndpointAddr,
        route::{Link, Pathway, Scope, Scopes},
    },
    packet::assemble::Package,
};
use qprotocol::{ArcAddrBook, Dock, EphemeralSocket, QuicProtocol, UdpSocket, addr_book::Candidate};
use qtraversal::punch::{ArcPuncher, PunchPacketEncoder};
use tokio::sync::{Notify, mpsc, oneshot};

#[derive(Clone, Default)]
struct Frames(Arc<Mutex<Vec<ReliableFrame>>>, Arc<Notify>);

impl SendFrame<ReliableFrame> for Frames {
    fn send_frame<I: IntoIterator<Item = ReliableFrame>>(&self, frames: I) {
        self.0.lock().unwrap().extend(frames);
        self.1.notify_one();
    }
}

impl Frames {
    fn snapshot(&self) -> Vec<ReliableFrame> {
        self.0.lock().unwrap().clone()
    }

    // Reconstruct what a peer has been told from the public reliable queue.
    fn advertised(&self) -> Vec<NewCandidateFrame> {
        let mut addresses = HashMap::new();
        for frame in self.snapshot() {
            match frame {
                ReliableFrame::NewCandidate(frame) => {
                    addresses.insert(frame.sequence(), frame);
                }
                ReliableFrame::RetireCandidate(frame) => {
                    addresses.remove(&frame.seq_num);
                }
                _ => {}
            }
        }
        addresses.into_values().collect()
    }

    async fn wait_for(&self, count: usize) -> Vec<ReliableFrame> {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let changed = self.1.notified();
                let frames = self.snapshot();
                if frames.len() >= count {
                    return frames;
                }
                changed.await;
            }
        })
        .await
        .expect("address events must reach the reliable queue")
    }
}

#[derive(Clone)]
struct Encoder;

impl PunchPacketEncoder for Encoder {
    fn encode_probe<P>(&self, _: P) -> io::Result<BytesMut>
    where
        P: for<'b> Package<&'b mut [u8]>,
    {
        Ok(BytesMut::from(&b"probe"[..]))
    }
}

struct Binding {
    _owner: EphemeralSocket,
    socket: Arc<UdpSocket>,
    registered: Vec<EndpointAddr>,
}

impl Binding {
    fn new() -> Self {
        let bound = "127.0.0.1:0".parse().unwrap();
        Dock::global().with_socket_factory(Arc::new(|addr| UdpSocket::bind(addr, crate::common::loopback_ifindex())));
        let owner = Dock::global().ephemeral_socket(bound).unwrap();
        let socket = owner.socket().clone();
        let endpoint = EndpointAddr::direct(socket.address());
        Self { socket, registered: vec![endpoint], _owner: owner }
    }

    fn bound(&self) -> SocketAddr {
        self.socket.address()
    }
    fn inner(&self) -> EndpointAddr {
        self.bound().into()
    }
    fn outer(&self, ip: [u8; 4]) -> EndpointAddr {
        EndpointAddr::direct((ip, self.bound().port()).into())
    }

    fn register(&mut self, endpoint: EndpointAddr) {
        if !self.registered.contains(&endpoint) {
            QuicProtocol::global().register(endpoint, &self.socket).unwrap();
            self.registered.push(endpoint);
        }
    }

    fn publish(&mut self, book: &ArcAddrBook, endpoint: EndpointAddr) {
        self.register(endpoint);
        book.add_sock_addr(self.bound());
        book.add_endpoint_addr(self.bound(), endpoint).unwrap();
    }
}

fn attach(book: &ArcAddrBook) -> mpsc::UnboundedReceiver<Candidate> {
    let (sender, receiver) = mpsc::unbounded_channel();
    book.attach_puncher(sender);
    receiver
}

#[tokio::test]
async fn replay_advertises_explicit_candidates_and_refreshes_each_link() {
    let book = ArcAddrBook::new();
    let mut binding = Binding::new();
    let inner = binding.inner();
    let outer = binding.outer([8, 8, 4, 4]);
    let alias = binding.outer([8, 8, 8, 8]);
    for endpoint in [inner, outer, alias] {
        binding.publish(&book, endpoint);
    }
    book.add_candidate(Link::new(binding.bound(), inner.addr()), NatType::FullCone);
    let frames = Frames::default();
    let puncher = ArcPuncher::new(frames.clone(), Encoder);
    puncher.set_candidate_limits(2, 2);
    let (close, closed) = oneshot::channel::<()>();
    let task = puncher.observe_candidates(attach(&book), Scopes::ALL, closed);
    assert!(matches!(frames.snapshot().as_slice(), [ReliableFrame::NewCandidate(frame)]
        if **frame == inner.addr() && frame.nat_type() == NatType::FullCone && frame.tier() == 0));
    for endpoint in [outer, alias] {
        let link = Link::new(binding.bound(), endpoint.addr());
        assert_eq!(book.try_get_nat_type(link), None);
        assert!(book.add_candidate(link, NatType::RestrictedCone));
        assert!(!book.add_candidate(link, NatType::RestrictedCone));
    }
    assert_eq!(frames.wait_for(3).await.len(), 3);
    for endpoint in [outer, alias] {
        book.add_candidate(Link::new(binding.bound(), endpoint.addr()), NatType::Symmetric);
    }
    assert_eq!(frames.wait_for(7).await.len(), 7);
    let locals = frames.advertised();
    assert_eq!(locals.iter().filter(|frame| frame.nat_type() == NatType::FullCone).count(), 1);
    assert_eq!(locals.iter().filter(|frame| frame.nat_type() == NatType::Symmetric).count(), 2);
    close.send(()).unwrap();
    task.await.unwrap();
    book.del_candidate(Link::new(binding.bound(), outer.addr()));
    assert_eq!(frames.snapshot().len(), 7);
    assert!(Dock::global().find_socket(binding.bound()).is_some());
}

#[tokio::test]
async fn endpoint_withdrawal_is_independent_and_socket_withdrawal_removes_all_links() {
    let book = ArcAddrBook::new();
    let mut binding = Binding::new();
    let inner = binding.inner();
    let outer = binding.outer([8, 8, 4, 4]);
    let alias = binding.outer([8, 8, 8, 8]);
    for endpoint in [inner, outer, alias] {
        binding.publish(&book, endpoint);
        book.add_candidate(Link::new(binding.bound(), endpoint.addr()), NatType::RestrictedCone);
    }
    let frames = Frames::default();
    let puncher = ArcPuncher::new(frames.clone(), Encoder);
    puncher.set_candidate_limits(8, 8);
    let (close, closed) = oneshot::channel::<()>();
    let task = puncher.observe_candidates(attach(&book), Scopes::ALL, closed);
    assert_eq!(frames.snapshot().len(), 3);
    book.del_endpoint_addr(outer);
    assert_eq!(frames.advertised().len(), 3, "endpoint withdrawal does not remove a candidate");
    book.del_candidate(Link::new(binding.bound(), outer.addr()));
    frames.wait_for(4).await;
    assert_eq!(frames.advertised().len(), 2);
    let replacement = binding.outer([142, 250, 1, 1]);
    binding.publish(&book, replacement);
    book.del_endpoint_addr(alias);
    book.del_candidate(Link::new(binding.bound(), alias.addr()));
    book.add_candidate(Link::new(binding.bound(), replacement.addr()), NatType::RestrictedCone);
    let recorded = frames.wait_for(6).await;
    assert!(matches!(&recorded[4..], [ReliableFrame::RetireCandidate(_), ReliableFrame::NewCandidate(frame)]
        if **frame == replacement.addr() && frame.nat_type() == NatType::RestrictedCone));
    book.del_sock_addr(binding.bound());
    frames.wait_for(8).await;
    assert!(frames.advertised().is_empty());
    assert_eq!(book.try_get_nat_type(Link::new(binding.bound(), replacement.addr())), None);
    binding.publish(&book, outer);
    assert_eq!(frames.snapshot().len(), 8, "reusing a socket does not inherit old candidates");
    book.add_candidate(Link::new(binding.bound(), outer.addr()), NatType::FullCone);
    let recorded = frames.wait_for(9).await;
    assert!(matches!(recorded.last(), Some(ReliableFrame::NewCandidate(frame)) if frame.nat_type() == NatType::FullCone));
    close.send(()).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn observer_filters_scopes_and_ignores_endpoints_without_candidates() {
    let book = ArcAddrBook::new();
    let mut binding = Binding::new();
    let outer = binding.outer([8, 8, 4, 4]);
    binding.publish(&book, outer);
    book.add_candidate(Link::new(binding.bound(), binding.bound()), NatType::FullCone);
    let frames = Frames::default();
    let puncher = ArcPuncher::new(frames.clone(), Encoder);
    puncher.set_candidate_limits(2, 2);
    let task = puncher.observe_candidates(attach(&book), Scope::External.into(), pending::<()>());
    assert!(frames.snapshot().is_empty());
    book.del_endpoint_addr(outer);
    let link = Link::new(binding.bound(), outer.addr());
    book.add_candidate(link, NatType::RestrictedCone);
    frames.wait_for(1).await;
    assert_eq!(frames.advertised().len(), 1, "candidate observation does not read endpoints");
    book.del_candidate(link);
    frames.wait_for(2).await;
    drop(book);
    task.await.unwrap();
    assert!(frames.advertised().is_empty());
}

#[tokio::test]
async fn advertised_alias_keeps_the_bound_address_for_temporary_probes() {
    let mut binding = Binding::new();
    let book = ArcAddrBook::new();
    let outer = binding.outer([8, 8, 4, 4]);
    binding.publish(&book, outer);
    book.add_candidate(Link::new(binding.bound(), outer.addr()), NatType::Symmetric);
    let puncher = ArcPuncher::new(Frames::default(), Encoder);
    puncher.set_candidate_limits(2, 2);
    let (close, closed) = oneshot::channel::<()>();
    let task = puncher.observe_candidates(attach(&book), Scope::External.into(), closed);
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = peer.local_addr().unwrap();
    puncher.recv_punch_me_now(Pathway::new(outer, remote.into()), PunchMeNowFrame::new(9, 0, remote, 0, NatType::RestrictedPort));
    let mut bytes = [0; 32];
    let (size, source) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut bytes)).await.unwrap().unwrap();
    assert_eq!(&bytes[..size], b"probe");
    assert_eq!(source.ip(), binding.bound().ip());
    assert_ne!(source.port(), binding.bound().port(), "predictor must use a temporary socket");
    let probe = Dock::global().find_socket(source).expect("temporary probe socket is registered");
    assert_eq!(probe.ifindex(), binding.socket.ifindex(), "the factory must select the same interface for the source IP");
    puncher.abort_transactions();
    close.send(()).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn passive_probe_ignores_a_ula_target_on_a_non_ula_socket() {
    let owner = Dock::global().ephemeral_socket("[::1]:0".parse().unwrap()).unwrap();
    let bound = owner.socket().address();
    let encoder = super::support::Encoder::default();
    let puncher = ArcPuncher::new(Frames::default(), encoder.clone());
    puncher.set_candidate_limits(2, 2);
    puncher.on_local_added(Link::new(bound, bound), 0, NatType::FullCone);
    let peer = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    let remote = peer.local_addr().unwrap();
    let path = Pathway::new(bound.into(), remote.into());
    let ula = "[fd00::1]:443".parse().unwrap();
    puncher.recv_punch_me_now(path, PunchMeNowFrame::new(9, 0, ula, 0, NatType::FullCone));
    tokio::task::yield_now().await;
    assert!(encoder.hellos().is_empty());
    puncher.recv_punch_me_now(path, PunchMeNowFrame::new(9, 0, remote, 0, NatType::FullCone));
    encoder.wait_for_hello(|_| true).await;
    puncher.abort_transactions();
}

#[tokio::test]
async fn alias_probes_use_the_actual_socket_source_address() {
    let book = ArcAddrBook::new();
    let mut binding = Binding::new();
    let outer = binding.outer([8, 8, 4, 4]);
    binding.publish(&book, outer);
    book.add_candidate(Link::new(binding.bound(), outer.addr()), NatType::RestrictedCone);
    let puncher = ArcPuncher::new(Frames::default(), Encoder);
    puncher.set_candidate_limits(2, 2);
    let (close, closed) = oneshot::channel::<()>();
    let observer = puncher.observe_candidates(attach(&book), Scope::External.into(), closed);
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = peer.local_addr().unwrap();
    puncher.recv_punch_me_now(Pathway::new(outer, remote.into()), PunchMeNowFrame::new(9, 0, remote, 0, NatType::FullCone));
    let mut bytes = [0; 32];
    let (size, source) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut bytes)).await.unwrap().unwrap();
    assert_eq!(&bytes[..size], b"probe");
    assert_eq!(source, binding.bound());
    puncher.abort_transactions();
    close.send(()).unwrap();
    observer.await.unwrap();
}

#[tokio::test]
async fn nat_refresh_stops_old_probes_and_allows_new_address_transactions() {
    async fn receive_hello(peer: &tokio::net::UdpSocket, local: u32, remote: u32) -> PunchHelloFrame {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let mut bytes = [0; 128];
                let (len, _) = peer.recv_from(&mut bytes).await.unwrap();
                for frame in super::support::decode(BytesMut::from(&bytes[..len])) {
                    if let Frame::PunchHello(hello) = frame
                        && hello.local_seq() == local
                        && hello.remote_seq() == remote
                    {
                        return hello;
                    }
                }
            }
        })
        .await
        .expect("requested address pair must send a HELLO")
    }

    let book = ArcAddrBook::new();
    let mut binding = Binding::new();
    let outer = binding.outer([8, 8, 4, 4]);
    binding.publish(&book, outer);
    book.add_candidate(Link::new(binding.bound(), outer.addr()), NatType::RestrictedCone);
    let frames = Frames::default();
    let encoder = super::support::Encoder::default();
    let puncher = ArcPuncher::new(frames.clone(), encoder.clone());
    puncher.set_candidate_limits(2, 2);
    let (close, closed) = oneshot::channel::<()>();
    let observer = puncher.observe_candidates(attach(&book), Scope::External.into(), closed);
    let old_seq = u32::try_from(frames.advertised()[0].sequence().inner()).unwrap();
    let active_peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let finished_peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (peer, remote_seq, finish) in [(&active_peer, 10, false), (&finished_peer, 11, true)] {
        let remote = peer.local_addr().unwrap();
        puncher
            .recv_punch_me_now(Pathway::new(outer, remote.into()), PunchMeNowFrame::new(remote_seq, old_seq, remote, 0, NatType::FullCone));
        let hello = receive_hello(peer, old_seq, remote_seq).await;
        if finish {
            puncher.recv_punch_done(Link::new(binding.bound(), remote), PunchDoneFrame::respond_to(&hello));
        }
    }
    // Establish real completed history, instead of inserting a private map entry.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let finished_count = encoder.hellos().iter().filter(|(_, hello)| hello.remote_seq() == 11).count();
    assert_eq!(finished_count, 1, "DONE stops the completed peer's retries");
    let remote = finished_peer.local_addr().unwrap();
    puncher.recv_punch_me_now(Pathway::new(outer, remote.into()), PunchMeNowFrame::new(11, old_seq, remote, 0, NatType::FullCone));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        encoder.hellos().iter().filter(|(_, hello)| hello.remote_seq() == 11).count(),
        finished_count,
        "completed old pair suppresses replay"
    );

    book.add_candidate(Link::new(binding.bound(), outer.addr()), NatType::Dynamic);
    let recorded = frames.wait_for(3).await;
    let [ReliableFrame::RetireCandidate(removed), ReliableFrame::NewCandidate(added)] = &recorded[1..] else {
        panic!("NAT refresh withdraws the old address and advertises its replacement");
    };
    assert_eq!(removed.seq_num.inner(), u64::from(old_seq));
    assert_eq!(**added, outer.addr());
    assert_eq!(added.nat_type(), NatType::Dynamic);
    let new_seq = u32::try_from(added.sequence().inner()).unwrap();
    assert_ne!(new_seq, old_seq);
    let old_count = encoder.hellos().iter().filter(|(_, hello)| hello.local_seq() == old_seq).count();

    for (peer, remote_seq) in [(&active_peer, 10), (&finished_peer, 11)] {
        let remote = peer.local_addr().unwrap();
        let path = Pathway::new(outer, remote.into());
        // An obsolete request cannot resurrect the retired address.
        puncher.recv_punch_me_now(path, PunchMeNowFrame::new(remote_seq, old_seq, remote, 0, NatType::FullCone));
        puncher.recv_punch_me_now(path, PunchMeNowFrame::new(remote_seq, new_seq, remote, 0, NatType::FullCone));
        let hello = receive_hello(peer, new_seq, remote_seq).await;
        puncher.recv_punch_done(Link::new(binding.bound(), remote), PunchDoneFrame::respond_to(&hello));
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        encoder.hellos().iter().filter(|(_, hello)| hello.local_seq() == old_seq).count(),
        old_count,
        "refresh cancels the old live probe, and old requests stay invalid"
    );
    close.send(()).unwrap();
    observer.await.unwrap();
    puncher.abort_transactions();
}
