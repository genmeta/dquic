use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};

use ddns::{AddrByIp, AddrResult, HostId};
use futures::{FutureExt, channel::mpsc, stream};
use qbase::{
    cid::ConnectionId,
    error::ErrorKind,
    net::{addr::EndpointAddr, route::Pathway},
    role::Role,
};
use qprotocol::{ArcAddrBook, Dock, EphemeralSocket, QuicProtocol, UdpSocket};

use crate::{Error, Paths, lifecycle::client::resolve_name_and_match_path};

// Discovery uses the global directory; serialize fixtures and withdraw their sockets on drop.
pub(super) static DISCOVERY_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn batch(ip: Option<IpAddr>, peer: EndpointAddr) -> HashMap<HostId, AddrByIp> {
    let result = AddrResult { addresses: vec![peer], expire_at: None };
    HashMap::from([(HostId::new(true, 0u8.into()), AddrByIp::from([(ip, result)]))])
}

#[tokio::test(start_paused = true)]
async fn dns_records_are_consumed_in_order_without_delaying_relays() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let book = ArcAddrBook::global();
    let local = LocalSocket::new();
    let public = EndpointAddr::direct("8.8.8.8:41000".parse().unwrap());
    book.add_endpoint_addr(local.0.address(), public).unwrap();
    QuicProtocol::global().register(public, &local.0).unwrap();
    let local_relay = EndpointAddr::mediate("127.0.0.1:20003".parse().unwrap(), public.addr());
    book.add_endpoint_addr(local.0.address(), local_relay).unwrap();
    QuicProtocol::global().register(local_relay, &local.0).unwrap();
    let paths = paths();
    let direct = EndpointAddr::direct("127.0.0.1:8443".parse().unwrap());
    let relay = EndpointAddr::mediate("127.0.0.1:20002".parse().unwrap(), direct.addr());
    let (send, records) = mpsc::unbounded();
    let mut discovery = Box::pin(resolve_name_and_match_path(&paths, "example.test:8443", records));
    send.unbounded_send(batch(None, relay)).unwrap();
    assert!(futures::poll!(&mut discovery).is_pending());
    assert!(paths.entries.lock().unwrap().contains_key(&Pathway::new(local_relay, relay)));
    assert!(!paths.entries.lock().unwrap().contains_key(&Pathway::new(public, relay)));
    assert_eq!(paths.entries.lock().unwrap().len(), 1);
    assert!(!paths.entries.lock().unwrap().contains_key(&Pathway::new(local.endpoint(), direct)));
    send.unbounded_send(batch(None, direct)).unwrap();
    assert!(futures::poll!(&mut discovery).is_pending());
    assert!(paths.entries.lock().unwrap().contains_key(&Pathway::new(local.endpoint(), direct)));
    assert!(!paths.entries.lock().unwrap().contains_key(&Pathway::new(public, direct)));
    assert!(paths.entries.lock().unwrap().contains_key(&Pathway::new(local_relay, relay)));
    assert!(!paths.entries.lock().unwrap().contains_key(&Pathway::new(local_relay, direct)));
    assert_eq!(paths.entries.lock().unwrap().len(), 2);
    drop(send);
    discovery.await.unwrap();
    crate::common::retire_all(&paths);
}

#[tokio::test(start_paused = true)]
async fn relay_only_dns_creates_a_path_without_waiting() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let book = ArcAddrBook::global();
    let local = LocalSocket::new();
    let public = EndpointAddr::direct("8.8.8.8:42000".parse().unwrap());
    book.add_endpoint_addr(local.0.address(), public).unwrap();
    QuicProtocol::global().register(public, &local.0).unwrap();
    let local_relay = EndpointAddr::mediate("127.0.0.1:20003".parse().unwrap(), public.addr());
    book.add_endpoint_addr(local.0.address(), local_relay).unwrap();
    QuicProtocol::global().register(local_relay, &local.0).unwrap();
    let paths = paths();
    let relay = EndpointAddr::mediate("127.0.0.1:20002".parse().unwrap(), "127.0.0.1:8443".parse().unwrap());
    resolve_name_and_match_path(&paths, "example.test:8443", stream::iter([batch(None, relay)]))
        .now_or_never()
        .expect("relay-only discovery must not wait for a timer")
        .unwrap();
    assert!(paths.entries.lock().unwrap().contains_key(&Pathway::new(local_relay, relay)));
    assert!(!paths.entries.lock().unwrap().contains_key(&Pathway::new(public, relay)));
    assert_eq!(paths.entries.lock().unwrap().len(), 1);
    crate::common::retire_all(&paths);
}

#[tokio::test(start_paused = true)]
async fn relay_only_dns_without_a_local_relay_reports_no_viable_path() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let book = ArcAddrBook::global();
    let local = LocalSocket::new();
    let public = EndpointAddr::direct("8.8.8.8:43000".parse().unwrap());
    book.add_endpoint_addr(local.0.address(), public).unwrap();
    QuicProtocol::global().register(public, &local.0).unwrap();
    let paths = paths();
    let relay = EndpointAddr::mediate("127.0.0.1:20002".parse().unwrap(), "127.0.0.1:8443".parse().unwrap());
    let error = resolve_name_and_match_path(&paths, "example.test:8443", stream::iter([batch(None, relay)]))
        .now_or_never()
        .expect("relay-only discovery must not wait for a timer")
        .unwrap_err();
    assert!(matches!(error, Error::Quic(error) if error.kind() == ErrorKind::NoViablePath));
    assert!(paths.entries.lock().unwrap().is_empty());
}

fn paths() -> Arc<Paths> {
    let keys = qtls::default_provider()
        .cipher_suites
        .iter()
        .find_map(|suite| suite.tls13().and_then(|suite| suite.quic_suite()))
        .unwrap()
        .keys(b"original", tls_backend::Side::Client, tls_backend::quic::Version::V1)
        .into();
    crate::common::initial_paths_with_timeouts(
        Role::Client,
        ConnectionId::from_slice(b"clientid"),
        ConnectionId::from_slice(b"original"),
        keys,
        Duration::ZERO,
        Duration::ZERO,
        crate::common::handshake_facts(Role::Client, true),
    )
}

struct LocalSocket(Arc<UdpSocket>, Option<EphemeralSocket>);

impl LocalSocket {
    fn new() -> Self {
        Dock::global().with_socket_factory(Arc::new(|addr| UdpSocket::bind(addr, crate::common::loopback_ifindex())));
        let owner = Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let socket = owner.socket().clone();
        let bound = socket.address();
        ArcAddrBook::global().add_sock_addr(bound);
        Self(socket, Some(owner))
    }

    fn endpoint(&self) -> EndpointAddr {
        EndpointAddr::direct(self.0.address())
    }
}

impl Drop for LocalSocket {
    fn drop(&mut self) {
        ArcAddrBook::global().del_sock_addr(self.0.address());
        self.1.take();
    }
}

#[tokio::test]
async fn streaming_dns_pairs_each_record_with_the_current_book_and_deduplicates_paths() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let first = LocalSocket::new();
    let paths = paths();
    let (send, records) = mpsc::unbounded();
    let mut discovery = Box::pin(resolve_name_and_match_path(&paths, "example.test:8443", records));
    send.unbounded_send(batch(None, EndpointAddr::direct("[::1]:8443".parse().unwrap()))).unwrap();
    assert!(futures::poll!(&mut discovery).is_pending());
    assert!(paths.entries.lock().unwrap().is_empty());

    let peer = EndpointAddr::direct("127.0.0.1:8443".parse().unwrap());
    send.unbounded_send(batch(None, peer)).unwrap();
    assert!(futures::poll!(&mut discovery).is_pending());
    let original = paths.entries.lock().unwrap().get(&Pathway::new(first.endpoint(), peer)).cloned().unwrap();

    let second = LocalSocket::new();
    send.unbounded_send(batch(None, peer)).unwrap();
    assert!(futures::poll!(&mut discovery).is_pending());
    assert_eq!(paths.entries.lock().unwrap().len(), 2);
    assert!(Arc::ptr_eq(&paths.entries.lock().unwrap().get(&original.pathway).cloned().unwrap(), &original));
    assert!(paths.entries.lock().unwrap().contains_key(&Pathway::new(second.endpoint(), peer)));
    drop(send);
    discovery.await.unwrap();
    crate::common::retire_all(&paths);
}

#[tokio::test]
async fn empty_and_failed_results_report_no_viable_path() {
    let _guard = DISCOVERY_TESTS.lock().await;
    for input in [vec![], vec![HashMap::new()]] {
        let paths = paths();
        let error = resolve_name_and_match_path(&paths, "example.test:8443", stream::iter(input)).await.unwrap_err();
        assert!(matches!(error, Error::Quic(error) if error.kind() == ErrorKind::NoViablePath));
        assert!(paths.entries.lock().unwrap().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn failed_lookup_does_not_report_an_error_when_a_path_already_exists() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let local = LocalSocket::new();
    let paths = paths();
    let peer = EndpointAddr::direct("127.0.0.1:8443".parse().unwrap());
    let path = paths.add_path(Pathway::new(local.endpoint(), peer));

    resolve_name_and_match_path(&paths, "example.test:8443", stream::empty()).await.unwrap();
    assert!(Arc::ptr_eq(&paths.entries.lock().unwrap().get(&path.pathway).cloned().unwrap(), &path));
    crate::common::retire_all(&paths);
}

#[tokio::test(start_paused = true)]
async fn discovery_completion_does_not_report_an_error_after_its_path_is_removed() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let local = LocalSocket::new();
    let paths = paths();
    let peer = EndpointAddr::direct("127.0.0.1:8443".parse().unwrap());
    let (send, records) = mpsc::unbounded();
    let mut discovery = Box::pin(resolve_name_and_match_path(&paths, "example.test:8443", records));
    send.unbounded_send(batch(None, peer)).unwrap();
    assert!(futures::poll!(&mut discovery).is_pending());
    let path = paths.entries.lock().unwrap().get(&Pathway::new(local.endpoint(), peer)).cloned().unwrap();
    assert!(paths.del_path(&path));
    assert!(paths.entries.lock().unwrap().is_empty());

    drop(send);
    discovery.await.unwrap();
    let error = paths.terminator.clone().await;
    assert!(
        matches!(&error, Error::Quic(error) if error.kind() == ErrorKind::NoViablePath && error.reason().starts_with("all paths ")),
        "{error:?}",
    );
    crate::common::retire_all(&paths);
}

#[tokio::test]
async fn dns_discovery_preserves_mdns_source_when_adding_paths() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let local = LocalSocket::new();
    let nic_ip = local.0.address().ip();
    let paths = paths();
    let (send, records) = mpsc::unbounded();
    let mut discovery = Box::pin(resolve_name_and_match_path(&paths, "example.test:8443", records));
    let peer = EndpointAddr::direct("127.0.0.1:8443".parse().unwrap());
    for ip in ["127.0.0.2".parse().unwrap(), "::1".parse().unwrap()] {
        send.unbounded_send(batch(Some(ip), peer)).unwrap();
        assert!(futures::poll!(&mut discovery).is_pending());
        assert!(paths.entries.lock().unwrap().is_empty());
    }
    send.unbounded_send(batch(Some(nic_ip), peer)).unwrap();
    assert!(futures::poll!(&mut discovery).is_pending());
    assert!(paths.entries.lock().unwrap().contains_key(&Pathway::new(local.endpoint(), peer)));
    assert_eq!(paths.entries.lock().unwrap().len(), 1);
    drop(send);
    discovery.await.unwrap();
    crate::common::retire_all(&paths);
}

#[tokio::test(start_paused = true)]
async fn loopback_dns_excludes_non_loopback_local_endpoints() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let book = ArcAddrBook::global();
    let local = LocalSocket::new();
    let bridge = EndpointAddr::direct("192.168.215.0:65096".parse().unwrap());
    // Publish a controlled private alias on a live socket to exercise selection
    // without creating a host bridge or changing the operating system's routes.
    book.add_endpoint_addr(local.0.address(), bridge).unwrap();
    QuicProtocol::global().register(bridge, &local.0).unwrap();
    let paths = paths();
    let peer = EndpointAddr::direct("127.0.0.1:8443".parse().unwrap());
    resolve_name_and_match_path(&paths, "example.test:8443", stream::iter([batch(None, peer)])).now_or_never().unwrap().unwrap();
    assert_eq!(paths.entries.lock().unwrap().len(), 1);
    assert!(paths.entries.lock().unwrap().contains_key(&Pathway::new(local.endpoint(), peer)));
    assert!(!paths.entries.lock().unwrap().contains_key(&Pathway::new(bridge, peer)));
    crate::common::retire_all(&paths);
}

#[tokio::test]
async fn discovery_creates_paths_without_a_registered_quic_endpoint() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let local = LocalSocket::new();
    let bound = local.0.address();
    QuicProtocol::global().unregister(local.endpoint(), &local.0);
    assert!(QuicProtocol::global().find_socket(local.endpoint()).is_none());
    let peer = EndpointAddr::direct("127.0.0.1:8443".parse().unwrap());
    for ip in [None, Some(bound.ip())] {
        let paths = paths();
        resolve_name_and_match_path(&paths, "example.test:8443", stream::iter([batch(ip, peer)]))
            .now_or_never()
            .expect("discovery creates the path without waiting for socket availability")
            .unwrap();
        assert!(paths.entries.lock().unwrap().contains_key(&Pathway::new(local.endpoint(), peer)));
        crate::common::retire_all(&paths);
    }
}

#[tokio::test(start_paused = true)]
async fn connection_pins_the_first_usable_host_across_batches() {
    let _guard = DISCOVERY_TESTS.lock().await;
    let local = LocalSocket::new();
    let paths = paths();
    let peer = |port| EndpointAddr::direct(("127.0.0.1".parse::<IpAddr>().unwrap(), port).into());
    let addresses = |port| AddrByIp::from([(None, AddrResult { addresses: vec![peer(port)], expire_at: None })]);
    let first = HostId::new(true, 1u8.into());
    let second = HostId::new(true, 2u8.into());
    let secondary = HostId::new(false, 0u8.into());
    let replies = stream::iter([
        HashMap::from([(first, AddrByIp::new()), (second, addresses(443)), (secondary, addresses(444))]),
        HashMap::from([(first, addresses(445)), (second, addresses(446))]),
    ]);
    resolve_name_and_match_path(&paths, "example.test", replies).await.unwrap();
    {
        let entries = paths.entries.lock().unwrap();
        assert_eq!(entries.len(), 2);
        for port in [443, 446] {
            assert!(entries.contains_key(&Pathway::new(local.endpoint(), peer(port))));
        }
    }
    crate::common::retire_all(&paths);
}

#[tokio::test]
async fn termination_cancels_discovery_while_waiting_for_the_next_batch() {
    let paths = paths();
    let (send, records) = mpsc::unbounded();
    let discovery = resolve_name_and_match_path(&paths, "pending.test", records);
    let mut task = Box::pin(crate::lifecycle::any(discovery, paths.terminator.clone()));
    assert!(futures::poll!(&mut task).is_pending());
    assert!(!send.is_closed());
    paths.terminator.terminate();
    assert!(task.await.is_err());
    assert!(send.is_closed());
}
