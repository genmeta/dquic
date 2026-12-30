// Exercise the private callback with an explicit LAN IP, independent of the test machine's NICs.
include!("../../src/ns.rs");

use futures::channel::oneshot;

use crate::ArcQuicEndpoint;

#[tokio::test]
async fn successful_backends_yield_whole_batches_in_either_order() {
    for system_first in [true, false] {
        let (a, system) = oneshot::channel();
        let (b, mdns) = oneshot::channel();
        let replies = batches(async { system.await.unwrap() }, async { mdns.await.unwrap() });
        tokio::pin!(replies);
        let (first, last) = if system_first { (a, b) } else { (b, a) };
        assert!(futures::poll!(replies.next()).is_pending());
        first.send(Ok(HashMap::new())).unwrap();
        assert_eq!(replies.next().await, Some(HashMap::new()));
        assert!(futures::poll!(replies.next()).is_pending());
        let result = AddrResult {
            addresses: vec![EndpointAddr::direct("127.0.0.1:443".parse().unwrap())],
            expire_at: Some(std::time::Instant::now() + std::time::Duration::from_secs(60)),
        };
        let hosts = HashMap::from([
            (HostId::new(true, 1u8.into()), AddrByIp::from([(None, result)])),
            (HostId::new(false, 2u8.into()), AddrByIp::new()),
        ]);
        last.send(Ok(hosts.clone())).unwrap();
        assert_eq!(replies.next().await, Some(hosts));
        assert_eq!(replies.next().await, None);
    }
}

#[tokio::test]
async fn failures_do_not_yield_empty_batches_or_keep_other_queries_alive_on_drop() {
    let failed = || async { Err(io::ErrorKind::TimedOut.into()) };
    assert_eq!(batches(failed(), failed()).count().await, 0);
    let (tx, rx) = oneshot::channel();
    let mut replies = Box::pin(batches(failed(), async { rx.await.unwrap() }));
    assert!(futures::poll!(replies.next()).is_pending());
    tx.send(Ok(HashMap::new())).unwrap();
    assert_eq!(replies.next().await, Some(HashMap::new()));
    assert!(replies.next().await.is_none());
    let (tx, rx) = oneshot::channel();
    let mut replies = Box::pin(batches(async { rx.await.unwrap() }, std::future::pending()));
    assert!(futures::poll!(replies.next()).is_pending());
    drop(replies);
    assert!(tx.is_canceled());
}

#[tokio::test]
async fn signed_response_uses_current_listener_scope_and_bound_lan_address() {
    let _guard = super::discovery::DISCOVERY_TESTS.lock().await;
    let name = "node.dhttp.net";
    let base = crate::common::identity();
    let services = NameServices::global().unwrap();
    let _mdns = services.mdns();
    assert_eq!(services.resolve("127.0.0.1", None, None).count().await, 1);
    let owner = Endpoint::new(name, base.cert_chain().to_vec(), base.signing_key().clone(), vec![]);
    let endpoint = ArcQuicEndpoint::from(owner.clone());
    let provider = qtls::default_provider();
    let schemes = provider.signature_verification_algorithms.supported_schemes();
    let respond = |host, ip| NameServices::multicast_record(host, 0, ip, &schemes);
    let book = ArcAddrBook::global();
    let lan = "192.168.112.8:9443".parse::<std::net::SocketAddr>().unwrap();
    let local = "127.0.0.1:443".parse().unwrap();
    let wan = "8.8.8.8:443".parse().unwrap();
    let wildcard = "0.0.0.0:443".parse().unwrap();
    for addr in [lan, local, wan, wildcard] {
        book.add_sock_addr(addr);
    }
    // A client-side override must never become a signed multicast answer.
    services.insert(name, std::iter::once(EndpointAddr::direct(wan)));
    let replies = services.resolve(name, None, None).collect::<Vec<_>>().await;
    assert_eq!(replies[0][&HostId::new(true, 0u8.into())][&None].addresses, [EndpointAddr::direct(wan)]);
    assert!(respond(name, lan.ip()).is_none());
    endpoint.listen(Scope::External, |_| {}).unwrap();
    assert!(respond(name, lan.ip()).is_none());
    endpoint.listen(Scope::Internal, |_| {}).unwrap();
    assert!(Arc::ptr_eq(&QuicEndpointRegistry::global().listener(Some(name)).unwrap().endpoint().unwrap(), &owner));
    assert!(respond("missing.dhttp.net", lan.ip()).is_none());
    assert!(respond("printer.local", lan.ip()).is_none());
    assert!(respond(name, local.ip()).is_none());
    assert!(respond(name, wan.ip()).is_none());
    assert!(respond(name, wildcard.ip()).is_none());

    let link = "[fe80::1%7]:9443".parse::<std::net::SocketAddr>().unwrap();
    let site = "[fd00::1]:9444".parse::<std::net::SocketAddr>().unwrap();
    let public = "[2606:4700::1]:9445".parse::<std::net::SocketAddr>().unwrap();
    for addr in [link, site, public] {
        book.add_sock_addr(addr);
    }
    assert!(NameServices::multicast_record(name, 8, link.ip(), &schemes).is_none());
    assert!(NameServices::multicast_record(name, 7, public.ip(), &schemes).is_none());
    for addr in [link, site] {
        let rr = NameServices::multicast_record(name, 7, addr.ip(), &schemes).unwrap();
        let RData::E(e) = &rr.data else {
            panic!("expected E record")
        };
        assert_eq!(e.addresses(), &[EndpointAddr::direct(addr)]);
        rr.credential.as_ref().unwrap().verify(&rr, &qtls::RootCerts::certificates().unwrap(), &provider).unwrap();
    }
    for addr in [link, site, public] {
        book.del_sock_addr(addr);
    }
    assert!(NameServices::multicast_record(name, 0, lan.ip(), &[]).is_none());
    let rr = respond(name, lan.ip()).unwrap();
    assert_eq!(rr.name(), name.local_name());
    let RData::E(e) = &rr.data else {
        panic!("expected E record")
    };
    assert_eq!(e.addresses(), &[EndpointAddr::direct(lan)]);
    let credential = rr.credential.as_ref().unwrap();
    credential.verify(&rr, &qtls::RootCerts::certificates().unwrap(), &provider).unwrap();
    endpoint.dismiss();
    assert!(respond(name, lan.ip()).is_none());
    services.insert(name, std::iter::empty());
    for addr in [lan, local, wan, wildcard] {
        book.del_sock_addr(addr);
    }
}
