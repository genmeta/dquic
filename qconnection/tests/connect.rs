mod common;

use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use futures::{FutureExt, StreamExt, channel::mpsc, stream};
use qbase::{cid::ConnectionId, endpoint::Anonymous, net::Family, role::Role};
use qconnection::{QuicEndpoint, Scope, ServerRegistry};
use qdns::{EndpointAddr, NameService, Publish, PublishFuture, Record, Resolve, ResolveFuture};
use qprotocol::{ArcAddrBook, Dock, EphemeralSocket, UdpSocket};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[derive(Debug)]
struct StreamingResolver {
    hostname: String,
    records: Mutex<Option<mpsc::UnboundedReceiver<Record>>>,
}

impl fmt::Display for StreamingResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("streaming test resolver")
    }
}

impl Resolve for StreamingResolver {
    fn lookup<'l>(&'l self, hostname: &'l str, servname: &'l str, _: Option<Family>) -> ResolveFuture<'l> {
        async move {
            assert_eq!(servname, "");
            if hostname == self.hostname
                && let Some(records) = self.records.lock().unwrap().take()
            {
                return Ok(records.boxed());
            }
            Ok(stream::empty().boxed())
        }
        .boxed()
    }
}

impl Publish for StreamingResolver {
    fn publish<'a>(&'a self, _endpoints: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        futures::future::ready(Ok(())).boxed()
    }
}

struct Registration(Arc<UdpSocket>, Option<EphemeralSocket>);

impl Registration {
    fn new(publish: bool) -> Self {
        Dock::global().with_socket_factory(Arc::new(|addr| UdpSocket::bind(addr, crate::common::loopback_ifindex())));
        let owner = Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let socket = owner.socket().clone();
        if publish {
            ArcAddrBook::global().add_sock_addr(socket.address());
        }
        Self(socket, Some(owner))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        ArcAddrBook::global().del_sock_addr(self.0.address());
        self.1.take();
    }
}

// Global listeners and resolver registrations are isolated in this test process.
#[tokio::test]
async fn connect_uses_dns_and_global_addresses_and_lets_discovery_finish() {
    let _ = tracing_subscriber::fmt().with_max_level(tracing::Level::WARN).with_test_writer().try_init();
    connect_case(false, b"h3").await;
    connect_case(true, b"test-quic").await;
    missing_ocsp_depends_on_connect_target().await;
    reject_wrong_server_identity().await;
    reject_invalid_client_ocsp(&[]).await;
    reject_invalid_client_ocsp(b"invalid OCSP").await;
    cancel_queued_connection().await;
    for anonymous in [false, true] {
        cancel_lookup(anonymous).await;
        cancel_handshake(anonymous).await;
    }
}

async fn missing_ocsp_depends_on_connect_target() {
    use qtls::{CertificateDer, PemObject, PrivateKeyDer};

    let server_socket = Registration::new(false);
    let _local = Registration::new(true);
    let client = QuicEndpoint::anonymous();
    let cert = CertificateDer::from_pem_slice(include_bytes!("keychain/localhost/ocsp-targets.cert")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("keychain/localhost/server.key")).unwrap();
    // The same certificate covers every target, including all four Interop Runner names.
    for (name, required) in [
        ("server", false),
        ("node.dhttp.net", true),
        ("server4", false),
        ("a.node.DHTTP.NET.", true),
        ("server6", false),
        ("server46", false),
        ("dhttp.net", false),
        ("notdhttp.net", false),
        ("node.dhttp.net.example", false),
    ] {
        let sni = name.trim_end_matches('.');
        let identity = qbase::endpoint::Endpoint::new(sni, vec![cert.clone()], key.clone_key(), Vec::new()).unwrap();
        QuicEndpoint::from(identity).listen(Scope::Loopback, |_| {}).unwrap();
        let hostname = format!("{name}:{}", server_socket.0.address().port());
        let (send, records) = mpsc::unbounded();
        NameService::add(Arc::new(StreamingResolver { hostname: hostname.clone(), records: Mutex::new(Some(records)) }));
        send.unbounded_send((qdns::Source::System, server_socket.0.address().into())).unwrap();
        let result = timeout(Duration::from_secs(5), client.connect(hostname)).await.unwrap();
        ServerRegistry::global().remove(sni);
        if required {
            let alert = tls_backend::AlertDescription::BadCertificateStatusResponse;
            assert_eq!(result.err().expect(name).kind(), qbase::error::ErrorKind::Crypto(alert.into()), "{name}");
        } else {
            let (_, _, connection) = result.unwrap();
            connection.close(0u32.into(), "test complete");
        }
    }
}

async fn connect_case(anonymous: bool, alpn: &[u8]) {
    let server_socket = Registration::new(false);
    let _client_socket = Registration::new(true);
    let mut server = common::quic_endpoint();
    server.set_alpn(vec![alpn.to_vec()]);
    let (accepted, mut incoming) = tokio::sync::mpsc::unbounded_channel();
    server
        .listen(Scope::Loopback, move |result| {
            let _ = accepted.send(result);
        })
        .unwrap();
    let server_name = format!("localhost:{}", server_socket.0.address().port());
    let (send, records) = mpsc::unbounded();
    NameService::add(Arc::new(StreamingResolver { hostname: server_name.clone(), records: Mutex::new(Some(records)) }));
    send.unbounded_send((qdns::Source::System, server_socket.0.address().into())).unwrap();
    let ((_, _, client_conn), (_, _, server_conn)) = timeout(Duration::from_secs(5), async {
        let connected = connect(anonymous, server_name, alpn).await.unwrap();
        let accepted = incoming.recv().await.unwrap();
        assert_eq!(connected.0.is_none(), anonymous);
        assert_eq!(accepted.0.is_none(), anonymous);
        assert_eq!(accepted.1.name(), "localhost");
        assert_eq!(connected.1.name(), "localhost");
        assert_eq!(connected.2.alpn(), alpn);
        assert_eq!(accepted.2.alpn(), alpn);
        (connected, accepted)
    })
    .await
    .expect("DNS must bootstrap an actual QUIC connection");
    assert!(!send.is_closed(), "discovery continues after connection delivery");

    timeout(Duration::from_secs(3), async {
        let echo = async {
            let (_, (mut read, mut write)) = server_conn.accept_bi_stream().await.unwrap();
            let mut data = [0; 4];
            read.read_exact(&mut data).await.unwrap();
            write.write_all(&data).await.unwrap();
        };
        let request = async {
            let (_, (mut read, mut write)) = client_conn.open_bi_stream().await.unwrap().unwrap();
            write.write_all(b"ping").await.unwrap();
            let mut data = [0; 4];
            read.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
        };
        tokio::join!(echo, request);
    })
    .await
    .expect("connection supports stream traffic");

    client_conn.close(0u32.into(), "test complete");
    assert!(!send.is_closed(), "connection close leaves discovery to its own lifetime");
    drop(send);
    server_conn.close(0u32.into(), "test complete");
    ServerRegistry::global().remove("localhost");
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("connection resources must be released");
}

async fn connect(anonymous: bool, server_name: String, alpn: &[u8]) -> Result<qconnection::Connected, qconnection::Error> {
    let mut endpoint: QuicEndpoint = if anonymous {
        Anonymous.into()
    } else {
        common::quic_endpoint()
    };
    for (id, value) in qbase::param::ClientParameters::default().iter() {
        endpoint.set_parameters(Role::Client, *id, value.clone()).unwrap();
    }
    endpoint.set_alpn(vec![alpn.to_vec()]);
    endpoint.connect(server_name).await
}

struct DropProbe(Arc<AtomicBool>);

impl Drop for DropProbe {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct PendingResolver {
    hostname: String,
    started: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
}

impl fmt::Display for PendingResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("pending test lookup")
    }
}

impl Resolve for PendingResolver {
    fn lookup<'l>(&'l self, hostname: &'l str, _: &'l str, _: Option<Family>) -> ResolveFuture<'l> {
        async move {
            if hostname != self.hostname {
                return Ok(stream::empty().boxed());
            }
            let _probe = DropProbe(self.dropped.clone());
            self.started.store(true, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(100)).await;
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "test lookup timed out"))
        }
        .boxed()
    }
}

impl Publish for PendingResolver {
    fn publish<'a>(&'a self, _endpoints: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        futures::future::ready(Ok(())).boxed()
    }
}

async fn cancel_lookup(anonymous: bool) {
    let hostname = format!("pending-{anonymous}.test");
    let started = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    NameService::add(Arc::new(PendingResolver { hostname: hostname.clone(), started: started.clone(), dropped: dropped.clone() }));
    let connecting = tokio::spawn(async move { connect(anonymous, hostname, b"h3").await });
    wait_until(|| started.load(Ordering::SeqCst)).await;
    connecting.abort();
    assert!(matches!(connecting.await, Err(error) if error.is_cancelled()));
    wait_until(|| dropped.load(Ordering::SeqCst)).await;
}

// Inspect the actual client SCID route without exposing the router's private table.
fn route_exists(cid: ConnectionId) -> bool {
    use bytes::BytesMut;
    use qbase::{
        net::route::Link,
        packet::{DataHeader, DataPacket, LongHeaderBuilder, Packet, long},
    };
    let router = qtransport::router::QuicRouter::global();
    let incoming = Arc::new(AtomicBool::new(false));
    let observed = incoming.clone();
    router.on_incoming(move |_, _, _| {
        observed.store(true, Ordering::SeqCst);
    });
    let link = Link::new("127.0.0.1:30001".parse().unwrap(), "127.0.0.1:30002".parse().unwrap());
    router.deliver(
        Packet::Data(DataPacket {
            header: DataHeader::Long(long::DataHeader::Initial(LongHeaderBuilder::with_cid(cid, cid).initial(vec![]))),
            bytes: BytesMut::new(),
            offset: 0,
        }),
        link.into(),
        link,
        0,
    );
    !incoming.load(Ordering::SeqCst)
}

async fn cancel_handshake(anonymous: bool) {
    use bytes::BytesMut;
    use qbase::packet::{GetScid, Packet, PacketReader};
    let _local = Registration::new(true);
    // A silent peer lets the client emit Initial packets but never completes TLS.
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let hostname = format!("silent-{anonymous}.test");
    let (send, records) = mpsc::unbounded();
    NameService::add(Arc::new(StreamingResolver { hostname: hostname.clone(), records: Mutex::new(Some(records)) }));
    send.unbounded_send((qdns::Source::System, peer.local_addr().unwrap().into())).unwrap();
    let connecting = tokio::spawn(async move { connect(anonymous, hostname, b"h3").await });
    let mut datagram = vec![0; 65536];
    let size = timeout(Duration::from_secs(5), async {
        loop {
            match peer.recv_from(&mut datagram) {
                Ok((size, _)) => break size,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => tokio::task::yield_now().await,
                Err(error) => panic!("receive Initial: {error}"),
            }
        }
    })
    .await
    .expect("client must start TLS on the discovered path");
    let packet = PacketReader::new(BytesMut::from(&datagram[..size]), 8).next().unwrap().unwrap();
    let Packet::Data(packet) = packet else {
        panic!("expected Initial packet");
    };
    let qbase::packet::DataHeader::Long(qbase::packet::long::DataHeader::Initial(header)) = packet.header else {
        panic!("expected Initial header");
    };
    let cid = *header.scid();
    assert!(route_exists(cid));
    connecting.abort();
    assert!(matches!(connecting.await, Err(error) if error.is_cancelled()));
    drop(send);
    wait_until(|| !route_exists(cid)).await;
}

async fn cancel_queued_connection() {
    use std::{future::Future, task::Context};
    struct WakeFlag(AtomicBool);
    impl futures::task::ArcWake for WakeFlag {
        fn wake_by_ref(flag: &Arc<Self>) {
            flag.0.store(true, Ordering::SeqCst);
        }
    }
    let server_socket = Registration::new(false);
    let _local = Registration::new(true);
    let server = common::quic_endpoint();
    let (send_accepted, mut accepted) = tokio::sync::mpsc::unbounded_channel();
    server
        .listen(Scope::Loopback, move |result| {
            let _ = send_accepted.send(result);
        })
        .unwrap();
    let hostname = format!("localhost:{}", server_socket.0.address().port());
    let (send, records) = mpsc::unbounded();
    NameService::add(Arc::new(StreamingResolver { hostname: hostname.clone(), records: Mutex::new(Some(records)) }));
    send.unbounded_send((qdns::Source::System, server_socket.0.address().into())).unwrap();
    let mut connecting = Box::pin(connect(true, hostname, b"h3"));
    // Poll once to start the lifecycle, then leave the delivery receiver unpolled.
    let ready = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = futures::task::waker(ready.clone());
    assert!(connecting.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    let (_, _, connection) = timeout(Duration::from_secs(5), accepted.recv()).await.unwrap().unwrap();
    // The delivery slot is ready, but its connection has not reached the caller.
    wait_until(|| ready.0.load(Ordering::SeqCst)).await;
    drop(connecting);
    drop(send);
    assert!(timeout(Duration::from_secs(5), connection.accept_uni_stream()).await.unwrap().is_err());
    ServerRegistry::global().remove("localhost");
}

async fn reject_wrong_server_identity() {
    let server_socket = Registration::new(false);
    let _local = Registration::new(true);
    let identity = common::identity();
    use tls_backend::pki_types::pem::PemObject;
    let wrong = qbase::endpoint::Endpoint::new(
        "wrong.test",
        identity.cert_chain().to_vec(),
        qtls::PrivateKeyDer::from_pem_slice(include_bytes!("keychain/localhost/server.key")).unwrap(),
        identity.ocsp().to_vec(),
    )
    .unwrap();
    let mut server = QuicEndpoint::from(wrong);
    for (id, value) in qbase::param::ServerParameters::default().iter() {
        server.set_parameters(Role::Server, *id, value.clone()).unwrap();
    }
    let accepted = Arc::new(AtomicBool::new(false));
    let observed = accepted.clone();
    server
        .listen(Scope::Loopback, move |_| {
            observed.store(true, Ordering::SeqCst);
        })
        .unwrap();
    let (send, records) = mpsc::unbounded();
    NameService::add(Arc::new(StreamingResolver { hostname: "wrong.test".into(), records: Mutex::new(Some(records)) }));
    send.unbounded_send((qdns::Source::System, server_socket.0.address().into())).unwrap();
    assert!(timeout(Duration::from_secs(5), connect(true, "wrong.test".into(), b"h3")).await.unwrap().is_err());
    drop(send);
    assert!(!accepted.load(Ordering::SeqCst), "wrong-name handshake must not be accepted");
    ServerRegistry::global().remove("wrong.test");
}

async fn reject_invalid_client_ocsp(ocsp: &[u8]) {
    use tls_backend::pki_types::pem::PemObject;
    let server_socket = Registration::new(false);
    let _local = Registration::new(true);
    let server = common::quic_endpoint();
    let (send_accepted, mut accepted) = tokio::sync::mpsc::unbounded_channel();
    server
        .listen(Scope::Loopback, move |result| {
            let _ = send_accepted.send(result);
        })
        .unwrap();
    let identity = common::identity();
    let invalid = qbase::endpoint::Endpoint::new(
        "localhost",
        identity.cert_chain().to_vec(),
        qtls::PrivateKeyDer::from_pem_slice(include_bytes!("keychain/localhost/server.key")).unwrap(),
        ocsp.to_vec(),
    )
    .unwrap();
    let mut client = QuicEndpoint::from(invalid);
    for (id, value) in qbase::param::ClientParameters::default().iter() {
        client.set_parameters(Role::Client, *id, value.clone()).unwrap();
    }
    let hostname = format!("localhost:{}", server_socket.0.address().port());
    let (send, records) = mpsc::unbounded();
    NameService::add(Arc::new(StreamingResolver { hostname: hostname.clone(), records: Mutex::new(Some(records)) }));
    send.unbounded_send((qdns::Source::System, server_socket.0.address().into())).unwrap();
    timeout(Duration::from_secs(5), async {
        if let Ok((_, _, connection)) = client.connect(hostname).await {
            // TLS can finish locally before the server rejects the client certificate.
            assert!(connection.accept_uni_stream().await.is_err());
        }
    })
    .await
    .unwrap();
    drop(send);
    assert!(
        matches!(accepted.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)),
        "invalid credentials must not invoke the accept callback"
    );
    ServerRegistry::global().remove("localhost");
}
