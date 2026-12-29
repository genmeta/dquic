mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use ddns::EndpointAddr;
use qbase::{cid::ConnectionId, endpoint::Anonymous, role::Role};
use qconnection::{ArcQuicEndpoint, NameServices, Scope};
use qprotocol::{ArcAddrBook, Dock, EphemeralSocket, UdpSocket};
use qtls::{CertificateDer, PemObject, PrivateKeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

struct Mapping(String);

impl Drop for Mapping {
    fn drop(&mut self) {
        NameServices::global().unwrap().insert(&self.0, std::iter::empty());
    }
}

fn lookup(name: &str, peer: EndpointAddr) -> Mapping {
    assert_eq!(NameServices::global().unwrap().insert(name, std::iter::once(peer)), None);
    Mapping(name.into())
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

// Global listeners and synthetic results are isolated in this test process.
#[tokio::test]
async fn connect_uses_mock_addresses_and_the_global_address_book() {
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
    let server_socket = Registration::new(false);
    let _local = Registration::new(true);
    let client = ArcQuicEndpoint::anonymous();
    for target in ["localhost:65536", "[::1]:65536", "[::1]:bad"] {
        let error = client.connect(target.into()).await.err().expect(target);
        assert_eq!(error.kind(), qbase::error::ErrorKind::Internal, "{target}");
    }
    let cert = CertificateDer::from_pem_slice(include_bytes!("keychain/localhost/ocsp-targets.cert")).unwrap();
    let key = qtls::load_private_key(PrivateKeyDer::from_pem_slice(include_bytes!("keychain/localhost/server.key")).unwrap()).unwrap();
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
        let identity = qbase::endpoint::Endpoint::new(sni, vec![cert.clone()], key.clone(), Vec::new());
        let server = ArcQuicEndpoint::from(identity);
        server.listen(Scope::Loopback, |_| {}).unwrap();
        let hostname = if required {
            format!("{name}:65536")
        } else {
            format!("{name}:{}", server_socket.0.address().port())
        };
        let _mapping = lookup(&hostname, server_socket.0.address().into());
        let result = timeout(Duration::from_secs(5), client.connect(hostname)).await.unwrap();
        server.dismiss();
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
    let server = common::quic_endpoint();
    server.set_alpn(vec![alpn.to_vec()]).unwrap();
    let (accepted, mut incoming) = tokio::sync::mpsc::unbounded_channel();
    server
        .listen(Scope::Loopback, move |result| {
            let _ = accepted.send(result);
        })
        .unwrap();
    let server_name = format!("localhost:{}", server_socket.0.address().port());
    let _mapping = lookup(&server_name, server_socket.0.address().into());
    let ((_, _, client_conn), (_, _, server_conn)) = timeout(Duration::from_secs(5), async {
        let connected = if anonymous {
            ArcQuicEndpoint::anonymous().set_alpn(vec![alpn.to_vec()]).unwrap();
            let client: ArcQuicEndpoint = Anonymous.into();
            let connected = client.connect(server_name).await.unwrap();
            client.dismiss();
            connected
        } else {
            connect(false, server_name, alpn).await.unwrap()
        };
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
    server_conn.close(0u32.into(), "test complete");
    server.dismiss();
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
    let endpoint: ArcQuicEndpoint = if anonymous {
        Anonymous.into()
    } else {
        common::quic_endpoint()
    };
    for (id, value) in qbase::param::ClientParameters::default().iter() {
        endpoint.set_parameters(Role::Client, *id, value.clone()).unwrap();
    }
    endpoint.set_alpn(vec![alpn.to_vec()]).unwrap();
    endpoint.connect(server_name).await
}

async fn cancel_lookup(anonymous: bool) {
    let mdns = NameServices::global().unwrap().mdns();
    let ip = std::net::Ipv4Addr::LOCALHOST.into();
    let index = common::loopback_ifindex();
    mdns.join(index, ip).unwrap();
    // An unanswered multicast query keeps discovery pending until cancellation.
    let hostname = format!("pending-{anonymous}.dhttp.net");
    assert!(timeout(Duration::from_millis(10), connect(anonymous, hostname, b"h3")).await.is_err());
    mdns.leave(index, ip).unwrap();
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
    let _mapping = lookup(&hostname, peer.local_addr().unwrap().into());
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
    let _mapping = lookup(&hostname, server_socket.0.address().into());
    let mut connecting = Box::pin(connect(true, hostname, b"h3"));
    // Poll once to start the lifecycle, then leave the delivery receiver unpolled.
    let ready = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = futures::task::waker(ready.clone());
    assert!(connecting.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    let (_, _, connection) = timeout(Duration::from_secs(5), accepted.recv()).await.unwrap().unwrap();
    // The delivery slot is ready, but its connection has not reached the caller.
    wait_until(|| ready.0.load(Ordering::SeqCst)).await;
    drop(connecting);
    assert!(timeout(Duration::from_secs(5), connection.accept_uni_stream()).await.unwrap().is_err());
    server.dismiss();
}

async fn reject_wrong_server_identity() {
    let server_socket = Registration::new(false);
    let _local = Registration::new(true);
    let identity = common::identity();
    let wrong = qbase::endpoint::Endpoint::new(
        "wrong.test",
        identity.cert_chain().to_vec(),
        identity.signing_key().clone(),
        identity.ocsp().to_vec(),
    );
    let server = ArcQuicEndpoint::from(wrong);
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
    let _mapping = lookup("wrong.test", server_socket.0.address().into());
    assert!(timeout(Duration::from_secs(5), connect(true, "wrong.test".into(), b"h3")).await.unwrap().is_err());
    assert!(!accepted.load(Ordering::SeqCst), "wrong-name handshake must not be accepted");
    server.dismiss();
}

async fn reject_invalid_client_ocsp(ocsp: &[u8]) {
    let server_socket = Registration::new(false);
    let _local = Registration::new(true);
    let server = common::quic_endpoint();
    let (send_accepted, mut accepted) = tokio::sync::mpsc::unbounded_channel();
    server
        .listen(Scope::Loopback, move |result| {
            let _ = send_accepted.send(result);
        })
        .unwrap();
    let cert = CertificateDer::from_pem_slice(include_bytes!("keychain/localhost/client.cert")).unwrap();
    let key = qtls::load_private_key(PrivateKeyDer::from_pem_slice(include_bytes!("keychain/localhost/client.key")).unwrap()).unwrap();
    let invalid = qbase::endpoint::Endpoint::new("client", vec![cert], key, ocsp.to_vec());
    let client = ArcQuicEndpoint::from(invalid);
    for (id, value) in qbase::param::ClientParameters::default().iter() {
        client.set_parameters(Role::Client, *id, value.clone()).unwrap();
    }
    let hostname = format!("localhost:{}", server_socket.0.address().port());
    let _mapping = lookup(&hostname, server_socket.0.address().into());
    timeout(Duration::from_secs(5), async {
        if let Ok((_, _, connection)) = client.connect(hostname).await {
            // TLS can finish locally before the server rejects the client certificate.
            assert!(connection.accept_uni_stream().await.is_err());
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(accepted.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)),
        "invalid credentials must not invoke the accept callback"
    );
    client.dismiss();
    server.dismiss();
}
