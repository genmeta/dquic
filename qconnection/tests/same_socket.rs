mod common;

use std::{fmt, sync::Arc, time::Duration};

use futures::{FutureExt, StreamExt, future, stream};
use qbase::net::Family;
use qconnection::{QuicEndpoint, Scope, ServerRegistry};
use qdns::{EndpointAddr, NameService, Publish, PublishFuture, Resolve, ResolveFuture, Source};
use qprotocol::{Dock, UdpSocket};
use tls_backend::pki_types::pem::PemObject;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[derive(Debug)]
struct Resolver(EndpointAddr);

impl fmt::Display for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("loopback test resolver")
    }
}

impl Resolve for Resolver {
    fn lookup<'a>(&'a self, hostname: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        async move {
            assert_eq!(hostname, "localhost");
            Ok(stream::once(future::ready((Source::Mdns { nic_ip: self.0.addr().ip() }, self.0))).boxed())
        }
        .boxed()
    }
}

impl Publish for Resolver {
    fn publish<'a>(&'a self, _: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        future::ready(Ok(())).boxed()
    }
}

#[tokio::test]
async fn authenticated_endpoints_exchange_stream_data_on_one_socket() {
    Dock::global().with_socket_factory(Arc::new(|addr| UdpSocket::bind(addr, common::loopback_ifindex())));
    let socket = Dock::global().use_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = EndpointAddr::direct(socket.address());
    NameService::add(Arc::new(Resolver(peer)));

    let server = common::quic_endpoint();
    let client = QuicEndpoint::from(
        qbase::endpoint::Endpoint::new(
            "client",
            vec![qtls::CertificateDer::from_pem_slice(include_bytes!("keychain/localhost/client.cert")).unwrap()],
            qtls::PrivateKeyDer::from_pem_slice(include_bytes!("keychain/localhost/client.key")).unwrap(),
            include_bytes!("keychain/localhost/client.ocsp").to_vec(),
        )
        .unwrap(),
    );
    let (accepted, mut incoming) = tokio::sync::mpsc::unbounded_channel();
    server
        .listen(Scope::Loopback, move |connection| {
            let _ = accepted.send(connection);
        })
        .unwrap();

    timeout(Duration::from_secs(5), async {
        let (_, server_authority, client_conn) = client.connect("localhost".to_owned()).await.unwrap();
        let (client_authority, _, server_conn) = incoming.recv().await.unwrap();
        let client_authority = client_authority.unwrap();
        assert_eq!(server_authority.name(), "localhost");
        assert_eq!(client_authority.name(), "client");
        assert_ne!(server_authority.public_key(), client_authority.public_key());

        let send_and_read = async {
            let (_, (mut read, mut write)) = client_conn.open_bi_stream().await.unwrap().unwrap();
            write.write_all(b"ping").await.unwrap();
            let mut response = [0; 4];
            read.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong");
        };
        let receive_and_reply = async {
            let (_, (mut read, mut write)) = server_conn.accept_bi_stream().await.unwrap();
            let mut request = [0; 4];
            read.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ping");
            write.write_all(b"pong").await.unwrap();
        };
        tokio::join!(send_and_read, receive_and_reply);
        assert_eq!(client_conn.validated_paths(), [qbase::net::route::Pathway::new(peer, peer)]);
        client_conn.close(0u32.into(), "test complete");
        server_conn.close(0u32.into(), "test complete");
    })
    .await
    .expect("both roles must complete the handshake and exchange data using the same UDP binding");
    ServerRegistry::global().remove("localhost");
}
