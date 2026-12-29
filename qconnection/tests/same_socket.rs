mod common;

use std::{sync::Arc, time::Duration};

use qbase::net::addr::EndpointAddr;
use qconnection::{ArcQuicEndpoint, Scope};
use qprotocol::{Dock, UdpSocket};
use tls_backend::pki_types::pem::PemObject;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[test]
fn enabling_keylog_after_listen_logs_only_the_next_handshake_on_both_peers() {
    let path = std::env::temp_dir().join(format!("dquic-endpoint-keylog-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "authenticated_endpoints_exchange_stream_data_on_one_socket"])
        .env("SSLKEYLOGFILE", &path)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
    let log = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    let entries: Vec<_> = log.lines().filter(|line| line.starts_with("CLIENT_TRAFFIC_SECRET_0 ")).collect();
    assert_eq!(entries.len(), 2);
    assert!(entries[0] == entries[1]);
}

#[tokio::test]
async fn authenticated_endpoints_exchange_stream_data_on_one_socket() {
    Dock::global().with_socket_factory(Arc::new(|addr| UdpSocket::bind(addr, common::loopback_ifindex())));
    let socket = Dock::global().use_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = EndpointAddr::direct(socket.address());

    let server = common::quic_endpoint();
    let key = qtls::PrivateKeyDer::from_pem_slice(include_bytes!("keychain/localhost/client.key")).unwrap();
    let client = ArcQuicEndpoint::from(qbase::endpoint::Endpoint::new(
        "client",
        vec![qtls::CertificateDer::from_pem_slice(include_bytes!("keychain/localhost/client.cert")).unwrap()],
        qtls::load_private_key(key).unwrap(),
        include_bytes!("keychain/localhost/client.ocsp").to_vec(),
    ));
    let (accepted, mut incoming) = tokio::sync::mpsc::unbounded_channel();
    server
        .listen(Scope::Loopback, move |connection| {
            let _ = accepted.send(connection);
        })
        .unwrap();

    timeout(Duration::from_secs(5), async {
        let (_, server_authority, client_conn) = client.connect(format!("localhost:{}", socket.address().port())).await.unwrap();
        let (client_authority, _, server_conn) = incoming.recv().await.unwrap();
        let client_authority = client_authority.unwrap();
        assert_eq!(server_authority.name(), "localhost");
        assert_eq!(client_authority.name(), "client");
        assert_ne!(server_authority.public_key(), client_authority.public_key());

        let shared = ArcQuicEndpoint::from(server.endpoint().unwrap());
        shared.set_alpn(vec![b"next".to_vec()]).unwrap();
        assert!(shared.set_alpn(vec![vec![]]).is_err());
        shared.set_keylog(true);
        let caller = client.clone();
        caller.set_alpn(vec![b"next".to_vec()]).unwrap();
        caller.set_keylog(true);
        let (_, _, new_client) = client.connect(format!("localhost:{}", socket.address().port())).await.unwrap();
        let (_, _, new_server) = incoming.recv().await.unwrap();
        assert_eq!(new_client.alpn(), b"next");
        assert_eq!(new_server.alpn(), b"next");
        assert_eq!(client_conn.alpn(), b"h3");
        assert_eq!(server_conn.alpn(), b"h3");
        new_client.close(0u32.into(), "test complete");
        new_server.close(0u32.into(), "test complete");
        shared.dismiss();
        assert!(incoming.recv().await.is_none());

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
    client.dismiss();
}
