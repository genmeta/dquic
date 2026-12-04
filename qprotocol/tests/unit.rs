//! Compile the STUN implementation here to test private state without source-side test hooks.

include!("../src/protocol/stun.rs");

use qprotocol::{ArcAddrBook, Dock, QuicProtocol};

#[path = "../../qudp/tests/common/mod.rs"]
mod common;

#[path = "unit/stun/mod.rs"]
mod tests;

#[tokio::test]
async fn paving_an_unregistered_socket_stops_before_probing() {
    let stun = Arc::new(StunProtocol::new());
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0".parse().unwrap(), 0).unwrap());
    let bound = socket.address();
    stun.register_socket(bound, &socket);
    stun.unregister_socket(bound, &Arc::downgrade(&socket));
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    timeout(Duration::from_millis(100), stun.pave_out(&QuicProtocol::new(), bound, server.local_addr().unwrap())).await.unwrap().unwrap();
    assert!(matches!(server.try_recv_from(&mut [0; 128]), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

#[cfg(unix)]
#[tokio::test]
async fn paving_a_denied_destination_does_not_report_a_fatal_socket_error() {
    let stun = Arc::new(StunProtocol::new());
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0".parse().unwrap(), 0).unwrap());
    let bound = socket.address();
    stun.register_socket(bound, &socket);
    let agent = "255.255.255.255:3478".parse().unwrap();
    let error =
        send_datagram(&socket, TransactionId::random(), Message::Request(Request::default()), Link::new(bound, agent)).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!qudp::is_fetal(&error));

    let result = stun.pave_out(&QuicProtocol::new(), bound, agent).await;
    assert!(result.is_ok(), "{result:?}");
    assert!(stun.find_socket(bound).is_some());
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    send_datagram(&socket, TransactionId::random(), Message::Request(Request::default()), Link::new(bound, peer.local_addr().unwrap()))
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn paving_rejects_unusable_initial_and_heartbeat_mappings() {
    for heartbeat in [false, true] {
        for (bind, mapped) in [
            ("127.0.0.1:0", "[::1]:3478"),
            ("127.0.0.1:0", "0.0.0.0:3478"),
            ("127.0.0.1:0", "224.0.0.1:3478"),
            ("127.0.0.1:0", "255.255.255.255:3478"),
            ("127.0.0.1:0", "127.0.0.1:0"),
            ("[::1]:0", "127.0.0.1:3478"),
            ("[::1]:0", "[::]:3478"),
            ("[::1]:0", "[ff02::1]:3478"),
            ("[::1]:0", "[::1]:0"),
        ] {
            let stun = Arc::new(StunProtocol::new());
            let quic = QuicProtocol::new();
            let socket = Arc::new(UdpSocket::bind(bind.parse().unwrap(), 0).unwrap());
            let bound = socket.address();
            stun.register_socket(bound, &socket);
            let server = tokio::net::UdpSocket::bind(bind).await.unwrap();
            let agent = server.local_addr().unwrap();
            std::future::poll_fn(|cx| socket.poll_send_ready(cx)).await.unwrap();
            let mut paving = Box::pin(stun.pave_out(&quic, bound, agent));
            if heartbeat {
                // Discover a valid mapping, then finish classification without CHANGED-ADDRESS.
                for _ in 0..2 {
                    assert!(futures::poll!(&mut paving).is_pending());
                    let id = *stun.transactions.iter().next().unwrap().key();
                    stun.on_datagram(
                        &socket,
                        id,
                        Message::Response(Response::with(vec![Attr::MappedAddress(bound)])),
                        Link::new(bound, agent),
                    )
                    .await
                    .unwrap();
                }
                assert!(futures::poll!(&mut paving).is_pending());
                tokio::time::advance(Duration::from_millis(20_001)).await;
            }
            assert!(futures::poll!(&mut paving).is_pending());
            let id = *stun.transactions.iter().next().unwrap().key();
            let mapped = mapped.parse().unwrap();
            stun.on_datagram(&socket, id, Message::Response(Response::with(vec![Attr::MappedAddress(mapped)])), Link::new(bound, agent))
                .await
                .unwrap();
            let result = futures::poll!(&mut paving);
            assert!(quic.find_socket(EndpointAddr::mediate(agent, mapped)).is_none(), "heartbeat={heartbeat}, mapped={mapped}");
            if heartbeat {
                assert!(result.is_pending());
                assert!(quic.find_socket(EndpointAddr::mediate(agent, bound)).is_some());
            } else {
                assert!(matches!(result, std::task::Poll::Ready(Ok(()))));
            }
            ArcAddrBook::global().del_sock_addr(bound);
        }
    }
}
