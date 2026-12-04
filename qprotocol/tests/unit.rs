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
