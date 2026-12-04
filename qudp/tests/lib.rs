mod common;

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

use bytes::BytesMut;
use qbase::net::route::{Line, Link};
use qudp::UdpSocket;

#[tokio::test]
async fn dropping_socket_wakes_a_pending_weak_receiver() -> io::Result<()> {
    use std::{future::poll_fn, sync::Arc, task::Poll};

    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let socket = Arc::new(UdpSocket::bind(bind.parse().unwrap(), 0)?);
        let bound = socket.address();
        let weak = Arc::downgrade(&socket);
        let (waiting, started) = tokio::sync::oneshot::channel();
        let receiver = tokio::spawn(async move {
            let mut waiting = Some(waiting);
            poll_fn(|cx| {
                let Some(socket) = weak.upgrade() else {
                    return Poll::Ready(());
                };
                assert!(socket.poll_recv_ready(cx).is_pending());
                if let Some(waiting) = waiting.take() {
                    waiting.send(()).unwrap();
                }
                Poll::Pending
            })
            .await;
        });
        started.await.unwrap();
        drop(socket);
        tokio::time::timeout(Duration::from_secs(1), receiver).await?.unwrap();
        assert_eq!(std::net::UdpSocket::bind(bound)?.local_addr()?, bound);
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn recv_readiness_releases_wakers_after_notification_and_ready_poll() -> io::Result<()> {
    use std::{
        sync::Arc,
        task::{Context, Poll, Wake, Waker},
    };

    struct ReadWake(tokio::sync::Notify);

    impl Wake for ReadWake {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    let socket = UdpSocket::bind("127.0.0.1:0".parse().unwrap(), 0)?;
    let peer = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let waiter = Arc::new(ReadWake(tokio::sync::Notify::new()));
    let waker = Waker::from(waiter.clone());

    assert!(socket.poll_recv_ready(&mut Context::from_waker(&waker)).is_pending());
    assert_eq!(Arc::strong_count(&waiter), 3);
    peer.send_to(b"ready", socket.address())?;
    tokio::time::timeout(Duration::from_secs(1), waiter.0.notified()).await?;
    assert_eq!(Arc::strong_count(&waiter), 2);

    assert!(matches!(socket.poll_recv_ready(&mut Context::from_waker(&waker)), Poll::Ready(Ok(()))));
    assert_eq!(Arc::strong_count(&waiter), 2);
    Ok(())
}

#[tokio::test]
async fn receive_returns_the_filled_length_and_allows_buffer_reuse() -> io::Result<()> {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let socket = UdpSocket::bind(bind.parse().unwrap(), 0)?;
        let peer = std::net::UdpSocket::bind(bind)?;
        let mut packets = [BytesMut::zeroed(128), BytesMut::zeroed(128)];
        let mut lines = [Line::default(); 2];
        for payload in [b"tiny".as_slice(), b"a longer datagram", b""] {
            packets[0].resize(128, 0);
            peer.send_to(payload, socket.address())?;
            let received = tokio::time::timeout(Duration::from_secs(1), socket.receive(&mut packets[..1], &mut lines)).await??;
            assert_eq!(received, 1);
            assert_eq!(packets[0].as_ref(), payload);
            assert_eq!(packets[1].len(), 128);
            assert_eq!(lines[0].seg_size as usize, payload.len());
        }
    }
    Ok(())
}

#[tokio::test]
async fn interface_selection_sends_and_receives_from_bound_or_wildcard_addresses() -> io::Result<()> {
    use std::io::IoSlice;

    for ifindex in [0, crate::common::loopback_ifindex()] {
        for (bind, peer_bind) in
            [("127.0.0.1:0", "127.0.0.1:0"), ("0.0.0.0:0", "127.0.0.1:0"), ("[::1]:0", "[::1]:0"), ("[::]:0", "[::1]:0")]
        {
            eprintln!("bind={bind}, ifindex={ifindex}");
            let socket = UdpSocket::bind(bind.parse().unwrap(), ifindex)?;
            assert_eq!(socket.ifindex(), ifindex);
            let peer = tokio::net::UdpSocket::bind(peer_bind).await?;
            let sock_addr = socket.address();
            let source = SocketAddr::new(peer.local_addr()?.ip(), sock_addr.port());
            let line = Line::new(Link::new(sock_addr, peer.local_addr()?), 64, None, 5);
            assert_eq!(socket.send(&[IoSlice::new(b"first"), IoSlice::new(b"other")], line).await?, 2);
            for expected in [b"first", b"other"] {
                let mut bytes = [0; 16];
                let (size, received_source) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut bytes)).await??;
                assert_eq!(&bytes[..size], expected);
                // Windows loopback can report an unspecified source for index-only pktinfo.
                assert!(
                    received_source == source
                        || (cfg!(windows) && sock_addr.ip().is_unspecified() && ifindex != 0 && received_source == sock_addr),
                    "bind={bind}, ifindex={ifindex}: unexpected source {received_source}, expected {source}"
                );
            }

            peer.send_to(b"reply", source).await?;
            let mut packets = [BytesMut::zeroed(128)];
            let mut lines = [Line::default()];
            assert_eq!(tokio::time::timeout(Duration::from_secs(1), socket.receive(&mut packets, &mut lines)).await??, 1);
            assert_eq!(&packets[0][..lines[0].seg_size as usize], b"reply");
        }
    }
    Ok(())
}

// Windows can deliver loopback packets without validating the interface index.
#[cfg(unix)]
#[tokio::test]
async fn invalid_egress_does_not_filter_reception_or_fall_back_when_sending() -> io::Result<()> {
    use std::io::IoSlice;

    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let socket = UdpSocket::bind(bind.parse().unwrap(), u32::MAX)?;
        let sock_addr = socket.address();
        let peer = tokio::net::UdpSocket::bind(bind).await?;
        peer.send_to(b"live", sock_addr).await?;
        let mut packets = [BytesMut::zeroed(1500)];
        let mut lines = [Line::default()];
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), socket.receive(&mut packets, &mut lines)).await??, 1);
        assert_eq!(&packets[0][..lines[0].seg_size as usize], b"live");

        let line = Line::new(Link::new(sock_addr, peer.local_addr()?), 64, None, 5);
        let buffers = [IoSlice::new(b"probe")];
        let result = tokio::time::timeout(Duration::from_secs(1), socket.send(&buffers, line)).await?;
        assert!(result.is_err(), "{bind}: a missing interface must not fall back to another egress: {result:?}");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn ipv6_wildcard_socket_does_not_receive_ipv4_packets() -> io::Result<()> {
    let socket4 = UdpSocket::bind(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)), crate::common::loopback_ifindex())?;
    let port = socket4.address().port();

    let socket6 = std::net::UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))?;
    socket6.send_to(b"ping", SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))?;

    let mut iovecs = [BytesMut::with_capacity(1500); 1];
    let mut lines = [Line::default(); 1];
    let result = tokio::time::timeout(Duration::from_millis(200), socket4.receive(&mut iovecs, &mut lines)).await;
    assert!(result.is_err(), "unexpected ipv4 datagram arrived on ipv6 wildcard socket: {result:?}");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn ipv4_and_ipv6_wildcard_sockets_can_bind_same_port() -> io::Result<()> {
    let v6 = UdpSocket::bind(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)), crate::common::loopback_ifindex())?;
    let port = v6.address().port();

    let v4 = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)), crate::common::loopback_ifindex())?;

    assert!(matches!(v6.address(), SocketAddr::V6(_)));
    assert!(matches!(v4.address(), SocketAddr::V4(_)));
    Ok(())
}

#[tokio::test]
async fn unreachable_peer_does_not_stop_reception_on_the_shared_socket() -> io::Result<()> {
    use std::io::IoSlice;

    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let socket = UdpSocket::bind(bind.parse().unwrap(), crate::common::loopback_ifindex())?;
        let sock_addr = socket.address();
        let closed = std::net::UdpSocket::bind(bind)?;
        let unreachable = closed.local_addr()?;
        drop(closed);

        // A failed probe must not turn the peer's ICMP reply into a socket failure.
        let probe = [IoSlice::new(b"probe")];
        assert_eq!(socket.send(&probe, Line::new(Link::new(sock_addr, unreachable), 64, None, 5)).await?, 1);
        let mut packets = [BytesMut::zeroed(1500)];
        let mut lines = [Line::default()];
        let result = tokio::time::timeout(Duration::from_millis(100), socket.receive(&mut packets, &mut lines)).await;
        assert!(result.is_err(), "an unreachable peer must leave reception pending: {result:?}");

        let peer = tokio::net::UdpSocket::bind(bind).await?;
        peer.send_to(b"live", sock_addr).await?;
        let received = tokio::time::timeout(Duration::from_secs(1), socket.receive(&mut packets, &mut lines)).await??;
        assert_eq!(received, 1);
        assert_eq!(&packets[0][..lines[0].seg_size as usize], b"live");
        assert_eq!(lines[0].link, Link::new(peer.local_addr()?, sock_addr));
    }
    Ok(())
}
