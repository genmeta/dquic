#![cfg(unix)]

use std::{io, io::IoSlice, sync::Arc};

use qbase::{
    datagram::forward::Payload,
    net::{
        addr::EndpointAddr,
        route::{Link, Pathway},
    },
};
use qprotocol::{
    ArcAddrBook, Dock, UdpSocket,
    protocol::stun::{Message, Request, StunError, TransactionId},
};

fn payload(pathway: Pathway) -> Payload {
    let offset = 2 + pathway.local().encoding_size() + pathway.remote().encoding_size();
    let mut bytes = bytes::BytesMut::zeroed(offset + 1);
    bytes[offset] = 0x40;
    Payload::from_raw(&pathway, bytes, offset).unwrap()
}

#[tokio::test]
async fn fatal_protocol_sends_recycle_the_cached_address_and_remove_all_records() {
    let dock = Dock::global();
    let (sent, mut recycled) = tokio::sync::mpsc::unbounded_channel();
    dock.on_socket_closed(Arc::new(move |address, error| {
        assert!(Dock::global().find_socket(address).is_none());
        assert!(Dock::global().topology().quic().find_socket(EndpointAddr::direct(address)).is_none());
        Dock::global().recycle(address, io::ErrorKind::Interrupted.into());
        sent.send((address, error)).unwrap();
    }));
    dock.with_socket_factory(Arc::new(|address| UdpSocket::bind(address, u32::MAX)));
    let topology = dock.topology();
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        for protocol in ["quic", "stun", "stun_response", "forward"] {
            let socket = dock.use_socket(bind.parse().unwrap()).unwrap();
            let address = socket.address();
            let peer = tokio::net::UdpSocket::bind(bind).await.unwrap();
            let link = Link::new(address, peer.local_addr().unwrap());
            let pathway = Pathway::from(link);
            let alias = EndpointAddr::mediate(address, address);
            topology.quic().register(alias, &socket).unwrap();
            ArcAddrBook::global().add_endpoint_addr(address, alias).unwrap();
            topology.forward().serve(address, &socket);
            topology.forward().serve(link.dst, &socket);
            let send_error = match protocol {
                "quic" => Some(topology.quic().send(pathway, &[IoSlice::new(b"probe")]).await.unwrap_err()),
                "stun" => {
                    let error = topology.stun().new_transaction().request(link, Request::default()).await.unwrap_err();
                    let StunError::Io(error) = error else {
                        panic!("expected a socket error, got {error:?}");
                    };
                    Some(error)
                }
                "stun_response" => {
                    topology
                        .stun()
                        .on_datagram(&socket, TransactionId::random(), Message::Request(Request::default()), link)
                        .await
                        .unwrap();
                    None
                }
                "forward" => Some(topology.forward().on_datagram(link, pathway, payload(pathway)).await.unwrap_err()),
                _ => unreachable!(),
            };
            let (closed, reason) = recycled.try_recv().expect("fatal send must call the global Dock before returning");
            assert_eq!(closed, address);
            if let Some(error) = send_error {
                assert!(qudp::is_fetal(&error), "{error:?}");
                assert_eq!(reason.kind(), error.kind());
                assert_eq!(reason.to_string(), error.to_string());
            }
            assert!(topology.quic().find_socket(alias).is_none());
            assert_eq!(ArcAddrBook::global().try_get_nat_type(Link::new(address, address)), None);
            let error = topology.stun().detect_outer(address, link.dst).await.unwrap_err();
            assert!(matches!(error, StunError::Io(error) if error.kind() == io::ErrorKind::NotFound));
            assert_eq!(topology.forward().on_datagram(link, pathway, payload(pathway)).await.unwrap(), 0);
            assert_eq!(topology.forward().on_datagram(Link::new(link.dst, address), pathway, payload(pathway)).await.unwrap(), 0);
            dock.recycle(address, io::ErrorKind::Interrupted.into());
            assert!(recycled.try_recv().is_err());
        }
    }
    dock.with_socket_factory(Arc::new(|address| UdpSocket::bind(address, 0)));
    let socket = dock.ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.socket().address();
    let pathway = Pathway::from(Link::new(address, peer.local_addr().unwrap()));
    let oversized = vec![0; u16::MAX as usize + 1];
    assert!(topology.quic().send(pathway, &[IoSlice::new(&oversized)]).await.is_err());
    assert!(recycled.try_recv().is_err());
    assert!(dock.find_socket(address).is_some());
    dock.on_socket_closed(Arc::new(|_, _| {}));
}
