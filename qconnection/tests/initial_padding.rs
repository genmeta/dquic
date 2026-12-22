mod common;

use std::{future::poll_fn, io::IoSliceMut, sync::Arc, task::Context, time::Duration};

use bytes::BytesMut;
use common::opening::DataOpen as _;
use futures::FutureExt;
use qbase::{
    cid::ConnectionId,
    frame::{CryptoFrame, Frame},
    net::{
        addr::EndpointAddr,
        route::{Line, Link, Pathway},
    },
    packet::{DataHeader, LongHeaderBuilder, Packet, PacketContent, PacketReader, long},
};
use qconnection::{Scope, ServerRegistry, TlsContext};
use qprotocol::{QuicProtocol, UdpSocket};
use qrecovery::journal::ArcSentJournal;
use qtransport::router::QuicRouter;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_coalesces_ack_and_handshake_when_initial_padding_is_outside_the_packet() {
    common::quic_endpoint().listen(Scope::Loopback, |_| {}).unwrap();
    let server = Arc::new(UdpSocket::bind("127.0.0.1:0".parse().unwrap(), common::loopback_ifindex()).unwrap());
    let client = UdpSocket::bind("127.0.0.1:0".parse().unwrap(), common::loopback_ifindex()).unwrap();
    let local = EndpointAddr::direct(server.address());
    let remote = EndpointAddr::direct(client.address());
    QuicProtocol::global().register(local, &server).unwrap();

    let tls_client = common::anonymous_client();
    let (parameters, _) = common::parameters();
    let tls = TlsContext::client(&tls_client, "localhost".try_into().unwrap(), &parameters).unwrap();
    let (_, hello) = tls.read_msg().await.unwrap();
    let odcid = ConnectionId::from_slice(b"original");
    let scid = ConnectionId::from_slice(b"client00");
    let keys = tls_client.initial_keys(qtls::QuicVersion::V1, odcid.as_ref()).unwrap();
    let data = [hello];
    let mut crypto = (CryptoFrame::new(0u32.into(), (data[0].len() as u32).into()), data.as_slice());
    let mut bytes = BytesMut::zeroed(1200);
    let mut packet = qtransport::send::Packet::new(
        DataHeader::Long(LongHeaderBuilder::with_cid(odcid, scid).initial(vec![]).into()),
        ArcSentJournal::default().next_pn().unwrap(),
        &keys.sealing,
    );
    let mut frames = Vec::new();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        packet.assemble(
            &mut cx,
            &mut std::io::Cursor::new(bytes.as_mut()),
            1200,
            PacketContent::EffectivePayload,
            &mut frames,
            &mut [&mut crypto],
        ),
        std::task::Poll::Ready((n, _)) if n > 0
    ));
    // Match aioquic: the UDP datagram is 1200 bytes, but the protected Initial
    // only occupies its prefix. The remaining datagram bytes still grant credit.
    assert!(packet.len() <= 600);
    packet.padding(&mut bytes, 600 - packet.len());
    packet.seal(&mut bytes[..600]);
    QuicRouter::global().receive(bytes, Pathway::new(local, remote), Link::new(server.address(), client.address()), 8);

    let mut bytes = [0; 3 * 1200 + 1];
    let mut lines = [Line::default()];
    tokio::time::timeout(Duration::from_secs(2), poll_fn(|cx| client.poll_recv(cx, &mut [IoSliceMut::new(&mut bytes)], &mut lines)))
        .await
        .expect("server must reply without waiting for another client datagram")
        .unwrap();
    QuicProtocol::global().unregister(local, &server);
    ServerRegistry::global().remove("localhost");

    let length = lines[0].seg_size as usize;
    assert!(length <= 3 * 1200, "server exceeded the datagram's amplification allowance");
    let mut packets = PacketReader::new(BytesMut::from(&bytes[..length]), 8);
    let Some(Ok(Packet::Data(initial))) = packets.next() else {
        panic!("expected an Initial in the first datagram");
    };
    assert!(matches!(initial.header, DataHeader::Long(long::DataHeader::Initial(_))));
    let (_, frames) = keys.opening.open_data(initial, |pn| Ok(pn.decode(0)), Duration::ZERO).unwrap().unwrap();
    let mut acked = false;
    for frame in frames {
        match frame.unwrap().0 {
            Frame::Ack(ack) => {
                assert_eq!(ack.largest(), 0);
                acked = true;
            }
            Frame::Crypto(frame, bytes) => {
                assert_eq!(frame.offset(), 0);
                assert_eq!(bytes[0], 2, "first TLS message must be ServerHello");
                tls.write_msg(qbase::Epoch::Initial, &bytes).unwrap();
            }
            _ => {}
        }
    }
    assert!(acked, "first Initial must ACK the ClientHello");
    let Some(Ok(qtls::InstalledKeys::Handshake(keys))) = tls.read_keys().now_or_never() else {
        panic!("first Initial must also carry ServerHello");
    };
    let Some(Ok(Packet::Data(handshake))) = packets.next() else {
        panic!("expected a Handshake packet in the same datagram");
    };
    assert!(matches!(handshake.header, DataHeader::Long(long::DataHeader::Handshake(_))));
    let (_, mut frames) = keys.opening.open_data(handshake, |pn| Ok(pn.decode(0)), Duration::ZERO).unwrap().unwrap();
    assert!(frames.any(|frame| matches!(frame.unwrap().0, Frame::Crypto(frame, bytes) if frame.offset() == 0 && !bytes.is_empty())));
}
