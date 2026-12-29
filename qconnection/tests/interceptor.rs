mod common;

use std::{sync::Arc, time::Duration};

use bytes::BytesMut;
use qbase::{
    Epoch,
    cid::ConnectionId,
    error::ErrorKind,
    net::route::Pathway,
    param::{ClientParameters, ParameterId, WriteParameters},
    role::Role,
};
use qconnection::{Interceptor, QuicEndpointRegistry, Scope};
use qtls::{ClientStart, QuicVersion, TlsEvent};

#[tokio::test]
async fn interceptor_returns_the_client_hello_error_only_once() {
    let interceptor = Interceptor::new();
    assert!(interceptor.write([0; 4]));
    assert!(matches!(interceptor.clone().read().await.unwrap_err().kind(), ErrorKind::Crypto(_)));
    assert!(matches!(interceptor.read().await, Err(qconnection::Error::Quic(error)) if error.reason() == "ClientHello was already read"));
}

#[tokio::test]
async fn interceptor_upgrades_a_fragmented_client_hello_into_server_tls() {
    let (client_parameters, _) = common::parameters();
    let client = common::anonymous_client();
    let endpoint = common::quic_endpoint();
    endpoint.listen(Scope::Loopback | Scope::Internal, |_| {}).unwrap();
    let mut encoded_client_parameters = BytesMut::new();
    encoded_client_parameters.put_parameters(&client_parameters);
    let mut client = client
        .start(ClientStart {
            server_name: "localhost".try_into().unwrap(),
            quic_version: QuicVersion::V1,
            local_transport_parameters: encoded_client_parameters.freeze(),
        })
        .unwrap();
    let Some(TlsEvent::WriteCrypto { epoch, bytes }) = client.next_event() else {
        panic!("client must emit ClientHello first")
    };
    assert_eq!(epoch, Epoch::Initial);

    let interceptor = Interceptor::new();
    let writer = interceptor.clone();
    let waiting = tokio::spawn(interceptor.read());
    for chunk in bytes.chunks(3) {
        writer.write(chunk);
    }
    let hello = waiting.await.unwrap().unwrap();
    assert_eq!(hello.server_name(), Some("localhost"));
    let parsed = ClientParameters::parse_from_bytes(hello.transport_parameters()).unwrap();
    assert_eq!(
        parsed.get::<ConnectionId>(ParameterId::InitialSourceConnectionId),
        client_parameters.get::<ConnectionId>(ParameterId::InitialSourceConnectionId)
    );

    let server = QuicEndpointRegistry::global().listener(hello.server_name()).unwrap();
    let scid = ConnectionId::from_slice(b"server00");
    let odcid = ConnectionId::from_slice(b"original");
    let start = || server.on_connected_with(QuicVersion::V1, hello.clone(), scid, odcid).unwrap();
    let first = start();
    assert!(Pathway::new("1.1.1.1:4433".parse().unwrap(), "127.0.0.1:4433".parse().unwrap(),).belongs_to(first.scopes));
    assert_eq!(
        first.client_parameters.get::<ConnectionId>(ParameterId::InitialSourceConnectionId),
        client_parameters.get::<ConnectionId>(ParameterId::InitialSourceConnectionId)
    );
    assert_eq!(first.server_parameters.get::<ConnectionId>(ParameterId::InitialSourceConnectionId), scid);
    assert_eq!(first.server_parameters.get::<ConnectionId>(ParameterId::OriginalDestinationConnectionId), odcid);
    assert!(matches!(first.tls.read_keys().await.unwrap(), qtls::InstalledKeys::Handshake(_)));

    let initial_max_data = first.server_parameters.get::<qbase::varint::VarInt>(ParameterId::InitialMaxData);
    endpoint.set_parameters(Role::Server, ParameterId::InitialMaxData, 123_456u32).unwrap();
    endpoint.keep_alive(Duration::ZERO);
    let updated = start();
    assert_eq!(first.server_parameters.get::<qbase::varint::VarInt>(ParameterId::InitialMaxData), initial_max_data);
    assert_eq!(first.defer_idle_timeout, Duration::from_secs(60));
    assert_eq!(updated.defer_idle_timeout, Duration::ZERO);
    assert_eq!(
        updated.server_parameters.get::<qbase::varint::VarInt>(ParameterId::InitialMaxData),
        qbase::varint::VarInt::from(123_456u32)
    );
    assert!(Arc::ptr_eq(&first.accept_cb, &updated.accept_cb));

    endpoint.listen(Scope::External, |_| {}).unwrap();
    let replaced = start();
    assert!(!Arc::ptr_eq(&first.accept_cb, &replaced.accept_cb));
    assert!(Pathway::new("127.0.0.1:4433".parse().unwrap(), "1.1.1.1:4433".parse().unwrap(),).belongs_to(replaced.scopes));
    endpoint.dismiss();
    assert!(server.on_connected_with(QuicVersion::V1, hello, scid, odcid).is_err());
}
