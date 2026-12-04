use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use dquic::{Dock, NameService, RootCerts, SystemDNS};
use futures_util::FutureExt;
use tokio::time::timeout;

use super::*;

static LAMP: AtomicBool = AtomicBool::new(false);
static WRITES: AtomicUsize = AtomicUsize::new(0);

fn mock_lamp(on: bool) -> Result<bool, Error> {
    WRITES.fetch_add(1, Ordering::SeqCst);
    LAMP.store(on, Ordering::SeqCst);
    Ok(on)
}

#[tokio::test]
async fn http3_lamp_routes_and_connection_lifecycle() -> Result<(), Error> {
    timeout(Duration::from_secs(30), async {
        RootCerts::set([CertificateDer::from(include_bytes!("../../../examples/keychain/ca.der").as_slice())])?;
        NameService::add(Arc::new(SystemDNS));
        let dock = Dock::global();
        let server_socket = dock.ephemeral_socket("127.0.0.1:0".parse()?)?;
        let _client_socket = dock.use_socket("127.0.0.1:0".parse()?)?;
        let bound = server_socket.socket().address();
        listen(mock_lamp)?;
        let mut endpoint = QuicEndpoint::anonymous();
        configure(&mut endpoint, Role::Client)?;
        let (_, remote, native) = endpoint.connect(format!("localhost:{}", bound.port())).await?;
        assert_eq!(native.alpn(), ALPN);
        assert_eq!(remote.name(), "localhost");
        let connection = http3_connection(native.clone(), Role::Client)?;
        let settings = connection.peer_settings().await?;
        assert_eq!(settings.get(h3x::SETTINGS_MAX_FIELD_SECTION_SIZE), Some(MAX_FIELD_SECTION_SIZE));

        let (status, body) = request(&connection, Method::POST, "/lamp/on", b"").await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"{\"lamp\":\"on\",\"gpio\":6,\"level\":1}\n");
        assert!(LAMP.load(Ordering::SeqCst));
        assert_eq!(WRITES.load(Ordering::SeqCst), 1);

        assert_eq!(request(&connection, Method::GET, "/lamp/off", b"").await?.0, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(request(&connection, Method::POST, "/missing", b"").await?.0, StatusCode::NOT_FOUND);
        assert_eq!(request(&connection, Method::POST, "/lamp/off", b"unexpected").await?.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(LAMP.load(Ordering::SeqCst));
        assert_eq!(WRITES.load(Ordering::SeqCst), 1);

        let (status, body) = request(&connection, Method::POST, "/lamp/off", b"").await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"{\"lamp\":\"off\",\"gpio\":6,\"level\":0}\n");
        assert!(!LAMP.load(Ordering::SeqCst));
        assert_eq!(WRITES.load(Ordering::SeqCst), 2);

        connection.clone().goaway().await?;
        let error = connection.open_bi().await.err().expect("closed connection accepted a new stream");
        assert_eq!(error.code, ErrorCode::RequestRejected);
        drop(connection);
        native.close(0u32.into(), "test complete").await;

        for on in [true, false] {
            let connected = endpoint.connect(format!("localhost:{}", bound.port())).await?;
            let native = connected.2.clone();
            let (status, _) = control(connected, on).await?;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(LAMP.load(Ordering::SeqCst), on);
            assert!(native.close(0u32.into(), "test complete").now_or_never().is_some(), "control returned before QUIC termination");
        }
        dquic::qconnection::ServerRegistry::global().remove("localhost");
        Ok::<(), Error>(())
    })
    .await?
}
