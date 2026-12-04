//! Bare h3x HTTP/3 endpoints for the ESP lamp example.
mod transport;

#[cfg(all(test, not(target_os = "espidf")))]
mod tests;

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use dquic::{ArcConnection, CertificateDer, Endpoint, ParameterId, PrivateKeyDer, QuicEndpoint, Scope, qbase::datagram::MAX_DATAGRAM_SIZE};
use h3x::{ALPN, Body, ErrorCode, H3Connection, ReadRequest, Role, Settings, WriteResponse};
#[cfg(not(target_os = "espidf"))]
use h3x::{ReadResponse, WriteRequest};
#[cfg(not(target_os = "espidf"))]
use http::Request;
use http::{Method, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use tokio::{sync::Semaphore, time::timeout};
use transport::Transport;

use crate::Error;

type SetLamp = fn(bool) -> Result<bool, Error>;
type Connection = H3Connection<Transport>;

const MAX_FIELD_SECTION_SIZE: u64 = 2 * 1024;
const INITIAL_CONNECTION_WINDOW: u32 = 16 * 1024;
const INITIAL_BIDI_STREAM_WINDOW: u32 = 8 * 1024;
const INITIAL_UNI_STREAM_WINDOW: u32 = 4 * 1024;
const MAX_HTTP3_CONNECTIONS: usize = 1;
#[cfg(not(target_os = "espidf"))]
const MAX_LAMP_RESPONSE_BODY_SIZE: usize = 1024;

#[cfg(not(target_os = "espidf"))]
pub fn client_endpoint() -> Result<QuicEndpoint, Error> {
    let mut endpoint = QuicEndpoint::anonymous();
    configure(&mut endpoint, Role::Client)?;
    Ok(endpoint)
}

#[cfg(not(target_os = "espidf"))]
pub async fn control((_, _, native): dquic::Connected, on: bool) -> Result<(StatusCode, Vec<u8>), Error> {
    if native.alpn() != ALPN {
        return Err("server did not negotiate h3".into());
    }
    let connection = http3_connection(native.clone(), Role::Client)?;
    let result = async {
        connection.peer_settings().await?;
        eprintln!("HTTP/3 connection initialized");
        request(&connection, Method::POST, if on { "/lamp/on" } else { "/lamp/off" }, b"").await
    }
    .await;
    let closed = if result.is_ok() {
        connection.goaway().await
    } else {
        connection.close("lamp command failed", ErrorCode::NoError.as_u64())
    };
    native.close(ErrorCode::NoError.as_u64().try_into()?, "lamp command finished").await;
    closed?;
    result
}

#[cfg(not(target_os = "espidf"))]
async fn request(connection: &Connection, method: Method, path: &str, body: &'static [u8]) -> Result<(StatusCode, Vec<u8>), Error> {
    let (writer, reader) = connection.open_bi().await?;
    let request =
        Request::builder().method(method.clone()).uri(format!("https://localhost{path}")).body(Full::new(Bytes::from_static(body)))?;
    let (written, response) =
        tokio::join!(writer.write_request(request, connection.qpack().clone()), reader.read_response(method, connection.qpack().clone()),);
    let (parts, mut body) = response?.into_parts();
    // A server can finish an error response before stopping an unread request body.
    if parts.status.is_success() {
        written?;
    }
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            if bytes.len() + data.len() > MAX_LAMP_RESPONSE_BODY_SIZE {
                return Err("HTTP/3 lamp response exceeds 1 KiB".into());
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok((parts.status, bytes))
}

fn http3_connection(native: ArcConnection, role: Role) -> h3x::Result<Connection> {
    // Use literal QPACK fields and a small field-section limit.
    H3Connection::new(Transport::new(native, role), Settings::new(MAX_FIELD_SECTION_SIZE, 0, 0)?, |_| {})
}

fn configure(endpoint: &mut QuicEndpoint, role: Role) -> Result<(), Error> {
    endpoint.set_alpn(vec![ALPN.to_vec()]);
    for (id, value) in [
        (ParameterId::InitialMaxStreamsBidi, 2u32),
        (ParameterId::InitialMaxStreamsUni, 3),
        (ParameterId::InitialMaxData, INITIAL_CONNECTION_WINDOW),
        (ParameterId::InitialMaxStreamDataBidiLocal, INITIAL_BIDI_STREAM_WINDOW),
        (ParameterId::InitialMaxStreamDataBidiRemote, INITIAL_BIDI_STREAM_WINDOW),
        (ParameterId::InitialMaxStreamDataUni, INITIAL_UNI_STREAM_WINDOW),
        (ParameterId::MaxUdpPayloadSize, MAX_DATAGRAM_SIZE as u32),
        (ParameterId::ActiveConnectionIdLimit, 2),
    ] {
        endpoint.set_parameters(role, id, value)?;
    }
    Ok(())
}

/// Register an h3 server using the existing sample TLS identity and network sockets.
pub fn listen(set_lamp: SetLamp) -> Result<(), Error> {
    let identity = Endpoint::new(
        "localhost",
        vec![CertificateDer::from(include_bytes!("../../../examples/keychain/server.der").as_slice())],
        PrivateKeyDer::try_from(include_bytes!("../../../examples/keychain/server.key.der").as_slice())?,
        include_bytes!("../../../examples/keychain/server.ocsp").to_vec(),
    )?;
    let mut endpoint = QuicEndpoint::from(identity);
    configure(&mut endpoint, Role::Server)?;
    let permits = Arc::new(Semaphore::new(MAX_HTTP3_CONNECTIONS));
    endpoint.listen(Scope::Loopback | Scope::Internal | Scope::External, move |(_, _, native)| {
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            native.close(0x0107u32.into(), "HTTP/3 server busy");
            return;
        };
        tokio::spawn(async move {
            let _permit = permit;
            #[cfg(target_os = "espidf")]
            crate::report_heap("HTTP/3 handshake complete");
            let result = async {
                let connection = http3_connection(native, Role::Server)?;
                let result = timeout(Duration::from_secs(60), serve(&connection, set_lamp)).await;
                connection.close("lamp connection finished", ErrorCode::NoError.as_u64())?;
                result?
            }
            .await;
            println!("HTTP3: connection finished {result:?}");
            #[cfg(target_os = "espidf")]
            crate::report_heap("HTTP/3 connection finished");
        });
    })?;
    Ok(())
}

async fn serve(connection: &Connection, set_lamp: SetLamp) -> Result<(), Error> {
    #[cfg(target_os = "espidf")]
    crate::report_heap("HTTP/3 initialized");
    loop {
        let (writer, reader) = connection.accept_bi().await?;
        timeout(Duration::from_secs(8), async {
            let request = reader.read_request(connection.qpack().clone()).await?;
            let (parts, mut body) = request.into_parts();
            let (status, payload) = lamp_response(&parts.method, parts.uri.path(), &mut body, set_lamp).await?;
            let mut response = Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::CONTENT_LENGTH, payload.len());
            if status == StatusCode::METHOD_NOT_ALLOWED {
                response = response.header(header::ALLOW, "POST");
            }
            let response = response.body(Full::new(Bytes::from_static(payload)).map_err(Into::into).boxed_unsync())?;
            writer.write_response(response, parts.method, connection.qpack().clone()).await?;
            Ok::<(), Error>(())
        })
        .await??;
    }
}

async fn lamp_response(method: &Method, path: &str, body: &mut Body, set_lamp: SetLamp) -> Result<(StatusCode, &'static [u8]), Error> {
    let on = match path {
        "/lamp/on" => true,
        "/lamp/off" => false,
        _ => return Ok((StatusCode::NOT_FOUND, b"{\"error\":\"not found\"}\n")),
    };
    if *method != Method::POST {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, b"{\"error\":\"use POST\"}\n"));
    }
    while let Some(frame) = body.frame().await {
        if frame?.into_data().is_ok_and(|bytes| !bytes.is_empty()) {
            return Ok((StatusCode::PAYLOAD_TOO_LARGE, b"{\"error\":\"body must be empty\"}\n"));
        }
    }
    match set_lamp(on) {
        Ok(level) if level == on => {
            println!("LAMP: GPIO6 level={}", u8::from(level));
            let payload: &'static [u8] = if level {
                b"{\"lamp\":\"on\",\"gpio\":6,\"level\":1}\n"
            } else {
                b"{\"lamp\":\"off\",\"gpio\":6,\"level\":0}\n"
            };
            Ok((StatusCode::OK, payload))
        }
        result => {
            eprintln!("LAMP: GPIO6 failed: {result:?}");
            Ok((StatusCode::INTERNAL_SERVER_ERROR, b"{\"error\":\"GPIO write failed\"}\n"))
        }
    }
}
