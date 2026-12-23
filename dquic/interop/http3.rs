mod transport;

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use bytes::Bytes;
use dquic::ArcConnection;
use h3x::{Body, H3Connection, ReadRequest, ReadResponse, Role, Settings, WriteRequest, WriteResponse};
use http::{Method, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, StreamBody};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use transport::Transport;

use super::{Error, http09};

pub(crate) type Connection = H3Connection<Transport>;

pub(crate) fn connection(native: ArcConnection, role: Role) -> Result<Connection, Error> {
    if native.alpn() != h3x::ALPN {
        return Err("peer did not negotiate h3".into());
    }
    Ok(H3Connection::new(Transport::new(native, role), Settings::default(), |_| {})?)
}

pub(crate) async fn serve(native: ArcConnection, root: Arc<PathBuf>) -> Result<(), Error> {
    let connection = connection(native.clone(), Role::Server)?;
    while let Ok((writer, reader)) = connection.accept_bi().await {
        let connection = connection.clone();
        let native = native.clone();
        let root = root.clone();
        tokio::spawn(async move {
            let result = async {
                let request = reader.read_request(connection.qpack().clone()).await?;
                let (parts, mut body) = request.into_parts();
                while let Some(frame) = body.frame().await {
                    frame?;
                }
                let path = parts.uri.path_and_query().map_or("/", |path| path.as_str());
                let response = response(&parts.method, path, &root).await?;
                writer.write_response(response, parts.method, connection.qpack().clone()).await?;
                Ok::<_, Error>(())
            }
            .await;
            if let Err(error) = result {
                eprintln!("HTTP/3 stream failed: {error}");
                native.close(h3x::ErrorCode::InternalError.as_u64().try_into().unwrap(), "HTTP/3 request failed");
            }
        });
    }
    Ok(())
}

async fn response(method: &Method, path: &str, root: &Path) -> Result<http::Response<Body>, Error> {
    let file = if *method == Method::GET {
        http09::open_file(path, root).await
    } else {
        return Ok(http::Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("allow", "GET")
            .body(Empty::<Bytes>::new().map_err(Into::into).boxed_unsync())?);
    };
    let file = match file {
        Ok(file) => file,
        Err(error) => {
            let status = match error.kind() {
                io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
                io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied => StatusCode::BAD_REQUEST,
                _ => return Err(error.into()),
            };
            return Ok(http::Response::builder().status(status).body(Empty::<Bytes>::new().map_err(Into::into).boxed_unsync())?);
        }
    };
    let length = file.metadata().await?.len();
    let chunks = futures::stream::try_unfold(file, |mut file| async move {
        let mut bytes = vec![0; 64 * 1024];
        let length = file.read(&mut bytes).await?;
        bytes.truncate(length);
        Ok::<_, io::Error>((length > 0).then(|| (Frame::data(Bytes::from(bytes)), file)))
    });
    let body = StreamBody::new(chunks).map_err(Into::into).boxed_unsync();
    Ok(http::Response::builder().header("content-length", length).body(body)?)
}

pub(crate) async fn download(
    connection: &Connection,
    request: &http09::Request,
    mut output: impl AsyncWrite + Unpin,
) -> Result<u64, Error> {
    let (writer, reader) = connection.open_bi().await?;
    let request = http::Request::builder()
        .method(Method::GET)
        .uri(format!("https://{}{}", request.authority, request.path))
        .body(Empty::<Bytes>::new())?;
    let send = async {
        // RFC 9114 §4.1 permits the server to stop reading a request and still send a complete response.
        match writer.write_request(request, connection.qpack().clone()).await {
            Err(h3x::Error::Stream(error)) if error.code == h3x::ErrorCode::NoError => Ok(()),
            result => result,
        }
    };
    let (_, response) = tokio::try_join!(send, reader.read_response(Method::GET, connection.qpack().clone()))?;
    if response.status() != StatusCode::OK {
        return Err(format!("HTTP/3 response status: {}", response.status()).into());
    }
    let mut body = response.into_body();
    let mut bytes = 0;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            output.write_all(&data).await?;
            bytes += data.len() as u64;
        }
    }
    output.flush().await?;
    Ok(bytes)
}

#[cfg(test)]
#[tokio::test]
async fn file_responses_validate_methods_paths_and_binary_bodies() {
    let root = std::env::temp_dir().join(format!("dquic-http3-response-{}", std::process::id()));
    std::fs::create_dir_all(root.join("www")).unwrap();
    std::fs::write(root.join("www/payload.bin"), b"\x00\xffbinary").unwrap();
    std::fs::write(root.join("secret"), b"private").unwrap();
    let served = response(&Method::GET, "/payload.bin", &root.join("www")).await.unwrap();
    assert_eq!(served.status(), StatusCode::OK);
    assert_eq!(served.headers()["content-length"], "8");
    assert_eq!(served.into_body().collect().await.unwrap().to_bytes(), b"\x00\xffbinary".as_slice());
    for (method, path, status) in [
        (Method::POST, "/payload.bin", StatusCode::METHOD_NOT_ALLOWED),
        (Method::GET, "/missing.bin", StatusCode::NOT_FOUND),
        (Method::GET, "/../secret", StatusCode::BAD_REQUEST),
        (Method::GET, "/payload.bin?query", StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(response(&method, path, &root.join("www")).await.unwrap().status(), status);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("secret"), root.join("www/link")).unwrap();
        assert_eq!(response(&Method::GET, "/link", &root.join("www")).await.unwrap().status(), StatusCode::BAD_REQUEST);
    }
    std::fs::remove_dir_all(root).unwrap();
}
