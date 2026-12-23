use std::{
    io,
    path::{Component, Path, PathBuf},
};

use dquic::{
    ArcConnection, StreamError,
    qbase::error::{Error, ErrorKind},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const ALPN: &[u8] = b"hq-interop";

pub(crate) struct Request {
    pub authority: String,
    pub path: String,
    pub filename: String,
}

impl Request {
    pub fn parse(url: &str) -> io::Result<Self> {
        let (authority, path) = url
            .strip_prefix("https://")
            .and_then(|url| url.split_once('/'))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected https://host/path"))?;
        if authority.is_empty()
            || authority.bytes().any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control() || b"@?#\\".contains(&byte))
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid URL authority"));
        }
        let path = format!("/{path}");
        let relative = relative_path(&path)?;
        let filename = relative.file_name().unwrap().to_string_lossy().into_owned();
        Ok(Self { authority: authority.to_owned(), path, filename })
    }
}

pub(crate) fn is_normal_close(error: &io::Error) -> bool {
    match error.get_ref().and_then(|error| error.downcast_ref::<StreamError>()) {
        Some(StreamError::Connection(Error::App(error))) => error.error_code() == 0,
        Some(StreamError::Connection(Error::Quic(error))) => error.kind() == ErrorKind::None,
        _ => false,
    }
}

pub(crate) async fn serve(reader: impl AsyncRead + Unpin, mut writer: impl AsyncWrite + Unpin, root: &Path) -> io::Result<u64> {
    let mut request = Vec::new();
    reader.take(8193).read_to_end(&mut request).await?;
    if request.len() > 8192 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP/0.9 request is too long"));
    }
    let path = std::str::from_utf8(&request)
        .ok()
        .and_then(|request| request.strip_prefix("GET "))
        .and_then(|path| path.strip_suffix("\r\n"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "expected GET /path followed by CRLF and FIN"))?;
    let mut file = open_file(path, root).await?;
    // Queue FIN with the last write, without yielding for an EOF read or waiting for body ACKs.
    let length = file.metadata().await?.len();
    let mut buf = vec![0; 16 * 1024];
    let mut remaining = length;
    while remaining > 0 {
        let n = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n]).await?;
        writer.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }
    if let Err(error) = writer.shutdown().await
        && !is_normal_close(&error)
    {
        return Err(error);
    }
    Ok(length)
}

pub(crate) async fn download(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    path: &str,
    mut output: impl AsyncWrite + Unpin,
    key_update: Option<&ArcConnection>,
) -> io::Result<u64> {
    writer.write_all(format!("GET {path}\r\n").as_bytes()).await?;
    let response = async {
        let mut bytes = 0;
        if let Some(connection) = key_update {
            bytes = tokio::io::copy(&mut (&mut reader).take(64 * 1024), &mut output).await?;
            connection.update_keys().map_err(io::Error::other)?;
            eprintln!("Initiated key update after {bytes} response bytes");
        }
        bytes += tokio::io::copy(&mut reader, &mut output).await?;
        output.flush().await?;
        Ok(bytes)
    };
    // Start the request FIN first, then let a complete response finish the download.
    tokio::pin!(response);
    tokio::select! {
        biased;
        result = writer.shutdown() => {
            result?;
            response.await
        }
        result = &mut response => result,
    }
}

pub(crate) async fn open_file(path: &str, root: &Path) -> io::Result<tokio::fs::File> {
    let relative = relative_path(path)?;
    let root = tokio::fs::canonicalize(root).await?;
    let file = tokio::fs::canonicalize(root.join(relative)).await?;
    if !file.starts_with(&root) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "request escapes the file root"));
    }
    tokio::fs::File::open(file).await
}

fn relative_path(path: &str) -> io::Result<PathBuf> {
    let relative = path.strip_prefix('/').map(Path::new);
    match relative {
        Some(relative)
            if !relative.as_os_str().is_empty()
                && relative.components().all(|component| matches!(component, Component::Normal(_)))
                && !path.bytes().any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control() || b"\\?#".contains(&byte)) =>
        {
            Ok(relative.to_owned())
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTP/0.9 file path")),
    }
}
