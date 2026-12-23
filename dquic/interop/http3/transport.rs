//! Adapter from dquic's bidirectional and unidirectional streams to h3x.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use dquic::{ArcConnection, CancelStream, StopSending, StreamError, StreamReader, StreamWriter, VarInt};
use h3x::{Error, ErrorCode, Result, Role, TransportError};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) struct Transport {
    connection: ArcConnection,
    role: Role,
}

impl Transport {
    pub(super) fn new(connection: ArcConnection, role: Role) -> Self {
        Self { connection, role }
    }
}

fn connection_error(error: &dquic::qtransport::Error) -> Error {
    match error {
        dquic::qtransport::Error::App(error) => {
            ErrorCode::try_from(error.error_code()).unwrap_or(ErrorCode::InternalError).connection(error.reason())
        }
        dquic::qtransport::Error::Quic(error) => ErrorCode::InternalError.connection(error.to_string()),
    }
}

pub(crate) struct Stream<S>(S);

impl<S> TransportError for Stream<S> {
    fn map_error(error: io::Error) -> Error {
        match error.get_ref().and_then(|source| source.downcast_ref::<StreamError>()) {
            Some(StreamError::Connection(error)) => connection_error(error),
            Some(StreamError::Reset(error)) => {
                ErrorCode::try_from(error.error_code().into_u64()).unwrap_or(ErrorCode::InternalError).stream(error.to_string())
            }
            Some(StreamError::Stopped(code)) => {
                ErrorCode::try_from(code.into_u64()).unwrap_or(ErrorCode::InternalError).stream(error.to_string())
            }
            _ => Error::from_stream_io(error),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Stream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: StopSending> qrecovery::recv::StopSending for Stream<S> {
    fn stop(&mut self, code: u64) {
        self.0.stop(VarInt::try_from(code).expect("HTTP/3 error code must fit in a QUIC variable-length integer"));
    }
}

impl<S: CancelStream> qrecovery::send::CancelStream for Stream<S> {
    fn cancel(&mut self, code: u64) {
        self.0.cancel(VarInt::try_from(code).expect("HTTP/3 error code must fit in a QUIC variable-length integer"));
    }
}

impl h3x::Transport for Transport {
    type StreamReader = Stream<StreamReader>;
    type StreamWriter = Stream<StreamWriter>;

    fn role(&self) -> Role {
        self.role
    }

    async fn open_bi(&self) -> Result<Option<(u64, (Self::StreamReader, Self::StreamWriter))>> {
        let stream = self.connection.open_bi_stream().await.map_err(|error| connection_error(&error))?;
        Ok(stream.map(|(id, (reader, writer))| (id.into(), (Stream(reader), Stream(writer)))))
    }

    async fn accept_bi(&self) -> Result<(u64, (Self::StreamReader, Self::StreamWriter))> {
        let (id, (reader, writer)) = self.connection.accept_bi_stream().await.map_err(|error| connection_error(&error))?;
        Ok((id.into(), (Stream(reader), Stream(writer))))
    }

    async fn open_uni(&self) -> Result<Option<(u64, Self::StreamWriter)>> {
        let stream = self.connection.open_uni_stream().await.map_err(|error| connection_error(&error))?;
        Ok(stream.map(|(id, writer)| (id.into(), Stream(writer))))
    }

    async fn accept_uni(&self) -> Result<(u64, Self::StreamReader)> {
        let (id, reader) = self.connection.accept_uni_stream().await.map_err(|error| connection_error(&error))?;
        Ok((id.into(), Stream(reader)))
    }

    fn close(&self, reason: String, code: u64) -> Result<()> {
        let code = VarInt::try_from(code).map_err(|error| ErrorCode::InternalError.connection(error.to_string()))?;
        self.connection.clone().close(code, &reason);
        Ok(())
    }
}
