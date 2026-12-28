use std::borrow::Cow;

use crate::{
    Role, VarInt,
    stream::{CancelStream, StopSending, StreamId},
};

/// Application close information carried by a transport error.
pub trait MaybeAppError {
    /// Return the application code and reason for a local or peer application close.
    /// Transport failures without an application code return `None`.
    fn try_get_app_error(&self) -> Option<(VarInt, Cow<'_, str>)>;
}

impl MaybeAppError for std::io::Error {
    fn try_get_app_error(&self) -> Option<(VarInt, Cow<'_, str>)> {
        None
    }
}

impl MaybeAppError for std::convert::Infallible {
    fn try_get_app_error(&self) -> Option<(VarInt, Cow<'_, str>)> {
        match *self {}
    }
}

/// Stream access on an established QUIC connection.
///
/// Cancelling an open or accept must not consume a stream. Opening waits for
/// credit and returns `None` only when the stream ID space is exhausted.
/// Connection termination wakes pending operations and preserves the first
/// close reason across repeated calls. Stream I/O reports connection loss
/// with [`std::io::ErrorKind::ConnectionAborted`] and a stream reset with
/// [`std::io::ErrorKind::BrokenPipe`].
#[expect(clippy::type_complexity, reason = "Return stream IDs together with their read and write halves")]
pub trait Transport: Send + Sync + 'static {
    /// Terminal connection error reported by the transport.
    type Error: std::error::Error + MaybeAppError + Send + Sync + 'static;

    /// FIN reads as EOF. Resets and connection failures are reported through I/O errors.
    type StreamReader: tokio::io::AsyncRead + StopSending + Unpin + Send + 'static;
    /// Writes drive transmission. Flush waits for acknowledgement of the data,
    /// and shutdown also waits for acknowledgement of the FIN.
    type StreamWriter: tokio::io::AsyncWrite + CancelStream + Unpin + Send + 'static;

    /// The local endpoint's role is fixed for the lifetime of the connection.
    fn role(&self) -> Role;

    fn open_bi(&self) -> impl Future<Output = Result<Option<(StreamId, (Self::StreamReader, Self::StreamWriter))>, Self::Error>> + Send;
    fn accept_bi(&self) -> impl Future<Output = Result<(StreamId, (Self::StreamReader, Self::StreamWriter)), Self::Error>> + Send;
    fn open_uni(&self) -> impl Future<Output = Result<Option<(StreamId, Self::StreamWriter)>, Self::Error>> + Send;
    fn accept_uni(&self) -> impl Future<Output = Result<(StreamId, Self::StreamReader), Self::Error>> + Send;

    /// Initiate application close immediately. Await the returned future for the
    /// terminal error after draining. Dropping the future does not cancel closing.
    fn close(&self, code: VarInt, reason: &str) -> impl Future<Output = Self::Error> + Send + 'static;
}
