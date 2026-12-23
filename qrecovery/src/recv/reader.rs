use std::{
    io::{self},
    ops::DerefMut,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::Stream;
use qbase::{
    frame::{MaxStreamDataFrame, StopSendingFrame, io::SendFrame},
    sid::StreamId,
    varint::VarInt,
};
use qevent::quic::transport::{GranularStreamStates, StreamSide, StreamStateUpdated};
use tokio::io::{AsyncRead, ReadBuf};

use super::recver::{ArcRecver, Recver};
use crate::streams::{GetStreamId, error::StreamError};

pub trait StopSending: GetStreamId {
    /// Tell peer to stop sending data with the given error code.
    ///
    /// If all data has been received (the stream has closed), or the stream has been reset, this method will do
    /// nothing.
    ///
    /// Otherwise, send a [`STOP_SENDING frame`] and wake the pending reader. If FIN and all
    /// stream data arrive before the next read, the data remains readable. Once a read returns
    /// [`StreamError::Stopped`], later reads keep returning the same error.
    ///
    /// The application protocol defines the meaning of the [`VarInt`] error code.
    ///
    /// [`STOP_SENDING frame`]: https://www.rfc-editor.org/rfc/rfc9000.html#name-stop_sending-frames
    fn stop(&mut self, error_code: VarInt);
}

/// The reader part of a QUIC stream.
///
/// A QUIC stream is *reliable*, *ordered*, and *flow-controlled*.
///
/// This struct implements the [`AsyncRead`] trait, allowing you to read an ordered byte stream from
/// the peer, like [`TcpStream`].
///
/// Try to read from the [`Reader`] into a non-empty buffer, the [`Reader`] will block until some data
/// is available, or the stream is closed, or the stream is reset by peer.
///
/// # Note
///
/// The stream must be closed before [`Reader`] dropped.
///
/// The [`read`] returning `Ok(0)` indicates that all data from peer has been read and the stream has
/// `closed`, it is okay to drop the [`Reader`] after that.
///
/// Alternatively, if the [`read`] result an error, its indicates that the stream has been `reset`, or
/// closed duo to other reasons. It's also okay to drop the [`Reader`] after that.
///
/// Calling [`stop`] asks the peer to stop sending and wakes a pending read.
///
/// # Example
///
/// The [`Reader`] is created by the `open_bi_stream`, `accept_bi_stream`, or `accept_uni_stream` methods
/// of `QuicConnection` (in the `quic` crate).
///
/// The following example demonstrates how to read and write data on a QUIC stream:
///
/// ```rust, ignore
/// # use tokio::io::{AsyncWriteExt, AsyncReadExt};
/// # async fn example() -> std::io::Result<()> {
/// let (reader, writer) = quic_connection.open_bi_stream().await?;
///
/// writer.write_all(b"GET README.md\r\n").await?;
/// writer.shutdown().await?;
///
/// let mut response = String::new();
/// let n = reader.read_to_string(&mut response).await?;
/// println!("Response {} bytes: {}", n, response);
/// Ok(())
/// # }
/// ```
///
/// [`TcpStream`]: tokio::net::TcpStream
/// [`read`]: tokio::io::AsyncReadExt::read
/// [`stop`]: Reader::stop
/// [`RESET_STREAM frame`]: https://www.rfc-editor.org/rfc/rfc9000.html#name-reset_stream-frames
#[derive(Debug)]
pub struct Reader<TX> {
    inner: ArcRecver<TX>,
    qlog_span: qevent::telemetry::Span,
    tracing_span: tracing::Span,
}

impl<TX> Reader<TX> {
    /// Create a new [`Reader`] from the given [`Recver`].
    ///
    /// This method is used by the `accept_bi_stream` and `accept_uni_stream` methods of
    /// [`QuicConnection`](crate::QuicConnection).
    pub(crate) fn new(inner: ArcRecver<TX>) -> Self {
        Self { inner, qlog_span: qevent::telemetry::Span::current(), tracing_span: tracing::Span::current() }
    }

    /// Returns the stream ID, even after the stream finishes or fails.
    pub fn stream_id(&self) -> StreamId {
        match &*self.inner.recver() {
            Ok(recver) => recver.stream_id(),
            Err((sid, _)) => *sid,
        }
    }

    #[inline]
    pub fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut impl bytes::BufMut) -> Poll<Result<(), StreamError>>
    where
        TX: SendFrame<MaxStreamDataFrame>,
    {
        let _span = (self.qlog_span.enter(), self.tracing_span.enter());

        let mut recver = self.inner.recver();
        let receiving_state = recver.as_mut().map_err(|(_, e)| e.clone())?;
        // 能相当清楚地看到应用层读取数据驱动的接收状态演变
        match receiving_state {
            Recver::Recv(r) => r.poll_read(cx, buf),
            Recver::SizeKnown(r) => r.poll_read(cx, buf),
            Recver::DataRcvd(r) => {
                r.poll_read(buf);
                if r.is_all_read() {
                    *receiving_state = Recver::DataRead(r.upgrade());
                }
                Poll::Ready(Ok(()))
            }
            Recver::DataRead(_) => Poll::Ready(Ok(())),
            Recver::ResetRcvd(r) => {
                qevent::event!(StreamStateUpdated {
                    stream_id: r.stream_id().id(),
                    stream_type: r.stream_id().dir(),
                    old: GranularStreamStates::ResetReceived,
                    new: GranularStreamStates::ResetRead,
                    stream_side: StreamSide::Receiving
                });
                let error = StreamError::from(*r);
                *receiving_state = Recver::ResetRead(*r);
                Poll::Ready(Err(error))
            }
            Recver::ResetRead(r) => Poll::Ready(Err((*r).into())),
        }
    }

    pub fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, StreamError>>>
    where
        TX: SendFrame<MaxStreamDataFrame>,
    {
        let _span = (self.qlog_span.enter(), self.tracing_span.enter());

        let mut recver = self.inner.recver();
        let receiving_state = recver.as_mut().map_err(|(_, e)| e.clone())?;
        match receiving_state {
            Recver::Recv(r) => r.poll_next(cx).map(Some),
            Recver::SizeKnown(r) => r.poll_next(cx).map(Some),
            Recver::DataRcvd(r) => {
                let Some(data) = r.poll_next() else {
                    return Poll::Ready(None);
                };
                if r.is_all_read() {
                    *receiving_state = Recver::DataRead(r.upgrade());
                }
                Poll::Ready(Some(Ok(data)))
            }
            Recver::DataRead(_) => Poll::Ready(None),
            Recver::ResetRcvd(r) => {
                qevent::event!(StreamStateUpdated {
                    stream_id: r.stream_id().id(),
                    stream_type: r.stream_id().dir(),
                    old: GranularStreamStates::ResetReceived,
                    new: GranularStreamStates::ResetRead,
                    stream_side: StreamSide::Receiving
                });
                let error = StreamError::from(*r);
                *receiving_state = Recver::ResetRead(*r);
                Poll::Ready(Some(Err(error)))
            }
            Recver::ResetRead(r) => Poll::Ready(Some(Err((*r).into()))),
        }
    }
}

impl<TX> GetStreamId for Reader<TX> {
    fn stream_id(&self) -> StreamId {
        Reader::stream_id(self)
    }
}

impl<TX> StopSending for Reader<TX>
where
    TX: SendFrame<StopSendingFrame>,
{
    fn stop(&mut self, error_code: VarInt) {
        let _span = (self.qlog_span.enter(), self.tracing_span.enter());

        match self.inner.recver().as_mut() {
            Ok(Recver::Recv(r)) => r.stop(error_code),
            Ok(Recver::SizeKnown(r)) => r.stop(error_code),
            _ => (),
        }
    }
}

impl<TX> AsyncRead for Reader<TX>
where
    TX: SendFrame<MaxStreamDataFrame>,
{
    #[inline]
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Reader::poll_read(self.get_mut(), cx, buf).map_err(io::Error::from)
    }
}

impl<TX> Stream for Reader<TX>
where
    TX: SendFrame<MaxStreamDataFrame>,
{
    type Item = Result<Bytes, StreamError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Reader::poll_next(self, cx)
    }
}

impl<TX> Drop for Reader<TX> {
    fn drop(&mut self) {
        let mut recver = self.inner.recver();
        let inner = recver.deref_mut();
        if let Ok(receiving_state) = inner {
            match receiving_state {
                Recver::Recv(r) if r.stop_code().is_none() => {
                    #[cfg(debug_assertions)]
                    tracing::warn!(
                        target: "dquic",
                        "receiving stream {} is not stopped before drop",
                        r.stream_id(),
                    );
                    #[cfg(not(debug_assertions))]
                    tracing::debug!(
                        target: "dquic",
                        "receiving stream {} is not stopped before drop",
                        r.stream_id(),
                    );
                }
                Recver::SizeKnown(r) if r.stop_code().is_none() => {
                    #[cfg(debug_assertions)]
                    tracing::warn!(
                        target: "dquic",
                        "receiving stream {} is not stopped before drop",
                        r.stream_id()
                    );
                    #[cfg(not(debug_assertions))]
                    tracing::debug!(
                        target: "dquic",
                        "receiving stream {} is not stopped before drop",
                        r.stream_id()
                    );
                }
                _ => (),
            }
        }
    }
}
