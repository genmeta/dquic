//! QUIC paths, packet transport and connection API. Handshake orchestration lives in qconnection.
//! Protocol integration lives in the modules; applications only need the root exports.
//!
//! ```no_run
//! use qtransport::{ArcConnection, VarInt};
//! use tokio::io::AsyncWriteExt;
//!
//! async fn send_message(conn: ArcConnection) -> Result<(), Box<dyn std::error::Error>> {
//!     if let Some((_, mut writer)) = conn.open_uni_stream().await? {
//!         writer.write_all(b"hello").await?;
//!         writer.shutdown().await?;
//!     }
//!     conn.close(VarInt::from_u32(0), "done");
//!     Ok(())
//! }
//! ```
mod connection;
pub mod keys;
pub mod packet;
pub mod path;
pub mod progress;
pub mod punch;
pub mod recv;
pub mod router;
pub mod send {
    pub use crate::packet::encrypt::{self as packet, Packet};
}
pub mod space;
pub mod terminate;

pub use connection::ArcConnection;
pub use path::Paths;
pub use progress::ArcProgress;
pub use qbase::{error::Error, frame::GuaranteedFrame, param::ArcParameters, role::Role, sid::StreamId, varint::VarInt};
pub use qrecovery::{
    recv::StopSending,
    send::CancelStream,
    streams::{GetStreamId, error::StreamError},
};
pub use terminate::CloseReason;

pub type ArcReliableFrames = qrecovery::reliable::ArcReliableFrames<qbase::frame::ReliableFrame>;
pub type DataStreams = qrecovery::streams::ArcDataStreams<ArcReliableFrames>;
pub type ArcLocalCids = qbase::cid::ArcLocalCids<router::QuicRouterRegistry<ArcReliableFrames>>;
pub type ArcRemoteCids = qbase::cid::ArcRemoteCids<ArcReliableFrames>;
pub type ArcDcid = qbase::cid::ArcDcid<ArcReliableFrames>;
pub type CidRegistry = qbase::cid::Registry<ArcLocalCids, ArcRemoteCids>;
pub type ArcHandshakeDone = qbase::handshake::ArcHandshakeDone<ArcReliableFrames>;
pub type ArcPuncher = qtraversal::punch::ArcPuncher<ArcReliableFrames, punch::ProbeEncoder>;
pub type ArcResend = qbase::util::ArcIndexDeque<std::sync::Arc<dyn qcongestion::Resend>, 2>;
pub type StreamReader = qrecovery::recv::Reader<qrecovery::streams::Ext<ArcReliableFrames>>;
pub type StreamWriter = qrecovery::send::Writer<qrecovery::streams::Ext<ArcReliableFrames>>;

pub type Connected = (Option<qtls::LocalAuthority>, qtls::RemoteAuthority, ArcConnection);
pub type Accepted = (Option<qtls::RemoteAuthority>, qtls::LocalAuthority, ArcConnection);

/// Stream access on an established QUIC connection.
///
/// Cancelling an open or accept must not consume a stream. Opening waits for
/// credit and returns `None` only when the stream ID space is exhausted.
/// Connection termination wakes pending operations and preserves the error.
#[expect(clippy::type_complexity, reason = "Match the stream tuples returned by ArcConnection")]
pub trait Transport: Send + Sync + 'static {
    /// FIN reads as EOF. Reset and connection errors are carried in [`StreamError`].
    type StreamReader: tokio::io::AsyncRead + StopSending + Unpin + Send + 'static;
    /// Writes drive transmission. Flush waits for acknowledgement of the data,
    /// and shutdown also waits for acknowledgement of the FIN.
    type StreamWriter: tokio::io::AsyncWrite + CancelStream + Unpin + Send + 'static;

    /// The local endpoint's role is fixed for the lifetime of the connection.
    fn role(&self) -> Role;

    fn open_bi(&self) -> impl Future<Output = Result<Option<(StreamId, (Self::StreamReader, Self::StreamWriter))>, Error>> + Send;
    fn accept_bi(&self) -> impl Future<Output = Result<(StreamId, (Self::StreamReader, Self::StreamWriter)), Error>> + Send;
    fn open_uni(&self) -> impl Future<Output = Result<Option<(StreamId, Self::StreamWriter)>, Error>> + Send;
    fn accept_uni(&self) -> impl Future<Output = Result<(StreamId, Self::StreamReader), Error>> + Send;

    /// Initiate application close immediately. Await the returned future for the
    /// terminal error after draining. Dropping the future does not cancel closing.
    fn close(&self, code: VarInt, reason: &str) -> impl Future<Output = Error> + Send + 'static;
}
