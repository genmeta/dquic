use std::sync::Arc;

use bytes::Bytes;
use qbase::{error::AppError, net::route::Pathway};

use crate::{
    CloseReason, Error, Paths, Role, StreamId, StreamReader, StreamWriter, Transport, VarInt, space::DataSpace, terminate::ArcTerminator,
};

/// A successfully handshaken QUIC connection. Clones share its Data space, paths and lifetime.
/// Keep one handle alive while using detached stream readers and writers.
#[derive(Clone)]
pub struct ArcConnection(Arc<Connection>);

struct Connection {
    alpn: Bytes,
    data_space: Arc<DataSpace>,
    paths: Arc<Paths>,
}

impl ArcConnection {
    /// Integration only: TLS and parameters are authenticated. Register streams with
    /// the terminator before constructing this handle; qconnection awaits termination.
    #[doc(hidden)]
    pub fn new(alpn: Bytes, data_space: Arc<DataSpace>, paths: Arc<Paths>) -> Self {
        Self(Arc::new(Connection { alpn, data_space, paths }))
    }

    /// Snapshot of currently validated paths. Retired and unvalidated paths are excluded.
    pub fn validated_paths(&self) -> Vec<Pathway> {
        self.0.paths.entries.lock().unwrap().values().filter(|path| path.validation.is_validated()).map(|path| path.pathway).collect()
    }

    pub fn alpn(&self) -> &[u8] {
        &self.0.alpn
    }

    /// Initiate a 1-RTT key update. Requires handshake confirmation; subsequent
    /// updates require an acknowledgement of the current sending generation.
    pub fn update_keys(&self) -> Result<(), Error> {
        self.0.data_space.keys.update()
    }

    /// Wait for stream credit; None means the stream-number space is exhausted.
    pub async fn open_bi_stream(&self) -> Result<Option<(StreamId, (StreamReader, StreamWriter))>, Error> {
        self.0.data_space.streams.open_bi().await
    }

    pub async fn open_uni_stream(&self) -> Result<Option<(StreamId, StreamWriter)>, Error> {
        self.0.data_space.streams.open_uni().await
    }

    /// Use one accept loop per direction. Cancellation does not consume a stream.
    pub async fn accept_bi_stream(&self) -> Result<(StreamId, (StreamReader, StreamWriter)), Error> {
        self.0.data_space.streams.accept_bi().await
    }

    pub async fn accept_uni_stream(&self) -> Result<(StreamId, StreamReader), Error> {
        self.0.data_space.streams.accept_uni().await
    }

    /// Stop all clones and streams immediately. Await the returned handle for Closing/Draining to finish.
    pub fn close(self, code: VarInt, reason: &str) -> ArcTerminator {
        self.0.close(AppError::new(code, reason.to_owned()))
    }
}

impl Transport for ArcConnection {
    type Error = Error;
    type StreamReader = StreamReader;
    type StreamWriter = StreamWriter;

    fn role(&self) -> Role {
        self.0.paths.role()
    }

    async fn open_bi(&self) -> Result<Option<(StreamId, (StreamReader, StreamWriter))>, Error> {
        self.open_bi_stream().await
    }

    async fn accept_bi(&self) -> Result<(StreamId, (StreamReader, StreamWriter)), Error> {
        self.accept_bi_stream().await
    }

    async fn open_uni(&self) -> Result<Option<(StreamId, StreamWriter)>, Error> {
        self.open_uni_stream().await
    }

    async fn accept_uni(&self) -> Result<(StreamId, StreamReader), Error> {
        self.accept_uni_stream().await
    }

    fn close(&self, code: VarInt, reason: &str) -> impl Future<Output = Error> + Send + 'static {
        self.clone().close(code, reason)
    }
}

impl Connection {
    fn close(&self, error: AppError) -> ArcTerminator {
        self.paths.terminator.close(CloseReason::App(error), self.paths.closing_pto())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.close(AppError::new(VarInt::from_u32(0), "last connection handle dropped"));
    }
}
