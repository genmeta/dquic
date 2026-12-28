use std::fmt;

pub use dmaterial::{
    dir::Dir,
    stream::{MAX_STREAMS_LIMIT, StreamId, WriteStreamId, be_streamid},
};

use crate::{
    frame::{MaxStreamsFrame, StreamsBlockedFrame, io::SendFrame},
    param::{ArcParameters, ParameterId},
    role::Role,
};

/// Controls the concurrency of unidirectional and bidirectional streams created by the peer,
/// primarily through [`StreamsBlockedFrame`] and [`MaxStreamsFrame`].
///
/// [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)
/// leaves implementations to decide when and how many streams should be
/// advertised to a peer via MAX_STREAMS. Implementations might choose to
/// increase limits as streams are closed, to keep the number of streams
/// available to peers roughly consistent.
///
/// Implementations might also choose to increase limits as long as the
/// peer needs to create new streams.
///
/// See [controlling concurrency](https://www.rfc-editor.org/rfc/rfc9000.html#name-controlling-concurrency).
/// of [QUIC](https://www.rfc-editor.org/rfc/rfc9000.html) for more details.
pub trait ControlStreamsConcurrency: fmt::Debug + Send + Sync {
    /// Called back upon accepting a new `dir` direction streams with stream id `sid` from peer,
    /// all previous inexistent `dir` direction streams should be opened by peer will also be created.
    ///
    /// Returns whether to increase the maximum stream ID limit,
    /// which will be communicated to the peer via a MAX_STREAMS frame in the future.
    /// If None is returned, it means there is no need to
    /// increase the MAX_STREAMS for the time being.
    #[must_use]
    fn on_accept_streams(&mut self, dir: Dir, sid: u64) -> Option<u64>;

    /// Called back upon a `dir` directional stream is ended,
    /// whether it is closed normally or reset abnormally.
    ///
    /// The `sid` is the stream ID of the ended `dir` direction stream.
    ///
    /// Returns whether to increase the maximum stream ID limit,
    /// which will be communicated to the peer via a MAX_STREAMS frame in the future.
    /// If None is returned, it means there is no need to
    /// increase the MAX_STREAMS for the time being.
    fn on_end_of_stream(&mut self, dir: Dir, sid: u64) -> Option<u64>;

    /// Called back upon receiving the StreamsBlocked frame,
    /// which indicates that the peer is limited to create more `dir` direction streams.
    ///
    /// It may optionally return an increased value for the `max_streams`
    /// for the `dir` directional streams.
    /// If None is returned, it means there is no need to increase
    /// the MAX_STREAMS for the time being.
    fn on_streams_blocked(&mut self, dir: Dir, max_streams: u64) -> Option<u64>;
}

impl<C: ?Sized + ControlStreamsConcurrency> ControlStreamsConcurrency for Box<C> {
    fn on_accept_streams(&mut self, dir: Dir, sid: u64) -> Option<u64> {
        self.as_mut().on_accept_streams(dir, sid)
    }

    fn on_end_of_stream(&mut self, dir: Dir, sid: u64) -> Option<u64> {
        self.as_mut().on_end_of_stream(dir, sid)
    }

    fn on_streams_blocked(&mut self, dir: Dir, max_streams: u64) -> Option<u64> {
        self.as_mut().on_streams_blocked(dir, max_streams)
    }
}

pub trait ProductStreamsConcurrencyController: Send + Sync {
    fn init(&self, init_max_bidi_streams: u64, init_max_uni_streams: u64) -> Box<dyn ControlStreamsConcurrency>;
}

impl<F, C> ProductStreamsConcurrencyController for F
where
    F: Fn(u64, u64) -> C + Send + Sync,
    C: ControlStreamsConcurrency + 'static,
{
    #[inline]
    fn init(&self, init_max_bidi_streams: u64, init_max_uni_streams: u64) -> Box<dyn ControlStreamsConcurrency> {
        Box::new((self)(init_max_bidi_streams, init_max_uni_streams))
    }
}

pub mod handy;

pub mod local_sid;
pub use local_sid::ArcLocalStreamIds;

pub mod remote_sid;
pub use remote_sid::ArcRemoteStreamIds;

/// Stream IDs management, including an [`ArcLocalStreamIds`] as local,
/// and an [`ArcRemoteStreamIds`] as remote.
#[derive(Debug, Clone)]
pub struct StreamIds<BLOCKED, MAX> {
    pub local: ArcLocalStreamIds<BLOCKED>,
    pub remote: ArcRemoteStreamIds<MAX>,
}

impl<T> StreamIds<T, T>
where
    T: SendFrame<MaxStreamsFrame> + SendFrame<StreamsBlockedFrame> + Clone + Send + 'static,
{
    /// Create a new [`StreamIds`] from the connection's transport parameters.
    ///
    /// Peer parameters limit locally opened streams; local parameters limit peer-opened streams.
    pub fn new(parameters: &ArcParameters, sid_frames_tx: T, ctrl: Box<dyn ControlStreamsConcurrency>) -> Self {
        let local = ArcLocalStreamIds::new(
            parameters.role(),
            parameters.remote(ParameterId::InitialMaxStreamsBidi),
            parameters.remote(ParameterId::InitialMaxStreamsUni),
            sid_frames_tx.clone(),
        );
        let remote = ArcRemoteStreamIds::new(
            !parameters.role(),
            parameters.local(ParameterId::InitialMaxStreamsBidi),
            parameters.local(ParameterId::InitialMaxStreamsUni),
            sid_frames_tx,
            ctrl,
        );
        Self { local, remote }
    }

    #[inline]
    pub fn on_error(&self) {
        self.local.on_error();
    }
}
