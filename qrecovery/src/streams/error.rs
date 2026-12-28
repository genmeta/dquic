use std::io;

use qbase::{
    error::Error,
    frame::{ResetStreamError, ResetStreamFrame},
    varint::VarInt,
};
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    // Keep the native connection error accessible through Error::source.
    #[error("{0}")]
    Connection(#[from] Error),
    #[error(transparent)]
    Reset(#[from] ResetStreamError),
    #[error("reading stopped locally with application error code {0}")]
    Stopped(VarInt),
    #[error("can not write any more after being finished")]
    Finished,
}

impl From<ResetStreamFrame> for StreamError {
    fn from(frame: ResetStreamFrame) -> Self {
        Self::Reset((&frame).into())
    }
}

impl From<StreamError> for io::Error {
    fn from(value: StreamError) -> Self {
        match value {
            error @ StreamError::Connection(_) => io::Error::new(io::ErrorKind::ConnectionAborted, error),
            error @ (StreamError::Reset(..) | StreamError::Stopped(_)) => io::Error::new(io::ErrorKind::BrokenPipe, error),
            error @ StreamError::Finished => io::Error::new(io::ErrorKind::Unsupported, error),
        }
    }
}
