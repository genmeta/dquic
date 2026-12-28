//! Shared endpoint, address and stream types for dquic and application protocols.

pub mod conn;
pub mod dir;
pub mod endpoint;
pub mod future;
pub mod net;
pub mod role;
pub mod stream;
pub mod varint;

pub use conn::{MaybeAppError, Transport};
pub use dir::Dir;
pub use endpoint::{Anonymous, Endpoint};
pub use future::{FutureResult, FutureValue, ReceivingResult, ReceivingValue};
pub use net::{
    AddrFamily, Family, SocketAddr, SocketAddrSize,
    addr::EndpointAddr,
    route::{Line, Link, Pathway, Route, Scope, Scopes},
};
pub use role::Role;
pub use stream::{CancelStream, GetStreamId, StopSending, StreamId};
pub use varint::VarInt;

#[derive(Debug, thiserror::Error)]
#[error("Cancelled")]
pub struct Cancelled;
