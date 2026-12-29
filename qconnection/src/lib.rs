//! QUIC growth and staged packet wiring on qtls, qprotocol and qtransport.
//!
//! Both roles install the Initial space immediately, allowing the server to
//! acknowledge Initial fragments before it has received a complete ClientHello.

mod endpoint;
pub(crate) mod lifecycle;
mod ns;
pub mod tls;

#[cfg(target_os = "espidf")]
pub(crate) const TLS_BUFFER_SIZE: usize = 1536;
#[cfg(not(target_os = "espidf"))]
pub(crate) const TLS_BUFFER_SIZE: usize = 4096;

pub use ddns;
pub use dmns;
pub use endpoint::{ArcQuicEndpoint, Incoming, QuicEndpointRegistry};
pub use lifecycle::{Interceptor, client_growing, server_growing};
pub use ns::NameServices;
pub use qbase::{
    error::Error,
    net::route::{Scope, Scopes},
    param::ArcParameters,
};
pub use qtransport::{
    Accepted, ArcConnection, ArcDcid, ArcHandshakeDone, ArcLocalCids, ArcProgress, ArcPuncher, ArcReliableFrames, ArcRemoteCids, ArcResend,
    CidRegistry, CloseReason, Connected, DataStreams, Paths, recv, send,
};
pub use tls::TlsContext;
