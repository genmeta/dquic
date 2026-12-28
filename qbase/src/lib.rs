#![allow(clippy::all)]
//! # The QUIC base library
//!
//! The `qbase` library defines the necessary basic structures in the QUIC protocol,
//! including connection IDs, stream IDs, frames, packets, keys, parameters, error codes, etc.
//!
//! Additionally, based on these basic structures,
//! it defines components for various mechanisms in QUIC,
//! including flow control, handshake, tokens, stream ID management, connection ID management, etc.
//!
//! Finally, the `qbase` module also defines some utility functions
//! for handling common data structures in the QUIC protocol.
//!
#![allow(clippy::all)]
pub use dmaterial::{Cancelled, ReceivingResult, ReceivingValue, endpoint, role, varint};

/// Operations about QUIC connection IDs.
pub mod cid;
/// Non-QUIC datagram envelopes carried alongside QUIC.
pub mod datagram;
/// [QUIC errors](https://www.rfc-editor.org/rfc/rfc9000.html#name-error-codes).
pub mod error;
/// QUIC connection-level flow control.
pub mod flow;
/// QUIC frames and their codec.
pub mod frame;
/// Handshake signal for QUIC connections.
pub mod handshake;
/// QUIC connection metrics for stream data and packet authentication failures.
pub mod metric;
/// Endpoint address and Pathway.
pub mod net;
/// QUIC packets and their codec.
pub mod packet;
/// [QUIC transport parameters and their codec](https://www.rfc-editor.org/rfc/rfc9000.html#name-transport-parameter-encodin).
pub mod param;
/// Stream id types and controllers for different roles and different directions.
pub mod sid;
/// Max idle timer and defer idle timer.
pub mod time;
/// Issuing, storing and verifing tokens operations.
pub mod token;
/// Utilities for common data structures.
pub mod util;

pub use qtls::Epoch;

/// A component that stops serving application work when its connection closes.
pub trait Close: Send + Sync {
    fn close_with_error(&self, error: error::Error);
}

/// Register an owning component without retaining it through the close registry.
impl<T: Close> Close for std::sync::Weak<T> {
    fn close_with_error(&self, error: error::Error) {
        if let Some(component) = self.upgrade() {
            component.close_with_error(error);
        }
    }
}
