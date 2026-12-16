use std::{
    io::{self, IoSlice},
    sync::Arc,
};

use qbase::net::route::{Line, Link};

use crate::UdpSocket;

/// Owns a temporary socket. Its binding closes when the last UDP handle is dropped.
pub struct EphemeralSocket {
    pub(super) socket: Arc<UdpSocket>,
}

impl EphemeralSocket {
    pub fn socket(&self) -> &Arc<UdpSocket> {
        &self.socket
    }

    pub async fn send(&self, packets: &[IoSlice<'_>], link: Link) -> io::Result<usize> {
        let line = Line::new(link, Line::DEFAULT_TTL, None, 0);
        self.socket().send(packets, line).await
    }
}
