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
        let segment_size = packets.first().map_or(0, |packet| packet.len());
        let line = Line::new(link, qbase::net::route::Line::DEFAULT_TTL, None, segment_size.min(u16::MAX as usize) as u16);
        self.socket().send(packets, line).await
    }
}
