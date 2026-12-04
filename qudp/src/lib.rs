use std::{
    future::Future,
    io::{self, IoSlice, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::AtomicI32},
    task::{Context, Poll, ready},
};

use bytes::BytesMut;
use qbase::{net::route::Line, util::Wakers};
use smallvec::SmallVec;
use socket2::{Domain, Socket, Type};
use tokio::io::Interest;
pub const BATCH_SIZE: usize = if cfg!(target_os = "espidf") { 1 } else { 8 };
/// Maximum datagrams in one GRO receive message, independent of the syscall batch.
/// Linux defines UDP_GRO_CNT_MAX as 64; other supported backends do not enable GRO.
pub const MAX_GRO_SEGMENTS: usize = if cfg!(all(feature = "udp_offload_opt", any(target_os = "linux", target_os = "android"))) {
    64
} else {
    1
};
#[cfg(target_os = "espidf")]
const SEND_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

cfg_if::cfg_if! {
    if #[cfg(target_os = "espidf")] {
        mod espidf;
    } else if #[cfg(unix)]{
        #[path = "nix.rs"]
        mod nix;
    } else if #[cfg(windows)] {
        #[path = "windows.rs"]
        mod windows;
    } else {
        compile_error!("Unsupported platform");
    }
}

/// Whether an error means the socket or its selected interface is no longer usable.
/// Packet, peer and temporary routing errors leave the shared UDP socket usable.
pub fn is_fetal(error: &io::Error) -> bool {
    match error.kind() {
        io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted => true,
        // ErrorKind::Uncategorized is unstable; check native codes in the fallback.
        _ => {
            let Some(code) = error.raw_os_error() else {
                return false;
            };
            #[cfg(unix)]
            let fatal = matches!(code, libc::EBADF | libc::ENOTSOCK | libc::ENODEV | libc::ENXIO);
            #[cfg(all(unix, not(target_os = "espidf")))]
            let fatal = fatal || code == libc::ESHUTDOWN;
            #[cfg(windows)]
            let fatal = {
                use windows_sys::Win32::Networking::WinSock;

                matches!(code, WinSock::WSAEBADF | WinSock::WSAENOTSOCK)
            };
            fatal
        }
    }
}

#[derive(Debug)]
pub struct UdpSocket {
    /// Actual local binding recorded when the socket is created.
    sock_addr: SocketAddr,
    io: tokio::net::UdpSocket,
    send_wakers: Arc<Wakers>,
    recv_wakers: Arc<Wakers>,
    ttl: AtomicI32,
    ifindex: u32,
}

impl UdpSocket {
    /// Bind a local UDP address and configure outgoing interface selection.
    ///
    /// - `ifindex == 0`: let the OS choose the outgoing interface using its
    ///   routing policy, the destination, and the source address.
    /// - `ifindex != 0`: select that interface for outgoing packets. An invalid
    ///   or unusable interface can cause binding or sending to fail.
    ///
    /// Neither value filters reception by interface. The bound local address
    /// and the source address supplied when sending still apply.
    ///
    /// For IPv6 link-local addresses, a nonzero index fills a missing scope ID
    /// and must match any existing scope. With index zero, the address's scope
    /// is preserved; supply a valid zone where required. Flowinfo is preserved.
    ///
    /// ESP-IDF currently requires a concrete local IP and interface index zero.
    /// Bind a separate socket to each local IP instead of using a wildcard.
    ///
    /// ```no_run
    /// # async fn example() -> std::io::Result<()> {
    /// let socket = qudp::UdpSocket::bind("127.0.0.1:0".parse().unwrap(), 0)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn bind(addr: SocketAddr, ifindex: u32) -> io::Result<Self> {
        #[cfg(target_os = "espidf")]
        espidf::validate_bind(addr, ifindex)?;
        let addr = scope_addr(addr, ifindex)?;
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };

        let socket = Socket::new(domain, Type::DGRAM, None)?;
        socket.set_nonblocking(true)?;
        Self::setsockopt(&socket, addr)?;
        socket.bind(&addr.into())?;
        let io = tokio::net::UdpSocket::from_std(socket.into())?;
        let sock_addr = io.local_addr()?;
        let usc = Self {
            sock_addr,
            io,
            send_wakers: Arc::new(Wakers::new()),
            recv_wakers: Arc::new(Wakers::new()),
            ttl: AtomicI32::new(Line::DEFAULT_TTL as i32),
            ifindex,
        };
        Ok(usc)
    }

    /// Configured outgoing interface index, or zero for OS selection.
    pub fn ifindex(&self) -> u32 {
        self.ifindex
    }

    pub fn address(&self) -> SocketAddr {
        self.sock_addr
    }

    /// Wake all concurrent senders through Tokio's single send-readiness waker.
    pub fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let wakers = &self.send_wakers;
        let waker = wakers.add(cx.waker());
        let result = self.io.poll_send_ready(&mut Context::from_waker(&waker));
        if result.is_ready() {
            wakers.remove(cx.waker());
        }
        result
    }

    pub fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let wakers = &self.recv_wakers;
        let waker = wakers.add(cx.waker());
        let result = self.io.poll_recv_ready(&mut Context::from_waker(&waker));
        if result.is_ready() {
            wakers.remove(cx.waker());
        }
        result
    }

    pub fn poll_send(&self, cx: &mut Context<'_>, bufs: &[IoSlice<'_>], line: &Line) -> Poll<io::Result<usize>> {
        let mut line = *line;
        line.link.src = scope_addr(line.src, self.ifindex)?;
        line.link.dst = scope_addr(line.dst, self.ifindex)?;
        loop {
            ready!(self.poll_send_ready(cx))?;
            self.set_ttl(line.ttl as i32)?;
            match self.io.try_io(Interest::WRITABLE, || self.sendmsg(bufs, &line)) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    /// Poll for received buffers. Filled views are shortened as described by
    /// [`Io::recvmsg`]; their lengths carry the total bytes, including GRO segments.
    pub fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], lines: &mut [Line]) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.poll_recv_ready(cx)?);
            match self.io.try_io(Interest::READABLE, || self.recvmsg(bufs, lines)) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }
}

fn scope_addr(mut addr: SocketAddr, ifindex: u32) -> io::Result<SocketAddr> {
    if let SocketAddr::V6(v6) = &mut addr
        && v6.ip().is_unicast_link_local()
        && ifindex != 0
    {
        match v6.scope_id() {
            0 => v6.set_scope_id(ifindex),
            scope if scope != ifindex => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "IPv6 scope does not match the socket interface"));
            }
            _ => {}
        }
    }
    Ok(addr)
}

pub trait Io {
    fn setsockopt(io: &socket2::Socket, addr: SocketAddr) -> io::Result<()>;

    fn sendmsg(&self, bufs: &[IoSlice<'_>], line: &Line) -> io::Result<usize>;

    /// Receive into separate buffers and return the number of filled buffers.
    /// Their views are shortened to the copied byte lengths; rebuild them before reuse.
    /// With GRO a buffer can contain multiple datagrams, spaced by `Line::seg_size`,
    /// with a possibly shorter final datagram. Truncated datagrams and GRO messages
    /// are discarded in full. Ordinary empty datagrams have segment size zero.
    fn recvmsg(&self, bufs: &mut [IoSliceMut<'_>], line: &mut [Line]) -> io::Result<usize>;

    fn set_ttl(&self, ttl: i32) -> io::Result<()>;
}

impl UdpSocket {
    /// Submit datagrams. On ESP-IDF, retry send buffer exhaustion after a short delay.
    pub async fn send<'a>(&'a self, iovecs: &'a [IoSlice<'a>], line: Line) -> io::Result<usize> {
        #[cfg(target_os = "espidf")]
        loop {
            match self._send(iovecs, line).await {
                Err(error) if matches!(error.raw_os_error(), Some(libc::ENOMEM | libc::ENOBUFS)) => {
                    tokio::time::sleep(SEND_RETRY_DELAY).await;
                }
                result => return result,
            }
        }
        #[cfg(not(target_os = "espidf"))]
        self._send(iovecs, line).await
    }

    fn _send<'a>(&'a self, iovecs: &'a [IoSlice<'a>], line: Line) -> Send<'a> {
        Send { socket: self, iovecs, line }
    }

    /// Receive at most `BATCH_SIZE` buffers, truncating each filled buffer to its
    /// actual byte length. Restore their writable lengths before receiving again.
    /// With Linux / Android `udp_offload_opt`, split each buffer at `Line::seg_size` boundaries;
    /// the last datagram can be shorter. Provide enough space for the whole aggregate.
    pub fn receive<'a>(&'a self, iovecs: &'a mut [BytesMut], lines: &'a mut [Line]) -> Receive<'a> {
        Receive { socket: self, iovecs, lines }
    }
}

pub struct Send<'a> {
    socket: &'a UdpSocket,
    iovecs: &'a [IoSlice<'a>],
    line: Line,
}

impl Future for Send<'_> {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.socket.poll_send(cx, this.iovecs, &this.line)
    }
}

pub struct Receive<'a> {
    socket: &'a UdpSocket,
    iovecs: &'a mut [BytesMut],
    lines: &'a mut [Line],
}

impl Future for Receive<'_> {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut bufs: SmallVec<[_; BATCH_SIZE]> = this.iovecs.iter_mut().take(BATCH_SIZE).map(|b| IoSliceMut::new(b)).collect();
        let received = ready!(this.socket.poll_recv(cx, &mut bufs, this.lines))?;
        let lengths: [_; BATCH_SIZE] = std::array::from_fn(|index| bufs.get(index).map_or(0, |buf| buf.len()));
        drop(bufs);
        for (buf, len) in this.iovecs.iter_mut().zip(lengths).take(received) {
            buf.truncate(len);
        }
        Poll::Ready(Ok(received))
    }
}
