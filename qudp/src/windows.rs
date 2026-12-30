use std::{
    ffi::c_int,
    io, mem,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::windows::io::AsRawSocket,
    ptr,
};

use qbase::net::route::{Line, Link};
use socket2::Socket;
use windows_sys::Win32::Networking::WinSock::{self, SOCKET};

use crate::{Io, UdpSocket};

pub(super) const CMSG_LEN: usize = 128;
const CMSG_HEADER_LEN: usize = size_of::<WinSock::CMSGHDR>();

enum PacketInfo {
    V4(WinSock::IN_PKTINFO),
    V6(WinSock::IN6_PKTINFO),
}

impl PacketInfo {
    fn new(src: IpAddr, ifindex: u32) -> Option<Self> {
        if src.is_unspecified() && ifindex == 0 {
            return None;
        }
        Some(match src {
            IpAddr::V4(src) => Self::V4(WinSock::IN_PKTINFO {
                ipi_addr: WinSock::IN_ADDR { S_un: WinSock::IN_ADDR_0 { S_addr: u32::from_ne_bytes(src.octets()) } },
                ipi_ifindex: ifindex,
            }),
            IpAddr::V6(src) => Self::V6(WinSock::IN6_PKTINFO {
                ipi6_addr: WinSock::IN6_ADDR { u: WinSock::IN6_ADDR_0 { Byte: src.octets() } },
                ipi6_ifindex: ifindex,
            }),
        })
    }
}

#[derive(Copy, Clone)]
#[repr(align(8))] // Conservative bound for align_of<WinSock::CMSGHDR>
pub(crate) struct Aligned<T>(pub(crate) T);

impl Io for UdpSocket {
    fn setsockopt(socket: &Socket, addr: SocketAddr) -> std::io::Result<()> {
        const OPTION_ON: c_int = 1;
        let io = socket.as_raw_socket().try_into().unwrap();

        // ICMP probe failures describe one peer, not this shared UDP socket.
        let report_icmp: c_int = 0;
        for code in [WinSock::SIO_UDP_CONNRESET, WinSock::SIO_UDP_NETRESET] {
            let mut returned = 0;
            let result = unsafe {
                WinSock::WSAIoctl(
                    io,
                    code,
                    &report_icmp as *const _ as _,
                    mem::size_of_val(&report_icmp) as u32,
                    ptr::null_mut(),
                    0,
                    &mut returned,
                    ptr::null_mut(),
                    None,
                )
            };
            if result == WinSock::SOCKET_ERROR {
                return Err(io::Error::from_raw_os_error(unsafe { WinSock::WSAGetLastError() }));
            }
        }

        setsockopt(io, WinSock::SOL_SOCKET, WinSock::SO_RCVBUF, 2 * 1024 * 1024);
        match addr {
            SocketAddr::V4(_) => {
                setsockopt(io, WinSock::IPPROTO_IP, WinSock::IP_RECVTOS, OPTION_ON);
                setsockopt(io, WinSock::IPPROTO_IP, WinSock::IP_PKTINFO, OPTION_ON);
                setsockopt(io, WinSock::IPPROTO_IP, WinSock::IP_RECVTTL, OPTION_ON);
                setsockopt(io, WinSock::IPPROTO_IP, WinSock::IP_RECVDSTADDR, OPTION_ON);
                setsockopt(io, WinSock::IPPROTO_IP, WinSock::IP_TTL, Line::DEFAULT_TTL as c_int);
            }
            SocketAddr::V6(_) => {
                setsockopt(io, WinSock::IPPROTO_IPV6, WinSock::IPV6_V6ONLY, OPTION_ON);
                setsockopt(io, WinSock::IPPROTO_IPV6, WinSock::IPV6_HOPLIMIT, OPTION_ON);
                setsockopt(io, WinSock::IPPROTO_IPV6, WinSock::IPV6_RECVTCLASS, OPTION_ON);
                setsockopt(io, WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO, OPTION_ON);
            }
        }
        Ok(())
    }

    fn sendmsg(&self, bufs: &[std::io::IoSlice<'_>], line: &Line) -> std::io::Result<usize> {
        let dst = socket2::SockAddr::from(line.dst);
        let src = if line.src.ip().is_unspecified() {
            self.io.local_addr()?
        } else {
            line.src
        };
        let packet_info = PacketInfo::new(src.ip(), self.ifindex);
        let mut count = 0;

        for buf in bufs {
            let mut ctrl_buf = Aligned([0; CMSG_LEN]);
            // Both packet-info structs consist of a fully initialized address and a u32, without padding.
            let mut cmsg_len = match &packet_info {
                Some(PacketInfo::V4(info)) => unsafe { append_cmsg(&mut ctrl_buf.0, WinSock::IPPROTO_IP, WinSock::IP_PKTINFO, *info) },
                Some(PacketInfo::V6(info)) => unsafe { append_cmsg(&mut ctrl_buf.0, WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO, *info) },
                None => 0,
            };

            if let Some(ecn) = line.ecn {
                let is_ipv4 = line.dst.is_ipv4() || matches!(line.dst.ip(), IpAddr::V6(addr) if addr.to_ipv4_mapped().is_some());
                let (level, ty) = if is_ipv4 {
                    (WinSock::IPPROTO_IP, WinSock::IP_ECN)
                } else {
                    (WinSock::IPPROTO_IPV6, WinSock::IPV6_TCLASS)
                };
                cmsg_len += unsafe { append_cmsg(&mut ctrl_buf.0[cmsg_len..], level, ty, c_int::from(ecn)) };
            }

            let mut data = WinSock::WSABUF { buf: buf.as_ptr() as *mut _, len: buf.len() as _ };
            let ctrl = if cmsg_len == 0 {
                WinSock::WSABUF::default()
            } else {
                WinSock::WSABUF { buf: ctrl_buf.0.as_mut_ptr(), len: cmsg_len as _ }
            };
            let wsa_msg = WinSock::WSAMSG {
                name: dst.as_ptr() as *mut _,
                namelen: dst.len(),
                lpBuffers: &mut data,
                Control: ctrl,
                dwBufferCount: 1,
                dwFlags: 0,
            };

            let mut len = 0;
            let ret = unsafe { WinSock::WSASendMsg(self.io.as_raw_socket() as usize, &wsa_msg, 0, &mut len, ptr::null_mut(), None) };

            if ret != 0 {
                let e = io::Error::last_os_error();
                // Preserve the accepted prefix; a blocked datagram was not sent.
                return if count == 0 {
                    Err(e)
                } else {
                    Ok(count as usize)
                };
            }
            count += 1;
        }
        Ok(count as usize)
    }

    fn recvmsg(&self, bufs: &mut [std::io::IoSliceMut<'_>], lines: &mut [Line]) -> std::io::Result<usize> {
        if bufs.is_empty() || lines.is_empty() {
            return Ok(0);
        }
        let wsa_recvmsg_ptr = wsarecvmsg_ptr().expect("valid function pointer for WSARecvMsg");

        let mut ctrl_buf = Aligned([0; CMSG_LEN]);
        let mut source: WinSock::SOCKADDR_INET = unsafe { mem::zeroed() };

        let ctrl = WinSock::WSABUF { buf: ctrl_buf.0.as_mut_ptr(), len: ctrl_buf.0.len() as _ };

        let mut wsa_msg = WinSock::WSAMSG {
            name: &mut source as *mut _ as *mut _,
            namelen: mem::size_of_val(&source) as _,
            lpBuffers: &mut WinSock::WSABUF { buf: bufs[0].as_mut_ptr(), len: bufs[0].len() as _ },
            Control: ctrl,
            dwBufferCount: 1,
            dwFlags: 0,
        };

        let mut len = 0;
        unsafe {
            let rc = (wsa_recvmsg_ptr)(self.io.as_raw_socket() as usize, &mut wsa_msg, &mut len, ptr::null_mut(), None);
            if rc == -1 {
                let error = WinSock::WSAGetLastError();
                if error == WinSock::WSAEMSGSIZE {
                    // The truncated datagram was consumed. Keep the socket alive
                    // and expose no partial payload or ancillary information.
                    bufs[0] = std::io::IoSliceMut::new(&mut []);
                    lines[0] = Line::default();
                    return Ok(1);
                }
                return Err(io::Error::from_raw_os_error(error));
            }
        }

        let addr = unsafe {
            let (_, addr) = socket2::SockAddr::try_init(|addr_storage, len| {
                *len = mem::size_of_val(&source) as _;
                ptr::copy_nonoverlapping(&source, addr_storage as _, 1);
                Ok(())
            })?;
            addr.as_socket()
        };

        let (dst, ecn) = parse_cmsgs(&wsa_msg, &ctrl_buf.0, self.address())?;
        lines[0] = Line { link: Link::new(addr.unwrap(), dst), ttl: Line::DEFAULT_TTL, ecn: Some(ecn), seg_size: len as u16 };
        // WSARecvMsg wrote at most the supplied buffer length.
        let buffer = &mut bufs[0];
        *buffer = std::io::IoSliceMut::new(unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr(), len as usize) });
        Ok(1)
    }

    fn set_ttl(&self, ttl: i32) -> io::Result<()> {
        use std::sync::atomic::Ordering::{Acquire, SeqCst};

        if ttl == self.ttl.load(Acquire) {
            return Ok(());
        }

        let sock_addr = self.address();
        let socket = self.io.as_raw_socket() as usize;

        match sock_addr.ip() {
            IpAddr::V4(_) => setsockopt(socket, WinSock::IPPROTO_IP, WinSock::IP_TTL, ttl),
            IpAddr::V6(_) => setsockopt(socket, WinSock::IPPROTO_IPV6, WinSock::IPV6_UNICAST_HOPS, ttl),
        };
        self.ttl.store(ttl, SeqCst);
        Ok(())
    }
}

// Safety: data must have no padding or other uninitialized bytes.
pub(super) unsafe fn append_cmsg<T: Copy>(buf: &mut [u8], level: c_int, ty: c_int, data: T) -> usize {
    let len = CMSG_HEADER_LEN + size_of::<T>();
    let space = len.next_multiple_of(align_of::<WinSock::CMSGHDR>());
    let (header, payload) = buf[..space].split_at_mut(CMSG_HEADER_LEN);
    let cmsg = WinSock::CMSGHDR { cmsg_len: len, cmsg_level: level, cmsg_type: ty };
    // The two slices cover the header and payload, including room for alignment padding.
    unsafe {
        header.as_mut_ptr().cast::<WinSock::CMSGHDR>().write_unaligned(cmsg);
        payload.as_mut_ptr().cast::<T>().write_unaligned(data);
    }
    space
}

pub(super) fn parse_cmsgs(msg: &WinSock::WSAMSG, buf: &[u8], mut dst: SocketAddr) -> io::Result<(SocketAddr, u8)> {
    if msg.dwFlags & WinSock::MSG_CTRUNC != 0 {
        return Err(io::Error::from_raw_os_error(WinSock::WSAENOBUFS));
    }
    let mut control = buf.get(..msg.Control.len as usize).ok_or(io::ErrorKind::InvalidData)?;
    let mut ecn = 0;
    while !control.is_empty() {
        // The header, packet-info fields and ECN are integers or byte arrays.
        let header = unsafe { cmsg_decode::<WinSock::CMSGHDR>(control)? };
        let payload = control.get(CMSG_HEADER_LEN..header.cmsg_len).ok_or(io::ErrorKind::InvalidData)?;
        match (header.cmsg_level, header.cmsg_type) {
            (WinSock::IPPROTO_IP, WinSock::IP_PKTINFO) => {
                let info = unsafe { cmsg_decode::<WinSock::IN_PKTINFO>(payload)? };
                let ip = Ipv4Addr::from(u32::from_be(unsafe { info.ipi_addr.S_un.S_addr }));
                dst.set_ip(ip.into());
            }
            (WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO) => {
                let info = unsafe { cmsg_decode::<WinSock::IN6_PKTINFO>(payload)? };
                let ip = IpAddr::from(unsafe { info.ipi6_addr.u.Byte });
                dst = crate::scope_addr(SocketAddr::new(ip, dst.port()), info.ipi6_ifindex)?;
            }
            (WinSock::IPPROTO_IP, WinSock::IP_ECN) | (WinSock::IPPROTO_IPV6, WinSock::IPV6_ECN) => {
                ecn = unsafe { cmsg_decode::<c_int>(payload)? } as u8;
            }
            _ => {}
        }
        // cmsg_len excludes padding. The final message can end before the next aligned offset.
        let next = header.cmsg_len.next_multiple_of(align_of::<WinSock::CMSGHDR>());
        control = control.get(next..).unwrap_or_default();
    }
    Ok((dst, ecn))
}

// Safety: every bit pattern must be valid for T.
unsafe fn cmsg_decode<T: Copy>(bytes: &[u8]) -> io::Result<T> {
    let bytes = bytes.get(..size_of::<T>()).ok_or(io::ErrorKind::InvalidData)?;
    Ok(unsafe { bytes.as_ptr().cast::<T>().read_unaligned() })
}

fn setsockopt(io: SOCKET, level: libc::c_int, name: libc::c_int, value: libc::c_int) {
    unsafe { WinSock::setsockopt(io, level, name, &value as *const _ as _, mem::size_of_val(&value) as _) };
}

fn wsarecvmsg_ptr() -> &'static WinSock::LPFN_WSARECVMSG {
    static WSARECVMSG_PTR: std::sync::OnceLock<WinSock::LPFN_WSARECVMSG> = std::sync::OnceLock::new();
    WSARECVMSG_PTR.get_or_init(|| {
        let s = unsafe { WinSock::socket(WinSock::AF_INET as _, WinSock::SOCK_DGRAM as _, 0) };
        if s == WinSock::INVALID_SOCKET {
            tracing::warn!(
                target: "qudp",
                error = %io::Error::last_os_error(),
                "failed to create socket for WSARecvMsg function pointer"
            );
            return None;
        }
        // Detect if OS expose WSARecvMsg API based on
        // https://github.com/Azure/mio-uds-windows/blob/a3c97df82018086add96d8821edb4aa85ec1b42b/src/stdnet/ext.rs#L601
        let guid = WinSock::WSAID_WSARECVMSG;
        let mut wsa_recvmsg_ptr = None;
        let mut len = 0;

        // Safety: Option handles the NULL pointer with a None value
        let ret = unsafe {
            WinSock::WSAIoctl(
                s as _,
                WinSock::SIO_GET_EXTENSION_FUNCTION_POINTER,
                &guid as *const _ as *const _,
                mem::size_of_val(&guid) as u32,
                &mut wsa_recvmsg_ptr as *mut _ as *mut _,
                mem::size_of_val(&wsa_recvmsg_ptr) as u32,
                &mut len,
                ptr::null_mut(),
                None,
            )
        };

        if ret == -1 {
            tracing::warn!(
                target: "qudp",
                error = %io::Error::last_os_error(),
                "failed to get WSARecvMsg function pointer"
            );
        } else if len as usize != mem::size_of::<WinSock::LPFN_WSARECVMSG>() {
            tracing::warn!(
                target: "qudp",
                expected = mem::size_of::<WinSock::LPFN_WSARECVMSG>(),
                len,
                "WSARecvMsg function pointer size mismatch"
            );
            wsa_recvmsg_ptr = None;
        }

        unsafe {
            WinSock::closesocket(s);
        }

        wsa_recvmsg_ptr
    })
}
