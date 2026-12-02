use std::net::{Ipv6Addr, SocketAddrV6};

use super::*;

#[test]
fn fatal_socket_errors_are_recognized_by_kind() {
    for kind in [io::ErrorKind::NotConnected, io::ErrorKind::BrokenPipe, io::ErrorKind::ConnectionAborted] {
        assert!(is_fetal(&io::Error::from(kind)), "{kind:?}");
    }
}

#[test]
fn packet_peer_and_transient_errors_are_not_fatal() {
    for kind in [
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
        io::ErrorKind::TimedOut,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::Other,
    ] {
        assert!(!is_fetal(&io::Error::from(kind)), "{kind:?}");
    }
}

#[test]
fn fatal_socket_errors_preserve_native_error_classification() {
    #[cfg(unix)]
    let fatal = [
        libc::EBADF,
        libc::ENOTSOCK,
        libc::ENOTCONN,
        libc::EPIPE,
        libc::ECONNABORTED,
        libc::ENODEV,
        libc::ENXIO,
        #[cfg(not(target_os = "espidf"))]
        libc::ESHUTDOWN,
    ];
    #[cfg(unix)]
    let nonfatal = [libc::EMSGSIZE, libc::EAFNOSUPPORT, libc::ECONNREFUSED, libc::ECONNRESET, libc::EAGAIN, libc::ENETUNREACH];
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock;
    #[cfg(windows)]
    let fatal = [WinSock::WSAEBADF, WinSock::WSAENOTSOCK, WinSock::WSAENOTCONN, WinSock::WSAESHUTDOWN, WinSock::WSAECONNABORTED];
    #[cfg(windows)]
    let nonfatal =
        [WinSock::WSAEMSGSIZE, WinSock::WSAEAFNOSUPPORT, WinSock::WSAECONNREFUSED, WinSock::WSAECONNRESET, WinSock::WSAEWOULDBLOCK];
    for code in fatal {
        let error = io::Error::from_raw_os_error(code);
        assert!(is_fetal(&error), "{error:?}");
    }
    for code in nonfatal {
        let error = io::Error::from_raw_os_error(code);
        assert!(!is_fetal(&error), "{error:?}");
    }
}

#[test]
fn scope_addr_preserves_link_local_zones_when_system_selects_the_interface() {
    for scope in [0, 7] {
        let addr = SocketAddrV6::new("fe80::1".parse().unwrap(), 4433, 0x12345, scope).into();
        assert_eq!(scope_addr(addr, 0).unwrap(), addr);
    }
}

#[test]
fn scope_addr_fills_link_local_scope_and_preserves_flowinfo() {
    let index = 7;
    let ip = "fe80::1".parse().unwrap();
    let addr = SocketAddrV6::new(ip, 4433, 0x12345, 0);
    let expected = SocketAddrV6::new(ip, 4433, 0x12345, index);
    assert_eq!(scope_addr(addr.into(), index).unwrap(), expected.into());
    assert_eq!(scope_addr(expected.into(), index).unwrap(), expected.into());
}

#[test]
fn scope_addr_rejects_a_conflicting_link_local_interface() {
    let addr = SocketAddrV6::new("fe80::1".parse().unwrap(), 4433, 0x12345, 8);
    let error = scope_addr(addr.into(), 7).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn scope_addr_preserves_addresses_without_a_link_local_zone() {
    let index = 7;
    for ip in [Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED, "2001:db8::1".parse().unwrap()] {
        let addr = SocketAddrV6::new(ip, 4433, 0x12345, 0).into();
        assert_eq!(scope_addr(addr, index).unwrap(), addr);
    }
    let addr = "127.0.0.1:4433".parse().unwrap();
    assert_eq!(scope_addr(addr, index).unwrap(), addr);
}

#[cfg(unix)]
#[tokio::test]
async fn address_remains_available_after_the_native_socket_is_lost() {
    use std::{fs::File, os::fd::AsRawFd};

    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let socket = UdpSocket::bind(bind.parse().unwrap(), 0).unwrap();
        let bound = socket.io.local_addr().unwrap();
        assert_ne!(bound.port(), 0);
        let replacement = File::open("/dev/null").unwrap();
        // Destroy the native socket while keeping its owned descriptor valid for Drop.
        assert_eq!(unsafe { libc::dup2(replacement.as_raw_fd(), socket.io.as_raw_fd()) }, socket.io.as_raw_fd());
        assert!(socket.io.local_addr().is_err());
        assert_eq!(socket.address(), bound);
    }
}
