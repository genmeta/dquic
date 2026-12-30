use std::{io, net::Ipv6Addr};

use windows_sys::Win32::Networking::WinSock;

use crate::windows::{CMSG_LEN, append_cmsg, parse_cmsgs};

#[test]
fn truncated_control_is_rejected_before_decoding() {
    let mut control = [0; CMSG_LEN];
    let mut msg = WinSock::WSAMSG::default();
    msg.Control.len = unsafe { append_cmsg(&mut control, WinSock::IPPROTO_IP, WinSock::IP_ECN, 3i32) } as u32;
    msg.dwFlags = WinSock::MSG_CTRUNC;

    let local = "0.0.0.0:443".parse().unwrap();
    assert_eq!(parse_cmsgs(&msg, &control, local).unwrap_err().raw_os_error(), Some(WinSock::WSAENOBUFS));
}

#[test]
fn control_lengths_bound_the_header_and_payload_reads() {
    let mut control = [0; CMSG_LEN];
    let mut msg = WinSock::WSAMSG::default();
    let local = "0.0.0.0:443".parse().unwrap();
    msg.Control.len = unsafe { append_cmsg(&mut control, WinSock::IPPROTO_IP, WinSock::IP_ECN, 3i32) } as u32;
    let header = size_of::<WinSock::CMSGHDR>();

    for len in [0, header - 1, header, header + 3, msg.Control.len as usize + 1, usize::MAX] {
        control[..size_of::<usize>()].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(parse_cmsgs(&msg, &control, local).unwrap_err().kind(), io::ErrorKind::InvalidData, "cmsg_len = {len}");
    }
}

#[test]
fn only_the_returned_control_bytes_are_decoded() -> io::Result<()> {
    let mut control = [0; CMSG_LEN];
    let mut msg = WinSock::WSAMSG::default();
    let local = "0.0.0.0:443".parse().unwrap();
    let info = WinSock::IN_PKTINFO {
        ipi_addr: WinSock::IN_ADDR { S_un: WinSock::IN_ADDR_0 { S_addr: u32::from_ne_bytes([192, 0, 2, 1]) } },
        ipi_ifindex: 1,
    };
    let offset = unsafe { append_cmsg(&mut control, WinSock::IPPROTO_IP, WinSock::IP_PKTINFO, info) };
    unsafe { append_cmsg(&mut control[offset..], WinSock::IPPROTO_IP, WinSock::IP_ECN, 3i32) };

    assert_eq!(parse_cmsgs(&msg, &control, local)?, (local, 0));
    msg.Control.len = offset as u32;
    assert_eq!(parse_cmsgs(&msg, &control, local)?, ("192.0.2.1:443".parse().unwrap(), 0));
    for len in [1, offset - 1, control.len() + 1] {
        msg.Control.len = len as u32;
        assert_eq!(parse_cmsgs(&msg, &control, local).unwrap_err().kind(), io::ErrorKind::InvalidData, "Control.len = {len}");
    }
    Ok(())
}

#[test]
fn aligned_messages_preserve_ecn_and_ipv6_scope_without_final_padding() -> io::Result<()> {
    let mut control = [0; CMSG_LEN];
    let mut msg = WinSock::WSAMSG::default();
    let local = "[::]:443".parse().unwrap();
    let ip = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let info = WinSock::IN6_PKTINFO { ipi6_addr: WinSock::IN6_ADDR { u: WinSock::IN6_ADDR_0 { Byte: ip.octets() } }, ipi6_ifindex: 7 };
    let offset = unsafe { append_cmsg(&mut control, WinSock::IPPROTO_IPV6, WinSock::IPV6_ECN, 3i32) };
    let space = unsafe { append_cmsg(&mut control[offset..], WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO, info) };
    msg.Control.len = (offset + space) as u32;
    let expected = ("[fe80::1%7]:443".parse().unwrap(), 3);
    assert_eq!(parse_cmsgs(&msg, &control, local)?, expected);
    msg.Control.len = (offset + size_of::<WinSock::CMSGHDR>() + size_of::<WinSock::IN6_PKTINFO>()) as u32;
    assert_eq!(parse_cmsgs(&msg, &control, local)?, expected);
    Ok(())
}
