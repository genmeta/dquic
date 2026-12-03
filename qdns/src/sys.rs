use std::{
    ffi::CString,
    fmt::Display,
    io,
    net::{Ipv6Addr, SocketAddr},
};

use futures::{FutureExt, StreamExt, future, stream};
#[cfg(unix)]
use libc::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCK_STREAM, addrinfo as AddrInfo, freeaddrinfo, getaddrinfo, sockaddr_in as SockAddrIn,
    sockaddr_in6 as SockAddrIn6,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOA as AddrInfo, AF_INET, AF_INET6, AF_UNSPEC, SOCK_STREAM, SOCKADDR_IN as SockAddrIn, SOCKADDR_IN6 as SockAddrIn6, WSAStartup,
    freeaddrinfo, getaddrinfo,
};

use super::{EndpointAddr, Family, Publish, PublishFuture, Resolve, ResolveFuture, Source};

/// Name service backed by system `getaddrinfo`; publication is a no-op.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDNS;

impl Display for SystemDNS {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&Source::System, f)
    }
}

impl Resolve for SystemDNS {
    fn lookup<'l>(&'l self, hostname: &'l str, servname: &'l str, family: Option<Family>) -> ResolveFuture<'l> {
        let host = hostname
            .rsplit_once(':')
            .filter(|(host, suffix)| !host.contains(':') && !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
            .map_or(hostname, |(host, _)| host)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host == "dhttp.net" || host.ends_with(".dhttp.net") {
            return future::ready(Err(io::Error::new(io::ErrorKind::NotFound, "DHTTP names require a DHTTP resolver"))).boxed();
        }
        let hostname = hostname.to_owned();
        let servname = servname.to_owned();
        async move {
            let addrs = tokio::task::spawn_blocking(move || lookup_socket_addrs(&hostname, &servname, family))
                .await
                .map_err(io::Error::other)??;
            let source = Source::System;
            Ok(stream::iter(addrs.into_iter().map(move |addr| {
                let ep = EndpointAddr::direct(addr);
                (source.clone(), ep)
            }))
            .boxed())
        }
        .boxed()
    }
}

impl Publish for SystemDNS {
    fn publish<'a>(&'a self, _endpoints: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        future::ready(Ok(())).boxed()
    }
}

#[cfg(windows)]
fn init_winsock() -> io::Result<()> {
    static STARTUP: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    // Keep one Winsock 2.2 reference for the lifetime of the process.
    let error = *STARTUP.get_or_init(|| {
        let mut data = std::mem::MaybeUninit::uninit();
        // SAFETY: data has storage for the WSADATA that WSAStartup initializes.
        unsafe { WSAStartup(0x0202, data.as_mut_ptr()) }
    });
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error))
    }
}

fn lookup_socket_addrs(hostname: &str, servname: &str, family: Option<Family>) -> io::Result<Vec<SocketAddr>> {
    let (hostname, port) = split_name_port(hostname);
    let servname = port.unwrap_or(servname);
    let servname = if servname.is_empty() { "443" } else { servname };
    #[cfg(target_os = "espidf")]
    let servname = {
        // lwIP only accepts numeric services.
        let port = match servname {
            "https" => 443,
            "http" => 80,
            port => port
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ESP-IDF requires a numeric, http or https service"))?,
        };
        if let Ok(ip) = hostname.parse::<std::net::IpAddr>() {
            return Ok(std::iter::once(SocketAddr::new(ip, port))
                .filter(|addr| match family {
                    None => true,
                    Some(Family::V4) => addr.is_ipv4(),
                    Some(Family::V6) => addr.is_ipv6(),
                })
                .collect());
        }
        port.to_string()
    };
    let hostname = CString::new(hostname)?;
    let service = CString::new(servname)?;
    #[cfg(windows)]
    init_winsock()?;
    let mut addresses = Vec::new();
    // SAFETY: the input strings and hints live through getaddrinfo, and the
    // returned list owns all family-tagged addresses until freeaddrinfo.
    unsafe {
        let mut hints: AddrInfo = std::mem::zeroed();
        let family = match family {
            None => AF_UNSPEC,
            Some(Family::V4) => AF_INET,
            Some(Family::V6) => AF_INET6,
        };
        #[cfg(windows)]
        let family = i32::from(family);
        hints.ai_family = family;
        hints.ai_socktype = SOCK_STREAM;
        #[cfg(target_os = "espidf")]
        {
            hints.ai_socktype = libc::SOCK_DGRAM;
        }
        let mut head = std::ptr::null_mut();
        let error = getaddrinfo(hostname.as_ptr().cast(), service.as_ptr().cast(), &hints, &mut head);
        if error != 0 {
            #[cfg(windows)]
            return Err(io::Error::from_raw_os_error(error));
            #[cfg(all(unix, not(target_os = "espidf")))]
            {
                if error == libc::EAI_SYSTEM {
                    return Err(io::Error::last_os_error());
                }
                let detail = std::ffi::CStr::from_ptr(libc::gai_strerror(error)).to_string_lossy();
                return Err(io::Error::other(format!("failed to lookup address information: {detail}")));
            }
            #[cfg(target_os = "espidf")]
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("getaddrinfo failed ({error})")));
        }
        let mut cursor = head;
        while !cursor.is_null() {
            let record = &*cursor;
            cursor = record.ai_next;
            let family = record.ai_family;
            #[cfg(windows)]
            let family = family as u16;
            let address = match family {
                AF_INET => {
                    let address = &*record.ai_addr.cast::<SockAddrIn>();
                    #[cfg(unix)]
                    let ip = address.sin_addr.s_addr;
                    #[cfg(windows)]
                    let ip = address.sin_addr.S_un.S_addr;
                    SocketAddr::new(std::net::Ipv4Addr::from(ip.to_ne_bytes()).into(), u16::from_be(address.sin_port))
                }
                AF_INET6 => {
                    let address = &*record.ai_addr.cast::<SockAddrIn6>();
                    #[cfg(unix)]
                    let (ip, scope) = (address.sin6_addr.s6_addr, address.sin6_scope_id);
                    #[cfg(windows)]
                    let (ip, scope) = (address.sin6_addr.u.Byte, address.Anonymous.sin6_scope_id);
                    std::net::SocketAddrV6::new(ip.into(), u16::from_be(address.sin6_port), address.sin6_flowinfo, scope).into()
                }
                _ => continue,
            };
            if cfg!(target_os = "espidf") && addresses.contains(&address) {
                continue;
            }
            addresses.push(address);
        }
        freeaddrinfo(head);
    }
    Ok(addresses)
}

/// Split an optional numeric port from a hostname or bracketed IPv6 address.
/// Bare IPv6 addresses have no port; unrecognized suffixes remain part of the host.
pub fn split_name_port(hostname: &str) -> (&str, Option<&str>) {
    if let Some(bracketed) = hostname.strip_prefix('[')
        && let Some((host, suffix)) = bracketed.split_once(']')
    {
        if suffix.is_empty() {
            return (host, None);
        }
        if let Some(port) = suffix.strip_prefix(':')
            && port.parse::<u16>().is_ok()
        {
            return (host, Some(port));
        }
    }

    if hostname.parse::<Ipv6Addr>().is_ok() {
        return (hostname, None);
    }

    if let Some((host, port)) = hostname.rsplit_once(':')
        && !host.is_empty()
        && !host.contains(':')
        && port.parse::<u16>().is_ok()
    {
        return (host, Some(port));
    }

    (hostname, None)
}
