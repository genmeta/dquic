use std::{
    fmt::Display,
    net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Deref,
    str::FromStr,
};

use bytes::BufMut;
use serde::{Deserialize, Serialize};

use crate::net::{AddrFamily, Family, Ipv4AddrExt, SocketAddrSize, be_socket_addr, route::Scope};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Direct = 0,
    Mediate = 1,
}

impl From<u8> for Kind {
    fn from(value: u8) -> Self {
        match value {
            0 => Kind::Direct,
            _ => Kind::Mediate,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EndpointAddr {
    Direct { addr: SocketAddr },
    Mediate { agent: SocketAddr, outer: SocketAddr },
}

/// Classifies addresses and candidate routes without probing the network.
pub trait Routable {
    /// Whether the address is publicly routable, independent of port validity.
    fn is_globally_routable(&self) -> bool;

    /// Whether these addresses can form a candidate route. The caller checks
    /// socket bindings, interface constraints and actual reachability.
    fn can_route_to(&self, other: &Self) -> bool;
}

impl Routable for Ipv4Addr {
    fn is_globally_routable(&self) -> bool {
        let [first, second, third, fourth] = self.octets();

        !(first == 0
            || self.is_private()
            || first == 100 && (64..=127).contains(&second)
            || self.is_loopback()
            || self.is_link_local()
            || first == 192 && second == 0 && third == 0 && !matches!(fourth, 9 | 10)
            || self.is_documentation()
            || first == 192 && second == 88 && third == 99
            || first == 198 && matches!(second, 18 | 19)
            || self.is_multicast()
            || first >= 240)
    }

    fn can_route_to(&self, other: &Self) -> bool {
        // Private addresses can reach public peers through NAT.
        self.is_unicast() && other.is_unicast() && self.is_loopback() == other.is_loopback()
    }
}

impl Routable for Ipv6Addr {
    fn is_globally_routable(&self) -> bool {
        let segments = self.segments();

        if matches!(segments, [0x0064, 0xff9b, 0, 0, 0, 0, _, _]) {
            return true;
        }

        // IPv6 global unicast addresses are allocated from 2000::/3. Prefixes outside it are not
        // publicly reachable unless IANA explicitly designates them, as with 64:ff9b::/96 above.
        if segments[0] & 0xe000 != 0x2000 {
            return false;
        }

        match segments {
            [0x2001, second, third, fourth, fifth, sixth, seventh, eighth] if second < 0x0200 => {
                matches!((second, third, fourth, fifth, sixth, seventh, eighth), (1, 0, 0, 0, 0, 0, 1..=3))
                    || second == 3
                    || second == 4 && third == 0x0112
                    || (0x20..=0x3f).contains(&second)
            }
            [0x2001, 0x0db8, _, _, _, _, _, _] | [0x2002, _, _, _, _, _, _, _] => false,
            [0x3fff, second, _, _, _, _, _, _] if second & 0xf000 == 0 => false,
            _ => true,
        }
    }

    fn can_route_to(&self, other: &Self) -> bool {
        (self.is_unicast_link_local() && other.is_unicast_link_local())
            || (self.is_unique_local() && other.is_unique_local())
            || (self.to_canonical().is_loopback() && other.to_canonical().is_loopback())
            || (self.is_globally_routable() && other.is_globally_routable())
    }
}

impl Routable for SocketAddr {
    fn is_globally_routable(&self) -> bool {
        match self {
            Self::V4(addr) => addr.ip().is_globally_routable(),
            Self::V6(addr) => addr.ip().is_globally_routable(),
        }
    }

    fn can_route_to(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::V4(local), Self::V4(peer)) => local.ip().can_route_to(peer.ip()),
            (Self::V6(local), Self::V6(peer)) => {
                // Wire addresses carry no zone. The local socket supplies a missing zone.
                let compatible_zone = local.scope_id() == 0 || peer.scope_id() == 0 || local.scope_id() == peer.scope_id();
                local.ip().can_route_to(peer.ip()) && (!local.ip().is_unicast_link_local() || compatible_zone)
            }
            _ => false,
        }
    }
}

impl Routable for EndpointAddr {
    /// Direct endpoints use the IP address alone. Mediated endpoints are
    /// considered publicly routable through their agent.
    fn is_globally_routable(&self) -> bool {
        match self {
            Self::Direct { addr } => addr.is_globally_routable(),
            Self::Mediate { .. } => true,
        }
    }

    fn can_route_to(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Direct { addr: local }, Self::Direct { addr: peer }) => local.can_route_to(peer),
            (Self::Mediate { outer: local, .. }, Self::Mediate { outer: peer, .. }) => {
                let compatible = (local.is_ipv4() && peer.is_ipv4()) || local.can_route_to(peer);
                compatible && self.is_valid() && other.is_valid()
            }
            _ => false,
        }
    }
}

impl EndpointAddr {
    pub fn direct(addr: SocketAddr) -> Self {
        EndpointAddr::Direct { addr }
    }

    pub fn mediate(agent: SocketAddr, outer: SocketAddr) -> Self {
        EndpointAddr::Mediate { agent, outer }
    }

    /// Returns the outer addr of this EndpointAddr
    ///
    /// Note: Before successful hole punching with this Endpoint, packets should be sent to the addr
    /// returned by deref() to establish communication. Once hole punching is successful or about to
    /// begin, use the addr returned by this function.
    pub fn addr(&self) -> SocketAddr {
        match self {
            EndpointAddr::Direct { addr } => *addr,
            EndpointAddr::Mediate { outer, .. } => *outer,
        }
    }

    pub fn kind(&self) -> Kind {
        match self {
            EndpointAddr::Direct { .. } => Kind::Direct,
            EndpointAddr::Mediate { .. } => Kind::Mediate,
        }
    }

    /// Each address must have a nonzero port and cannot be unspecified, multicast,
    /// or the IPv4 broadcast address. Agent and outer must have compatible address scopes.
    pub fn is_valid(&self) -> bool {
        let valid_addr = |addr: &SocketAddr| {
            addr.port() != 0
                && match addr {
                    SocketAddr::V4(addr) => addr.ip().is_unicast(),
                    SocketAddr::V6(addr) => !addr.ip().is_unspecified() && !addr.ip().is_multicast(),
                }
        };
        match self {
            Self::Direct { addr } => valid_addr(addr),
            Self::Mediate { agent, outer } => {
                // A loopback IPv4 agent can advertise a public mapping.
                let compatible = (agent.is_ipv4() && outer.is_ipv4()) || agent.can_route_to(outer);
                compatible && valid_addr(agent) && valid_addr(outer)
            }
        }
    }

    /// Classifies the network scope of this endpoint for listening and advertisement.
    /// Direct addresses outside the recognized scope classes have no scope.
    pub fn scope(&self) -> Option<Scope> {
        match self {
            EndpointAddr::Direct { addr } => match addr.ip() {
                IpAddr::V4(ip) if ip.is_loopback() => Some(Scope::Loopback),
                IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() => Some(Scope::Internal),
                IpAddr::V6(ip) if ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback()) => Some(Scope::Loopback),
                IpAddr::V6(ip)
                    if ip.is_unique_local()
                        || ip.is_unicast_link_local()
                        || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_private() || ip.is_link_local()) =>
                {
                    Some(Scope::Internal)
                }
                _ if self.is_globally_routable() => Some(Scope::External),
                _ => None,
            },
            EndpointAddr::Mediate { .. } => Some(Scope::External),
        }
    }

    pub fn encoding_size(&self) -> usize {
        match self {
            Self::Direct { addr } => addr.encoding_size(),
            Self::Mediate { agent, outer } => {
                assert_eq!(agent.family(), outer.family());
                agent.encoding_size() + outer.encoding_size()
            }
        }
    }
}

pub trait WriteEndpointAddr {
    fn put_endpoint_addr(&mut self, endpoint: EndpointAddr);
}

impl<T: BufMut> WriteEndpointAddr for T {
    fn put_endpoint_addr(&mut self, endpoint: EndpointAddr) {
        use crate::net::WriteSocketAddr;
        match endpoint {
            EndpointAddr::Direct { addr } => self.put_socket_addr(&addr),
            EndpointAddr::Mediate { agent, outer: inner } => {
                self.put_socket_addr(&agent);
                self.put_socket_addr(&inner);
            }
        }
    }
}

pub fn be_endpoint_addr(input: &[u8], family: Family, kind: Kind) -> nom::IResult<&[u8], EndpointAddr> {
    match kind {
        Kind::Direct => {
            let (remain, addr) = be_socket_addr(input, family)?;
            Ok((remain, EndpointAddr::direct(addr)))
        }
        Kind::Mediate => {
            let (remain, agent) = be_socket_addr(input, family)?;
            let (remain, outer) = be_socket_addr(remain, family)?;
            Ok((remain, EndpointAddr::mediate(agent, outer)))
        }
    }
}

impl Display for EndpointAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EndpointAddr::Direct { addr } => write!(f, "{addr}"),
            EndpointAddr::Mediate { agent, outer } => write!(f, "{agent}-{outer}"),
        }
    }
}

impl Deref for EndpointAddr {
    type Target = SocketAddr;

    fn deref(&self) -> &Self::Target {
        match self {
            EndpointAddr::Direct { addr } => addr,
            EndpointAddr::Mediate { agent, .. } => agent,
        }
    }
}

impl FromStr for EndpointAddr {
    type Err = AddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some((first, second)) = s.split_once("-") {
            // Agent format: "inet:1.12.124.56:1234-inet:202.106.68.43:6080"
            let agent = first.trim().parse()?;
            let outer = second.trim().parse()?;
            Ok(EndpointAddr::mediate(agent, outer))
        } else {
            // Direct format: "1.12.124.56:1234"
            let addr = s.trim().parse()?;
            Ok(EndpointAddr::direct(addr))
        }
    }
}

impl From<SocketAddr> for EndpointAddr {
    fn from(addr: SocketAddr) -> Self {
        EndpointAddr::direct(addr)
    }
}

impl From<(SocketAddr, SocketAddr)> for EndpointAddr {
    fn from((agent, outer): (SocketAddr, SocketAddr)) -> Self {
        EndpointAddr::mediate(agent, outer)
    }
}
