use std::{
    collections::HashSet,
    io,
    net::{SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::{Arc, OnceLock, RwLock, Weak},
};

use dashmap::{DashMap, mapref::entry::Entry};
use futures::future::{AbortHandle, Abortable};
use qbase::net::{
    AddrFamily, Family, NatType,
    addr::EndpointAddr,
    route::{Link, Scope},
};
use tokio::sync::{oneshot, watch};

use crate::{ArcAddrBook, EphemeralSocket, UdpSocket, topology::Topology};

type CreateSocket = dyn Fn(SocketAddr) -> io::Result<UdpSocket> + Send + Sync + 'static;
type CloseSocket = dyn Fn(SocketAddr, io::Error) + Send + Sync + 'static;

struct SocketEntry {
    io: Weak<UdpSocket>,
    is_ephemeral: bool,
    agents: watch::Sender<HashSet<SocketAddr>>,
}

/// Manages socket reception independently of interface discovery.
pub struct Dock {
    sockets: Arc<DashMap<SocketAddr, SocketEntry>>,
    factory: RwLock<Arc<CreateSocket>>,
    recycle: RwLock<Arc<CloseSocket>>,
    topology: Arc<Topology>,
}

impl Dock {
    /// Process-wide dock and its protocol topology.
    pub fn global() -> &'static Arc<Self> {
        static DOCK: OnceLock<Arc<Dock>> = OnceLock::new();
        DOCK.get_or_init(|| {
            Self::new(Arc::new(Topology::new(
                crate::StunProtocol::global().clone(),
                Arc::new(crate::ForwardProtocol::new()),
                Arc::new(crate::QuicProtocol::new()),
            )))
        })
    }

    pub fn new(topology: Arc<Topology>) -> Arc<Self> {
        Arc::new(Self {
            sockets: Arc::new(DashMap::new()),
            factory: RwLock::new(Arc::new(|addr| UdpSocket::bind(addr, 0))),
            recycle: RwLock::new(Arc::new(|_, _| {})),
            topology,
        })
    }

    /// Configure IPv4 STUN nodes and start discovery on unassigned permanent IPv4 sockets.
    /// Stores all nodes in order; the first node is the socket's agent.
    /// Empty input clears only the IPv4 configuration.
    /// NAT discovery follows the agent's changed-address chain to auxiliary servers.
    pub fn bootstrap4(&self, nodes: impl IntoIterator<Item = SocketAddrV4>) {
        self.topology.stun().set_servers4(nodes);
        self.assign_agents(Family::V4);
    }

    /// Configure IPv6 STUN nodes and start discovery on unassigned permanent IPv6 sockets.
    /// Stores all nodes in order; the first node is the socket's agent.
    /// Empty input clears only the IPv6 configuration.
    /// NAT discovery follows the agent's changed-address chain to auxiliary servers.
    pub fn bootstrap6(&self, nodes: impl IntoIterator<Item = SocketAddrV6>) {
        self.topology.stun().set_servers6(nodes);
        self.assign_agents(Family::V6);
    }

    fn assign_agents(&self, family: Family) {
        for entry in self.sockets.iter() {
            let address = *entry.key();
            if address.family() == family {
                self.assign_agent(address, &entry);
            }
        }
    }

    fn assign_agent(&self, address: SocketAddr, entry: &SocketEntry) {
        if entry.is_ephemeral || address.ip().is_unspecified() {
            return;
        }
        entry.agents.send_if_modified(|agents| {
            if !agents.is_empty() {
                return false;
            }
            let agent = match address {
                SocketAddr::V4(_) => self.topology.stun().stun_servers4().first().copied().map(SocketAddr::V4),
                SocketAddr::V6(_) => self.topology.stun().stun_servers6().first().copied().map(SocketAddr::V6),
            };
            agent.is_some_and(|agent| agents.insert(agent))
        });
    }

    /// Replace the factory for future sockets. Interface selection belongs to the caller.
    pub fn with_socket_factory(&self, factory: Arc<CreateSocket>) {
        *self.factory.write().unwrap() = factory;
    }

    /// Called after a permanent socket's registration is removed, with the bound address and cause.
    /// No Dock locks are held while the callback runs.
    pub fn on_socket_closed(&self, callback: Arc<CloseSocket>) {
        *self.recycle.write().unwrap() = callback;
    }

    /// Remove this binding and its protocol records, then notify the owner of a permanent socket.
    pub fn recycle(&self, address: SocketAddr, error: io::Error) {
        let Entry::Occupied(entry) = self.sockets.entry(address) else {
            return;
        };
        let socket = &entry.get().io;
        let is_ephemeral = entry.get().is_ephemeral;
        // Stop STUN from publishing further results before withdrawing the routes.
        self.topology.stun().unregister_socket(address, socket);
        ArcAddrBook::global().del_sock_addr(address);
        self.topology.quic().unregister_socket(socket);
        self.topology.forward().unregister_socket(socket);
        entry.remove();
        if !is_ephemeral {
            let callback = self.recycle.read().unwrap().clone();
            callback(address, error);
        }
    }

    pub fn topology(&self) -> &Arc<Topology> {
        &self.topology
    }

    /// Create a permanent socket, publish its local endpoint, and start STUN discovery and keepalive.
    /// Both public and private bindings retain Direct and add Mediate after mapping discovery.
    /// The mediated route is retained independently of the measured NAT type.
    /// The default factory binds with interface index zero. Reception retains the
    /// socket until it exits; dropping the returned Arc does not stop reception.
    pub fn use_socket(self: &Arc<Self>, addr: SocketAddr) -> io::Result<Arc<UdpSocket>> {
        self.create_socket(addr, false).map(|(socket, _)| socket)
    }

    /// Create a temporary socket. Dropping its owner requests reception to stop;
    /// the receive task then unregisters and releases it without a close callback.
    pub fn ephemeral_socket(self: &Arc<Self>, addr: SocketAddr) -> io::Result<EphemeralSocket> {
        let (udp, reception) = self.create_socket(addr, true)?;
        Ok(EphemeralSocket { socket: udp, reception })
    }

    fn create_socket(self: &Arc<Self>, addr: SocketAddr, is_ephemeral: bool) -> io::Result<(Arc<UdpSocket>, AbortHandle)> {
        let factory = self.factory.read().unwrap().clone();
        let socket = Arc::new(factory(addr)?);
        let sock_addr = socket.address();
        let entry = self.sockets.entry(sock_addr);
        if let Entry::Occupied(entry) = &entry
            && entry.get().io.upgrade().is_some()
        {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "socket address is already registered in Dock"));
        }
        self.topology
            .quic()
            .register(EndpointAddr::direct(sock_addr), &socket)
            .map_err(|error| io::Error::new(io::ErrorKind::AddrInUse, error))?;
        self.topology.stun().register_socket(sock_addr, &socket);
        let (agents, mut assigned) = watch::channel(HashSet::new());
        let registration = SocketEntry { io: Arc::downgrade(&socket), is_ephemeral, agents };
        if !is_ephemeral {
            let addresses = ArcAddrBook::global();
            addresses.add_sock_addr(sock_addr);
            if matches!(EndpointAddr::direct(sock_addr).scope(), Some(Scope::Internal | Scope::Loopback)) {
                addresses.add_candidate(Link::new(sock_addr, sock_addr), NatType::FullCone);
            }
        }
        self.assign_agent(sock_addr, &registration);
        entry.insert(registration);

        let (close, reception) = AbortHandle::new_pair();
        let dock = self.clone();
        let receiving = socket.clone();
        tokio::spawn(async move {
            let paving = async {
                let agent = {
                    let Ok(agents) = assigned.wait_for(|agents| !agents.is_empty()).await else {
                        return Ok(());
                    };
                    *agents.iter().next().unwrap()
                };
                if assigned.has_changed().is_err() {
                    return Ok(());
                }

                // Bootstrap only assigns the agent. Spawn on the socket's receiving runtime.
                let topology = dock.topology.clone();
                let (mut failure, failed) = oneshot::channel();
                tokio::spawn(async move {
                    // The receive task drops the failure receiver before recycling the socket.
                    tokio::select! {
                        biased;
                        () = failure.closed() => {}
                        result = topology.stun().pave_out(topology.quic(), sock_addr, agent) => {
                            if let Err(error) = result {
                                let _ = failure.send(error);
                            }
                        }
                    }
                });

                // Recycling closes the agent channel, even when discovery has already finished.
                let recycled = async { while assigned.changed().await.is_ok() {} };
                tokio::select! {
                    () = recycled => Ok(()),
                    Ok(error) = failed => Err(error),
                }
            };
            let result = tokio::select! {
                result = Abortable::new(dock.topology.receive(receiving), reception) => result,
                result = paving => Ok(result),
            };
            match result {
                Ok(Err(error)) => {
                    tracing::error!(%sock_addr, %error, "UDP socket stopped");
                    dock.recycle(sock_addr, error);
                }
                Err(_) => dock.recycle(sock_addr, io::ErrorKind::Interrupted.into()),
                Ok(Ok(())) => {}
            }
        });
        Ok((socket, close))
    }

    /// Find the currently registered socket for an actual local binding.
    pub fn find_socket(&self, sock_addr: SocketAddr) -> Option<Arc<UdpSocket>> {
        self.sockets.get(&sock_addr)?.io.upgrade()
    }

    pub fn len(&self) -> usize {
        self.sockets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }
}
