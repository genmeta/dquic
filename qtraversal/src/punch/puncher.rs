use std::{
    collections::HashSet,
    io::{self, IoSlice},
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::Duration,
};

use bytes::BytesMut;
use dashmap::{DashMap, mapref::entry::Entry};
use qbase::{
    error::{ErrorKind, QuicError},
    frame::{
        AddAddressFrame, GetFrameType, NewCandidateFrame, PunchDoneFrame, PunchHelloFrame, PunchMeNowFrame, ReliableFrame,
        io::{ReceiveFrame, SendFrame},
    },
    net::{
        NatType,
        addr::{EndpointAddr, Routable},
        route::{Line, Link, Pathway},
    },
    packet::assemble::Package,
    param::{ArcParameters, ParameterId},
    role::Role,
};
use qprotocol::{Dock, EphemeralSocket, QuicProtocol, UdpSocket};
use tokio::{sync::SetOnce, task::AbortHandle};

use super::{
    predictor::PortPredictor,
    tx::{AsPunchId, PunchId, Transaction},
};
use crate::addr::{LocalAddress, PunchAddresses, punch_sequence};

const HELLO_TTL: u8 = 64;
#[cfg(any(test, feature = "test-ttl"))]
const KNOCK_TTL: u8 = 1;
#[cfg(not(any(test, feature = "test-ttl")))]
const KNOCK_TTL: u8 = 5;
const DEFAULT_PROBE_ID: u32 = 0;
const MAX_RETRIES: usize = 5;
const COLLISION_PORTS: usize = 800;
const PUNCH_TIMEOUT: Duration = Duration::from_secs(3);
const BIRTHDAY_TIMEOUT: Duration = Duration::from_secs(8);
const COLLISION_TIMEOUT: Duration = Duration::from_secs(3);
const PUNCH_ME_NOW_TIMEOUT: Duration = Duration::from_secs(1);
const PUNCH_DONE_CONFIRM_RETRIES: usize = 3;
const PUNCH_DONE_CONFIRM_INTERVAL: Duration = Duration::from_millis(30);

/// Encodes one pathless 1-RTT packet using the connection's key and packet-number space.
pub trait PunchPacketEncoder: Clone + Send + Sync + 'static {
    fn encode_probe<P>(&self, frame: P) -> io::Result<BytesMut>
    where
        P: for<'b> Package<&'b mut [u8]>;
}

pub struct ArcPuncher<TX, PE>(Arc<Puncher<TX, PE>>);

impl<TX, PE> Clone for ArcPuncher<TX, PE> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

/// Candidate frame formats, independent of the QUIC version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateVersion {
    /// ADD_ADDRESS with explicit retirement.
    V1,
    /// NEW_CANDIDATE with Retire Prior To and an active candidate limit.
    V2,
}

struct Puncher<TX, PE> {
    // Unset while waiting for a possible ADD_ADDRESS. Setting None disables traversal.
    candidate_version: SetOnce<Option<CandidateVersion>>,
    // The server's local limit is known only after selecting the endpoint by SNI.
    addresses: OnceLock<Mutex<PunchAddresses>>,
    transaction: DashMap<PunchId, (AbortHandle, Arc<Transaction>)>,
    punch_history: DashMap<PunchId, ()>,
    reliable_frames: TX,
    packet_encoder: PE,
    temporary_sockets: DashMap<EndpointAddr, EphemeralSocket>,
}

impl<TX, PE> ArcPuncher<TX, PE>
where
    TX: SendFrame<ReliableFrame> + Clone + Send + Sync + 'static,
    PE: PunchPacketEncoder,
{
    pub fn new(reliable_frames: TX, packet_encoder: PE) -> Self {
        Self(Arc::new(Puncher {
            candidate_version: SetOnce::new(),
            addresses: OnceLock::new(),
            transaction: DashMap::new(),
            punch_history: DashMap::new(),
            reliable_frames,
            packet_encoder,
            temporary_sockets: DashMap::new(),
        }))
    }

    /// Configure once from this handshake, before starting 1-RTT reception.
    pub fn negotiate(&self, parameters: &ArcParameters) {
        let enabled = ParameterId::EnableNatTraversal;
        let limit = ParameterId::ActiveCandidateLimit;
        let peer_enabled = parameters.remote::<bool>(enabled);
        let client_limit = parameters.client().contains(limit);
        let server_limit = parameters.server().contains(limit);
        let peer_limit = match parameters.role() {
            Role::Client => server_limit,
            Role::Server => client_limit,
        };
        if !parameters.local::<bool>(enabled) || (!peer_enabled && peer_limit) {
            self.0.candidate_version.set(None).unwrap();
        } else if peer_enabled && client_limit && server_limit {
            self.set_candidate_limits(parameters.local(limit), parameters.remote(limit));
        } else {
            self.install_addresses(PunchAddresses::new(parameters.local(limit)));
            if peer_enabled {
                self.0.candidate_version.set(Some(CandidateVersion::V1)).unwrap();
            }
        }
    }

    /// Select NEW_CANDIDATE with the negotiated limits, before exchanging candidates.
    pub fn set_candidate_limits(&self, local_limit: u64, remote_limit: u64) {
        let mut addresses = PunchAddresses::new(local_limit);
        addresses.set_remote_limit(remote_limit);
        self.install_addresses(addresses);
        self.0.candidate_version.set(Some(CandidateVersion::V2)).unwrap();
    }

    fn install_addresses(&self, addresses: PunchAddresses) {
        assert!(self.0.addresses.set(Mutex::new(addresses)).is_ok(), "candidate limits already set");
    }

    fn addresses(&self) -> MutexGuard<'_, PunchAddresses> {
        self.0.addresses.get().expect("candidate limits set before 1-RTT reception").lock().unwrap()
    }

    /// Delay address book subscription until traversal is negotiated or a legacy peer is identified.
    pub async fn wait_for_candidates(&self) -> bool {
        self.0.candidate_version.wait().await.is_some()
    }

    fn enabled(&self) -> bool {
        self.0.candidate_version.get().is_some_and(Option::is_some)
    }

    pub fn on_local_added(&self, link: Link, tire: u32, nat: NatType) {
        let Some(Some(version)) = self.0.candidate_version.get() else {
            return;
        };
        let (local, remotes, retired) = {
            let mut addresses = self.addresses();
            let (frame, retired) = addresses.add_local(link, tire, nat);
            let seq = punch_sequence(&frame);
            let announcement = match version {
                CandidateVersion::V1 => ReliableFrame::AddAddress(AddAddressFrame::new(seq, link.dst, tire, nat)),
                CandidateVersion::V2 => ReliableFrame::NewCandidate(frame),
            };
            self.0.reliable_frames.send_frame([announcement]);
            (addresses.local_for_seq(seq).unwrap(), addresses.remote_frames(), retired)
        };
        for seq in retired {
            self.cancel_transactions_using_local(seq);
        }
        for remote in remotes {
            self.try_start_active(local.clone(), remote);
        }
    }

    pub fn on_local_removed(&self, link: Link) {
        if !self.enabled() {
            return;
        }
        let removed = {
            let mut addresses = self.addresses();
            let removed = addresses.remove_local_link(link);
            for frame in &removed {
                self.0.reliable_frames.send_frame([ReliableFrame::RetireCandidate(*frame)]);
            }
            removed
        };
        for frame in removed {
            self.cancel_transactions_using_local(frame.seq_num.inner() as u32);
        }
    }

    pub fn recv_add_address(&self, frame: AddAddressFrame) -> Result<(), QuicError> {
        let violation = |reason| QuicError::new(ErrorKind::ProtocolViolation, frame.frame_type().into(), reason);
        match self.0.candidate_version.get() {
            Some(None) => return Ok(()),
            None if self.0.addresses.get().is_none() => return Ok(()),
            Some(Some(CandidateVersion::V2)) => return Err(violation("unexpected ADD_ADDRESS")),
            Some(Some(CandidateVersion::V1)) | None => {}
        }
        let seq = u32::try_from(frame.sequence()).map_err(|_| violation("candidate sequence number too large"))?;
        self.receive_candidate(NewCandidateFrame::new(seq.into(), 0u32.into(), *frame, frame.tier().into(), frame.nat_type()))?;
        // Publish V1 only after recording the first authenticated ADD_ADDRESS.
        let _ = self.0.candidate_version.set(Some(CandidateVersion::V1));
        Ok(())
    }

    pub fn recv_new_candidate(&self, frame: NewCandidateFrame) -> Result<(), QuicError> {
        match self.0.candidate_version.get() {
            Some(None) => Ok(()),
            Some(Some(CandidateVersion::V2)) => self.receive_candidate(frame),
            Some(Some(CandidateVersion::V1)) | None => {
                Err(QuicError::new(ErrorKind::ProtocolViolation, frame.frame_type().into(), "unexpected NEW_CANDIDATE"))
            }
        }
    }

    fn receive_candidate(&self, frame: NewCandidateFrame) -> Result<(), QuicError> {
        let (added, retired) = self.addresses().add_remote(frame)?;
        for seq in retired {
            self.cancel_transactions_using_remote(seq);
        }
        if added {
            let local = self.addresses().pick_local(frame);
            if let Some(local) = local {
                self.try_start_active(local, frame);
            }
        }
        Ok(())
    }

    pub fn recv_retire_candidate(&self, seq: u32) {
        // A legacy retirement can arrive before the first ADD_ADDRESS.
        let Some(addresses) = self.0.addresses.get() else {
            return;
        };
        if addresses.lock().unwrap().remove_remote(seq).is_some() {
            self.cancel_transactions_using_remote(seq);
        }
    }

    fn try_start_active(&self, local: LocalAddress, remote: NewCandidateFrame) {
        if local.frame.tier() != remote.tier() || *local.frame == *remote || !local.frame.can_route_to(&remote) {
            return;
        }
        let id = (&local.frame, &remote).punch_id();
        if self.0.punch_history.contains_key(&id) {
            return;
        }
        if let Entry::Vacant(entry) = self.0.transaction.entry(id) {
            if self.0.punch_history.contains_key(&id) {
                return;
            }
            let tx = Arc::new(Transaction::new());
            let puncher = self.clone();
            let task_tx = tx.clone();
            let task = tokio::spawn(async move {
                let result = puncher.punch_actively(local, remote, task_tx.clone()).await;
                if !puncher.finish_transaction(id, &task_tx) {
                    return;
                }
                if let Err(error) = result {
                    tracing::debug!(target: "punch", %id, %error, "active punch ended");
                } else {
                    tracing::debug!(target: "punch", %id, "active punch completed");
                }
            });
            entry.insert((task.abort_handle(), tx));
        }
    }

    pub fn recv_punch_me_now(&self, pathway: Pathway, frame: PunchMeNowFrame) {
        if !self.enabled() {
            return;
        }
        let id = frame.punch_id().flip();
        if self.0.punch_history.contains_key(&id) {
            return;
        }
        let Some(local) = self.addresses().local_for_seq(frame.remote_seq()) else {
            return;
        };
        if !local.link.src.can_route_to(&frame.address()) {
            return;
        }
        let entry = self.0.transaction.entry(id);
        if self.0.punch_history.contains_key(&id) {
            return;
        }
        match entry {
            Entry::Occupied(mut entry) if pathway.local() < pathway.remote() => {
                entry.get().0.abort();
                let (abort, tx) = self.spawn_passive(id, local, frame);
                entry.insert((abort, tx));
            }
            Entry::Occupied(entry) => entry.get().1.store_punch_me_now(frame),
            Entry::Vacant(entry) => {
                let (abort, tx) = self.spawn_passive(id, local, frame);
                entry.insert((abort, tx));
            }
        }
    }

    fn spawn_passive(&self, id: PunchId, local: LocalAddress, frame: PunchMeNowFrame) -> (AbortHandle, Arc<Transaction>) {
        let tx = Arc::new(Transaction::new());
        tx.store_punch_me_now(frame);
        let puncher = self.clone();
        let task_tx = tx.clone();
        let task = tokio::spawn(async move {
            let result = puncher.punch_passively(local, frame, task_tx.clone()).await;
            if !puncher.finish_transaction(id, &task_tx) {
                return;
            }
            if let Err(error) = result {
                tracing::debug!(target: "punch", %id, %error, "passive punch ended");
            } else {
                tracing::debug!(target: "punch", %id, "passive punch completed");
            }
        });
        (task.abort_handle(), tx)
    }

    fn finish_transaction(&self, id: PunchId, tx: &Arc<Transaction>) -> bool {
        self.0
            .transaction
            .remove_if(&id, |_, (_, current)| {
                if !Arc::ptr_eq(current, tx) {
                    return false;
                }
                // An aborted active task may finish after a passive replacement
                // has been installed. Only the current owner may retire this ID.
                // Record history while holding the entry to serialize new starts.
                self.0.punch_history.insert(id, ());
                true
            })
            .is_some()
    }

    pub fn recv_punch_hello(&self, pathway: Pathway, link: Link, frame: PunchHelloFrame) {
        if !self.enabled() {
            return;
        }
        let id = frame.punch_id().flip();
        tracing::trace!(target: "punch", %id, %pathway, %link, "PunchHello received");
        if let Some(entry) = self.0.transaction.get(&id) {
            let tx = entry.value().1.clone();
            drop(entry);
            let _ = tx.recv_frame((link, frame));
        } else {
            self.0.reliable_frames.send_frame([ReliableFrame::PunchDone(PunchDoneFrame::respond_to(&frame))]);
        }
        let local = pathway.local();
        let puncher = self.clone();
        tokio::spawn(async move {
            let Some(socket) = QuicProtocol::global().find_socket(local) else {
                return;
            };
            let done = PunchDoneFrame::respond_to(&frame);
            for attempt in 0..PUNCH_DONE_CONFIRM_RETRIES {
                if let Err(error) = puncher.send_packet(&socket, link, HELLO_TTL, done).await {
                    tracing::debug!(target: "punch", %link, %error, "direct PunchDone failed");
                }
                if attempt + 1 < PUNCH_DONE_CONFIRM_RETRIES {
                    tokio::time::sleep(PUNCH_DONE_CONFIRM_INTERVAL).await;
                }
            }
        });
    }

    pub fn recv_punch_done(&self, link: Link, frame: PunchDoneFrame) {
        if !self.enabled() {
            return;
        }
        tracing::trace!(target: "punch", id = %frame.punch_id().flip(), %link, "PunchDone received");
        if let Some(entry) = self.0.transaction.get(&frame.punch_id().flip()) {
            let tx = entry.value().1.clone();
            drop(entry);
            let _ = tx.recv_frame((link, frame));
        }
    }

    fn cancel_transactions_using_local(&self, seq: u32) {
        let ids = self.0.transaction.iter().filter_map(|entry| (entry.key().local_seq == seq).then_some(*entry.key())).collect::<Vec<_>>();
        for id in ids {
            if let Some((_, (abort, _))) = self.0.transaction.remove(&id) {
                abort.abort();
            }
        }
        self.0.punch_history.retain(|id, _| id.local_seq != seq);
    }

    fn cancel_transactions_using_remote(&self, seq: u32) {
        let ids = self.0.transaction.iter().filter_map(|entry| (entry.key().remote_seq == seq).then_some(*entry.key())).collect::<Vec<_>>();
        for id in ids {
            if let Some((_, (abort, _))) = self.0.transaction.remove(&id) {
                abort.abort();
            }
        }
        self.0.punch_history.retain(|id, _| id.remote_seq != seq);
    }

    pub fn abort_transactions(&self) {
        for entry in self.0.transaction.iter() {
            entry.value().0.abort();
        }
        self.0.transaction.clear();
    }

    pub fn release_temporary_sockets(&self) {
        self.0.temporary_sockets.clear();
    }

    pub async fn send_packet<P>(&self, socket: &UdpSocket, link: Link, ttl: u8, frame: P) -> io::Result<()>
    where
        P: for<'b> Package<&'b mut [u8]>,
    {
        let bytes = self.0.packet_encoder.encode_probe(frame)?;
        socket.send(&[IoSlice::new(&bytes)], Line::new(link, ttl, None, bytes.len() as u16)).await?;
        Ok(())
    }

    fn send_reliable_done(&self, hello: &PunchHelloFrame) {
        self.0.reliable_frames.send_frame([ReliableFrame::PunchDone(PunchDoneFrame::respond_to(hello))]);
    }

    async fn wait_hello_or_done(&self, tx: &Transaction, delay: Duration) -> io::Result<()> {
        tokio::select! {
            (_, hello) = tx.wait_punch_hello() => {
                self.send_reliable_done(&hello);
                Ok(())
            }
            _ = tx.wait_punch_done() => Ok(()),
            _ = tokio::time::sleep(delay) => Err(timed_out()),
        }
    }

    async fn retry_hello(&self, socket: &UdpSocket, link: Link, id: PunchId, tx: &Transaction, hello_or_done: bool) -> io::Result<()> {
        let time = Duration::from_millis(100);
        for attempt in 0..MAX_RETRIES {
            self.send_packet(socket, link, HELLO_TTL, PunchHelloFrame::new(id.local_seq, id.remote_seq, DEFAULT_PROBE_ID)).await?;
            let delay = time * (1 << attempt);
            if hello_or_done {
                if self.wait_hello_or_done(tx, delay).await.is_ok() {
                    return Ok(());
                }
            } else if tokio::time::timeout(delay, tx.wait_punch_done()).await.is_ok() {
                return Ok(());
            }
        }
        Err(timed_out())
    }

    async fn collision(&self, socket: &UdpSocket, link: Link, id: PunchId, ttl: u8) -> io::Result<()> {
        let mut ports = HashSet::new();
        while ports.len() < COLLISION_PORTS {
            let port = 1024 + rand::random::<u16>() % (u16::MAX - 1024);
            if !ports.insert(port) {
                continue;
            }
            let target = Link::new(link.src, SocketAddr::new(link.dst.ip(), port));
            self.send_packet(socket, target, ttl, PunchHelloFrame::new(id.local_seq, id.remote_seq, DEFAULT_PROBE_ID)).await?;
        }
        Ok(())
    }

    async fn dynamic_socket(&self, source: &UdpSocket) -> io::Result<(EphemeralSocket, SocketAddr)> {
        let mut target = source.address();
        target.set_port(0);
        let ephemeral = Dock::global().ephemeral_socket(target)?;
        let sock_addr = ephemeral.socket().address();
        let topology = Dock::global().topology();
        let server = match sock_addr {
            SocketAddr::V4(_) => topology.stun().stun_servers4().first().copied().map(SocketAddr::V4),
            SocketAddr::V6(_) => topology.stun().stun_servers6().first().copied().map(SocketAddr::V6),
        }
        .filter(|server| sock_addr.can_route_to(server))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no compatible STUN server"))?;
        let outer = topology
            .stun()
            .detect_outer(sock_addr, server)
            .await
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "STUN mapping probe timed out"))?;
        Ok((ephemeral, outer))
    }

    fn retain_temporary(&self, socket: EphemeralSocket) -> io::Result<()> {
        let sock_addr = socket.socket().address();
        self.0.temporary_sockets.insert(EndpointAddr::direct(sock_addr), socket);
        Ok(())
    }

    async fn predict(&self, bound: SocketAddr, dst: SocketAddr, id: PunchId, tx: Arc<Transaction>) -> io::Result<EphemeralSocket> {
        let mut predictor = PortPredictor::new(bound, dst)?;
        let puncher = self.clone();
        predictor
            .predict(id, tx, move |socket, link, ttl, frame| {
                let puncher = puncher.clone();
                async move { puncher.send_packet(&socket, link, ttl, frame).await }
            })
            .await?
            .ok_or_else(timed_out)
    }

    async fn punch_actively(&self, local: LocalAddress, remote: NewCandidateFrame, tx: Arc<Transaction>) -> io::Result<()> {
        use NatType::*;
        let id = (&local.frame, &remote).punch_id();
        let local_nat = local.frame.nat_type();
        let remote_nat = remote.nat_type();
        tracing::trace!(target: "punch", %id, bound = %local.link.src, local = %*local.frame,
            remote = %*remote, ?local_nat, ?remote_nat, "active punch strategy");
        let dst = *remote;
        let socket = Dock::global()
            .find_socket(local.link.src)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "local socket unavailable"))?;
        let link = Link::new(socket.address(), dst);
        let mut now = punch_me_now(id, &local.frame);

        match (local_nat, remote_nat) {
            (Blocked, _) | (_, Blocked) | (Symmetric, Symmetric) => Err(io::Error::other("unsupported NAT pair")),
            (_, FullCone) => self.retry_hello(&socket, link, id, &tx, true).await,
            (Dynamic, Symmetric) => {
                let (temporary, outer) = self.dynamic_socket(&socket).await?;
                let temp_addr = temporary.socket().address();
                let temp_socket = temporary.socket().clone();
                let temp_endpoint = EndpointAddr::direct(temp_addr);
                self.retain_temporary(temporary)?;
                now.set_addr(outer);
                self.0.reliable_frames.send_frame([ReliableFrame::PunchMeNow(now)]);
                let temp_link = Link::new(temp_addr, dst);
                let result = async {
                    tokio::time::timeout(PUNCH_ME_NOW_TIMEOUT, tx.wait_punch_me_now()).await.map_err(|_| timed_out())?;
                    self.collision(&temp_socket, temp_link, id, KNOCK_TTL).await?;
                    self.wait_hello_or_done(&tx, BIRTHDAY_TIMEOUT).await
                }
                .await;
                if result.is_err() {
                    self.0.temporary_sockets.remove(&temp_endpoint);
                }
                result
            }
            (Symmetric, RestrictedPort) => {
                self.0.reliable_frames.send_frame([ReliableFrame::PunchMeNow(now)]);
                tokio::time::timeout(COLLISION_TIMEOUT, tx.wait_punch_me_now()).await.map_err(|_| timed_out())?;
                let won = self.predict(local.link.src, dst, id, tx).await?;
                self.retain_temporary(won)
            }
            (Symmetric, RestrictedCone) => {
                self.0.reliable_frames.send_frame([ReliableFrame::PunchMeNow(now)]);
                let _ = tokio::time::timeout(PUNCH_ME_NOW_TIMEOUT, tx.wait_punch_me_now()).await;
                self.retry_hello(&socket, link, id, &tx, false).await
            }
            (Dynamic, _) => {
                let (temporary, outer) = self.dynamic_socket(&socket).await?;
                let temp_addr = temporary.socket().address();
                let temp_socket = temporary.socket().clone();
                let temp_endpoint = EndpointAddr::direct(temp_addr);
                self.retain_temporary(temporary)?;
                now.set_addr(outer);
                self.0.reliable_frames.send_frame([ReliableFrame::PunchMeNow(now)]);
                let temp_link = Link::new(temp_addr, dst);
                let result = self.retry_hello(&temp_socket, temp_link, id, &tx, true).await;
                if result.is_err() {
                    self.0.temporary_sockets.remove(&temp_endpoint);
                }
                result
            }
            (FullCone | RestrictedCone, Symmetric)
            | (FullCone | RestrictedCone | RestrictedPort, Dynamic)
            | (_, RestrictedCone | RestrictedPort) => {
                self.0.reliable_frames.send_frame([ReliableFrame::PunchMeNow(now)]);
                self.send_packet(&socket, link, HELLO_TTL, PunchHelloFrame::new(id.local_seq, id.remote_seq, DEFAULT_PROBE_ID)).await?;
                let (_, hello) = tokio::time::timeout(PUNCH_TIMEOUT, tx.wait_punch_hello()).await.map_err(|_| timed_out())?;
                self.send_reliable_done(&hello);
                Ok(())
            }
            (RestrictedPort, Symmetric) => {
                self.collision(&socket, link, id, KNOCK_TTL).await?;
                self.0.reliable_frames.send_frame([ReliableFrame::PunchMeNow(now)]);
                let (_, hello) = tokio::time::timeout(BIRTHDAY_TIMEOUT, tx.wait_punch_hello()).await.map_err(|_| timed_out())?;
                self.send_reliable_done(&hello);
                Ok(())
            }
            (Symmetric, Dynamic) => {
                self.0.reliable_frames.send_frame([ReliableFrame::PunchMeNow(now)]);
                let won = self.predict(local.link.src, dst, id, tx).await?;
                self.retain_temporary(won)
            }
        }
    }

    async fn punch_passively(&self, local: LocalAddress, remote: PunchMeNowFrame, tx: Arc<Transaction>) -> io::Result<()> {
        use NatType::*;
        let id = remote.punch_id().flip();
        let local_nat = local.frame.nat_type();
        let remote_nat = remote.nat_type();
        tracing::trace!(target: "punch", %id, bound = %local.link.src, local = %*local.frame,
            remote = %remote.address(), ?local_nat, ?remote_nat, "passive punch strategy");
        let socket = Dock::global()
            .find_socket(local.link.src)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "local socket unavailable"))?;
        let link = Link::new(socket.address(), remote.address());
        let now = punch_me_now(id, &local.frame);
        if matches!((local_nat, remote_nat), (Blocked, _) | (_, Blocked) | (Symmetric, Symmetric)) {
            return Err(io::Error::other("unsupported NAT pair"));
        }
        match (local_nat, remote_nat) {
            (Dynamic, Symmetric) => {
                tokio::time::timeout(PUNCH_ME_NOW_TIMEOUT, tx.wait_punch_me_now()).await.map_err(|_| timed_out())?;
                self.collision(&socket, link, id, KNOCK_TTL).await?;
                self.wait_hello_or_done(&tx, BIRTHDAY_TIMEOUT).await
            }
            (RestrictedPort, Symmetric) => {
                self.collision(&socket, link, id, KNOCK_TTL).await?;
                self.0.reliable_frames.send_frame([ReliableFrame::PunchMeNow(now)]);
                let (_, hello) = tokio::time::timeout(BIRTHDAY_TIMEOUT, tx.wait_punch_hello()).await.map_err(|_| timed_out())?;
                self.send_reliable_done(&hello);
                Ok(())
            }
            (Symmetric, RestrictedPort | Dynamic) => {
                let won = self.predict(local.link.src, link.dst, id, tx).await?;
                self.retain_temporary(won)
            }
            (RestrictedCone, Symmetric) => {
                self.send_packet(&socket, link, HELLO_TTL, PunchHelloFrame::new(id.local_seq, id.remote_seq, DEFAULT_PROBE_ID)).await?;
                self.0.reliable_frames.send_frame([ReliableFrame::PunchMeNow(now)]);
                let (_, hello) = tokio::time::timeout(PUNCH_TIMEOUT, tx.wait_punch_hello()).await.map_err(|_| timed_out())?;
                self.send_reliable_done(&hello);
                Ok(())
            }
            _ => self.retry_hello(&socket, link, id, &tx, true).await,
        }
    }
}

impl<TX, PE> Drop for Puncher<TX, PE> {
    fn drop(&mut self) {
        for entry in self.transaction.iter() {
            entry.value().0.abort();
        }
    }
}

fn punch_me_now(id: PunchId, local: &NewCandidateFrame) -> PunchMeNowFrame {
    let tire = u32::try_from(local.tier().inner()).expect("local tire was issued as u32");
    PunchMeNowFrame::new(id.local_seq, id.remote_seq, **local, tire, local.nat_type())
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "punch timed out")
}
