use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use bytes::BytesMut;
use ddns::DhttpNameExt;
use qbase::{
    cid::{ConnectionId, GenUniqueCid},
    endpoint::{Anonymous, Endpoint},
    error::{AppError, ErrorKind, QuicError},
    handshake::HandshakeFacts,
    net::route::Scopes,
    packet::{GetDcid, GetScid},
    param::{ClientParameters, ParameterId, ParameterValue, ServerParameters, WriteParameters},
    role::Role,
    token::{ArcTokenRegistry, handy::NoopTokenRegistry},
};
use qrecovery::mphs::ArcMultiBufMap;
use qtransport::{keys::ArcKeys, packet::channel, router::QuicRouter, space::InitialSpace};
use tokio::sync::oneshot;

use crate::{Accepted, ArcLocalCids, ArcReliableFrames, ArcRemoteCids, CidRegistry, Connected, Error, Paths, TlsContext, client_growing};

/// A QUIC endpoint with optional local credentials.
/// Anonymous endpoints can connect; listening requires an identity.
pub struct QuicEndpoint {
    identity: Option<Arc<Endpoint>>,
    /// Protocols offered by clients and accepted by servers, in preference order.
    alpn: Vec<Vec<u8>>,
    client_parameters: ClientParameters,
    server_parameters: ServerParameters,
    defer_idle_timeout: Duration,
    keylog: bool,
}

impl From<Endpoint> for QuicEndpoint {
    fn from(identity: Endpoint) -> Self {
        Self::from(Arc::new(identity))
    }
}

impl From<Option<Endpoint>> for QuicEndpoint {
    fn from(identity: Option<Endpoint>) -> Self {
        Self::from(identity.map(Arc::new))
    }
}

impl From<Arc<Endpoint>> for QuicEndpoint {
    fn from(identity: Arc<Endpoint>) -> Self {
        Self::from(identity)
    }
}

impl From<Option<Arc<Endpoint>>> for QuicEndpoint {
    fn from(identity: Option<Arc<Endpoint>>) -> Self {
        Self::from(identity)
    }
}

impl From<Anonymous> for QuicEndpoint {
    fn from(_: Anonymous) -> Self {
        Self::from(None)
    }
}

impl QuicEndpoint {
    pub fn from(identity: impl Into<Option<Arc<Endpoint>>>) -> Self {
        Self {
            identity: identity.into(),
            alpn: vec![b"h3".to_vec()],
            client_parameters: ClientParameters::default(),
            server_parameters: ServerParameters::default(),
            defer_idle_timeout: Duration::from_secs(60),
            keylog: false,
        }
    }

    pub fn anonymous() -> Self {
        Self::from(None)
    }

    /// The configured local name, or `None` for an anonymous endpoint.
    pub fn name(&self) -> Option<&str> {
        self.identity.as_deref().map(Endpoint::name)
    }

    /// Share the configured endpoint without copying its credentials.
    pub fn endpoint(&self) -> Option<Arc<Endpoint>> {
        self.identity.clone()
    }

    /// Sets ALPN protocols in preference order for subsequent connect and listen calls.
    pub fn set_alpn(&mut self, alpn: Vec<Vec<u8>>) {
        self.alpn = alpn;
    }

    /// Sets how long each path sends keep-alive PINGs after payload activity.
    /// Applies to subsequent connect and listen calls. Defaults to 60 seconds.
    /// Use `Duration::ZERO` to disable keep-alive without changing the idle timeout.
    pub fn keep_alive(&mut self, duration: Duration) {
        self.defer_idle_timeout = duration;
    }

    /// Enable NSS key logging to SSLKEYLOGFILE for subsequent connect and listen calls.
    /// Disabled by default; the environment variable alone does not enable logging.
    pub fn set_keylog(&mut self, enabled: bool) {
        self.keylog = enabled;
    }

    pub fn set_parameters(
        &mut self,
        role: Role,
        id: ParameterId,
        value: impl Into<ParameterValue>,
    ) -> Result<(), qbase::param::error::Error> {
        match role {
            Role::Client => self.client_parameters.set(id, value),
            Role::Server => self.server_parameters.set(id, value),
        }
    }

    /// Atomically publish or replace this server name for future connections.
    /// Anonymous endpoints log a warning and return without listening.
    /// The callback receives only successfully handshaken connections.
    pub fn listen(&self, scopes: impl Into<Scopes>, accept_cb: impl Fn(Accepted) + Send + Sync + 'static) -> Result<(), Error> {
        let Some(identity) = self.identity.as_ref() else {
            tracing::warn!("anonymous QUIC endpoint cannot listen");
            return Ok(());
        };
        // Validate credentials before initializing the global incoming registry.
        let tls_server = self.tls_server(identity)?;
        ServerRegistry::global().insert(
            identity.name().to_owned(),
            Server {
                endpoint: identity.clone(),
                tls_server,
                server_parameters: self.server_parameters.clone(),
                defer_idle_timeout: self.defer_idle_timeout,
                scopes: scopes.into(),
                accept_cb: Arc::new(accept_cb),
            },
        );
        Ok(())
    }

    fn tls_server(&self, identity: &Endpoint) -> Result<qtls::TlsServer, Error> {
        let authority = Self::authority(identity)?;
        let mut server = qtls::TlsServer::new(qtls::ServerTlsConfig {
            provider: Arc::new(qtls::default_provider()),
            alpn: self.alpn.clone(),
            authority,
            resumption: qtls::ServerResumptionConfig::Disabled,
            limits: Default::default(),
        })
        .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        server.set_keylog(self.keylog);
        Ok(server)
    }

    /// Resolve the peer in the background and pair discovered peers with the current ArcAddrBook endpoints.
    /// Uses the process-wide [`crate::NameServices`].
    /// Targets ending in `.dhttp.net` must staple OCSP. Any supplied response is verified.
    /// The client lifecycle owns discovery and stops it when the connection closes.
    /// Dropping this future before delivery closes the pending connection and discovery.
    pub async fn connect(&self, server_name: String) -> Result<Connected, Error> {
        let (host, suffix) = server_name.split_by_colon();
        if suffix.is_some_and(|port| port > u64::from(u16::MAX)) && !host.is_dhttp_name() {
            return Err(QuicError::with_default_fty(ErrorKind::Internal, format!("invalid server name: {server_name}")).into());
        }
        let tls_name = host
            .to_owned()
            .try_into()
            .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, format!("invalid server name: {error}")))?;
        let mut tls_client = qtls::TlsClient::new(qtls::ClientTlsConfig {
            provider: Arc::new(qtls::default_provider()),
            alpn: self.alpn.clone(),
            authority: self.identity.as_deref().map(Self::authority).transpose()?,
            resumption: qtls::ClientResumptionConfig::Disabled,
            limits: Default::default(),
        })
        .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        tls_client.set_keylog(self.keylog);
        if host.trim_end_matches('.').to_ascii_lowercase().ends_with(".dhttp.net") {
            tls_client.ocsp_must_staple();
        }
        let origin_dcid = ConnectionId::random_gen(8);
        let initial_keys = tls_client
            .initial_keys(qtls::QuicVersion::V1, origin_dcid.as_ref())
            .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        let reliable_frames = ArcReliableFrames::with_capacity(0);
        let (inbox, rcvd_pkt) = channel::new();
        let router_registry = QuicRouter::global().registry_on_issuing_scid(inbox, reliable_frames.clone());
        let initial_scid = router_registry.gen_unique_cid();
        let mut client_params = self.client_parameters.clone();
        client_params
            .set(ParameterId::InitialSourceConnectionId, initial_scid)
            .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        let tls_context = TlsContext::client(&tls_client, tls_name, &client_params)?;
        let local_cids = ArcLocalCids::new(Role::Client, origin_dcid, initial_scid, router_registry);
        let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
        let mpbuf_states = ArcMultiBufMap::new();
        let initial_space =
            Arc::new(InitialSpace::new(initial_scid, ArcKeys::new(Arc::new(initial_keys)), None, facts.clone(), mpbuf_states.clone()));
        let paths = Paths::new(
            initial_space.clone(),
            facts,
            mpbuf_states,
            CidRegistry::new(local_cids, ArcRemoteCids::client(origin_dcid, reliable_frames.clone())),
            reliable_frames,
        );
        paths.idle_timer().set_local_timeout(client_params.get(ParameterId::MaxIdleTimeout), self.defer_idle_timeout);
        let token = ArcTokenRegistry::with_sink(host.to_owned(), Arc::new(NoopTokenRegistry));
        let (deliver, connected) = oneshot::channel();
        let (claim, claimed) = oneshot::channel::<()>();
        let pending_paths = paths.clone();

        let tick = crate::recv::tick(paths.clone());
        let growing = client_growing(initial_space, server_name, client_params, paths, rcvd_pkt, tls_context, token, move |result| {
            if let Err(Ok((_, _, connection))) = deliver.send(result) {
                connection.close(0u32.into(), "connection request cancelled");
            }
        });
        tokio::spawn(async move {
            let driving = async { tokio::join!(growing, tick).0 };
            tokio::pin!(driving);
            tokio::select! {
                reason = &mut driving => reason,
                result = claimed => {
                    if result.is_err() {
                        pending_paths.terminator.close(
                            crate::CloseReason::App(AppError::new(
                                0u32.into(),
                                "connection request cancelled",
                            )),
                            pending_paths.closing_pto(),
                        );
                    }
                    // Keep driving Closing/Draining, or the successfully claimed connection.
                    driving.await
                }
            }
        });

        let result = connected.await.map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        // There is no await between receiving the connection and transferring ownership.
        let _ = claim.send(());
        result
    }

    fn authority(identity: &Endpoint) -> Result<qtls::LocalAuthority, Error> {
        qtls::LocalAuthority::from_signing_key(
            Arc::from(identity.name()),
            identity.cert_chain().to_vec(),
            identity.signing_key().clone(),
            identity.ocsp().to_vec(),
        )
        .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()).into())
    }
}

pub type AcceptCallback = dyn Fn(Accepted) + Send + Sync;

pub struct Server {
    pub(crate) endpoint: Arc<Endpoint>,
    pub tls_server: qtls::TlsServer,
    pub server_parameters: ServerParameters,
    pub defer_idle_timeout: Duration,
    pub scopes: Scopes,
    pub accept_cb: Arc<AcceptCallback>,
}

impl Server {
    pub fn spawn_connection_with(
        &self,
        version: qtls::QuicVersion,
        hello: qtls::incoming::ClientHello,
        scid: ConnectionId,
        odcid: ConnectionId,
    ) -> Result<(TlsContext, Arc<ClientParameters>, Arc<ServerParameters>), Error> {
        let mut server_parameters = self.server_parameters.clone();
        server_parameters
            .set(ParameterId::InitialSourceConnectionId, scid)
            .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        server_parameters
            .set(ParameterId::OriginalDestinationConnectionId, odcid)
            .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        let server_parameters = Arc::new(server_parameters);
        let mut encoded_server_parameters = BytesMut::new();
        encoded_server_parameters.put_parameters(&server_parameters);
        let (tls, client_parameters) = TlsContext::server(&self.tls_server, version, encoded_server_parameters.freeze(), hello)?;
        Ok((tls, client_parameters, server_parameters))
    }
}

/// The process-wide SNI registry. Each lookup returns one immutable server snapshot.
pub struct ServerRegistry(RwLock<HashMap<String, Arc<Server>>>);

impl ServerRegistry {
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<ServerRegistry> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            QuicRouter::global().on_incoming(|packet, pathway, link| {
                let odcid = *packet.dcid();
                let client_scid = *packet.scid();
                let (inbox, rcvd_pkt) = channel::new();
                let router = QuicRouter::global();
                let reliable_frames = ArcReliableFrames::with_capacity(0);
                let router_registry = match router.try_insert(odcid.into(), inbox.clone(), reliable_frames.clone()) {
                    Ok(registry) => registry,
                    Err(existing) => {
                        existing.try_send_initial(packet, pathway, link);
                        return;
                    }
                };
                let initial_scid = router_registry.gen_unique_cid();
                let local_cids = ArcLocalCids::new(Role::Server, odcid, initial_scid, router_registry);
                let Some(initial_keys) = ServerRegistry::global().initial_keys(odcid) else {
                    return;
                };
                let facts = Arc::new(HandshakeFacts::with_role(Role::Server));
                let mpbuf_states = ArcMultiBufMap::new();
                let initial_space = Arc::new(InitialSpace::new(
                    initial_scid,
                    ArcKeys::new(Arc::new(initial_keys)),
                    None,
                    facts.clone(),
                    mpbuf_states.clone(),
                ));
                let paths = Paths::new(
                    initial_space.clone(),
                    facts,
                    mpbuf_states,
                    CidRegistry::new(local_cids, ArcRemoteCids::server(client_scid, reliable_frames.clone())),
                    reliable_frames,
                );
                // Other receivers may already have filled the published inbox.
                // Drive the connection even if this particular Initial is dropped.
                inbox.try_send_initial(packet, pathway, link);

                let tick = crate::recv::tick(paths.clone());
                let growing =
                    crate::server_growing(initial_space, rcvd_pkt, paths, ArcTokenRegistry::with_provider(Arc::new(NoopTokenRegistry)));
                tokio::spawn(async move { tokio::join!(growing, tick).0 });
            });
            Self(RwLock::new(HashMap::new()))
        })
    }

    fn initial_keys(&self, odcid: ConnectionId) -> Option<qtls::BidirectionalKeys> {
        let server = self.0.read().unwrap().values().next()?.clone();
        server.tls_server.initial_keys(qtls::QuicVersion::V1, odcid.as_ref()).ok()
    }

    fn insert(&self, server_name: String, server: Server) -> Option<Arc<Server>> {
        self.0.write().unwrap().insert(server_name, Arc::new(server))
    }

    pub fn remove(&self, server_name: &str) -> Option<Arc<Server>> {
        self.0.write().unwrap().remove(server_name)
    }

    /// Without a server name, select a listener only if it is the sole entry.
    pub fn get(&self, server_name: Option<&str>) -> Option<Arc<Server>> {
        let servers = self.0.read().unwrap();
        match server_name {
            Some(name) => servers.get(name).cloned(),
            None if servers.len() == 1 => servers.values().next().cloned(),
            None => None,
        }
    }
}
