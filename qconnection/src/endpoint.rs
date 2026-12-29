use std::{
    borrow::Borrow,
    collections::HashMap,
    io,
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

pub type AcceptCallback = dyn Fn(Accepted) + Send + Sync;

struct QuicEndpoint {
    identity: Option<Arc<Endpoint>>,
    /// Protocols offered by clients and accepted by servers, in preference order.
    alpn: Vec<Vec<u8>>,
    client_parameters: ClientParameters,
    server_parameters: ServerParameters,
    defer_idle_timeout: Duration,
    keylog: bool,
    listener: Option<(Scopes, qtls::TlsServer, Arc<AcceptCallback>)>,
}

/// A shared QUIC endpoint. The first registration for a DNS name supplies its
/// credentials until [`Self::dismiss`]. Anonymous callers share one client endpoint.
#[derive(Clone)]
pub struct ArcQuicEndpoint(Arc<RwLock<QuicEndpoint>>);

impl From<Endpoint> for ArcQuicEndpoint {
    fn from(identity: Endpoint) -> Self {
        Self::from(Some(identity))
    }
}

impl From<Option<Endpoint>> for ArcQuicEndpoint {
    fn from(identity: Option<Endpoint>) -> Self {
        QuicEndpointRegistry::global().get_or_insert(identity)
    }
}

impl From<Arc<Endpoint>> for ArcQuicEndpoint {
    fn from(identity: Arc<Endpoint>) -> Self {
        Self::from(Some(identity))
    }
}

impl From<Option<Arc<Endpoint>>> for ArcQuicEndpoint {
    fn from(identity: Option<Arc<Endpoint>>) -> Self {
        QuicEndpointRegistry::global().get_or_insert(identity)
    }
}

impl From<Anonymous> for ArcQuicEndpoint {
    fn from(_: Anonymous) -> Self {
        Self::anonymous()
    }
}

impl ArcQuicEndpoint {
    fn new(identity: Option<Arc<Endpoint>>) -> Self {
        Self(Arc::new(RwLock::new(QuicEndpoint {
            identity,
            alpn: vec![b"h3".to_vec()],
            client_parameters: ClientParameters::default(),
            server_parameters: ServerParameters::default(),
            defer_idle_timeout: Duration::from_secs(60),
            keylog: false,
            listener: None,
        })))
    }

    /// Get or create the shared anonymous client. It cannot listen.
    pub fn anonymous() -> Self {
        QuicEndpointRegistry::global().get_or_insert(None::<Arc<Endpoint>>)
    }

    /// Unregister this endpoint and stop listening. Existing connections keep their settings.
    /// A stale clone cannot remove a later registration of the same name.
    pub fn dismiss(self) {
        let key = self.endpoint().map(|identity| identity.name().to_ascii_lowercase());
        let listener = {
            let mut endpoints = QuicEndpointRegistry::global().0.write().unwrap();
            if !endpoints.get(&key).is_some_and(|current| Arc::ptr_eq(&current.0, &self.0)) {
                return;
            }
            endpoints.remove(&key);
            self.0.write().unwrap().listener.take()
        };
        // Captured values may run application code on drop.
        drop(listener);
    }

    /// The registered local name, or `None` for an anonymous endpoint.
    pub fn name(&self) -> Option<String> {
        self.0.read().unwrap().identity.as_ref().map(|identity| identity.name().to_owned())
    }

    /// Share the configured endpoint without copying its credentials.
    pub fn endpoint(&self) -> Option<Arc<Endpoint>> {
        self.0.read().unwrap().identity.clone()
    }

    /// The current listener's scopes, or `None` when not listening.
    pub fn scopes(&self) -> Option<Scopes> {
        self.0.read().unwrap().listener.as_ref().map(|(scopes, _, _)| *scopes)
    }

    /// Update protocol preferences for new connections in both directions.
    pub fn set_alpn(&self, alpn: Vec<Vec<u8>>) -> Result<(), qtls::TlsConfigError> {
        let mut endpoint = self.0.write().unwrap();
        if let Some((_, server, _)) = &mut endpoint.listener {
            server.set_alpn(alpn.clone())?;
        } else {
            qtls::validate_alpn(&alpn)?;
        }
        endpoint.alpn = alpn;
        Ok(())
    }

    /// Sets how long each path sends keep-alive PINGs after payload activity.
    /// Defaults to 60 seconds. Use `Duration::ZERO` to disable keep-alive for new connections.
    pub fn keep_alive(&self, duration: Duration) {
        self.0.write().unwrap().defer_idle_timeout = duration;
    }

    /// Enable NSS key logging to SSLKEYLOGFILE for new connections in both directions.
    /// Disabled by default. The environment variable alone does not enable logging.
    pub fn set_keylog(&self, enabled: bool) {
        let mut endpoint = self.0.write().unwrap();
        endpoint.keylog = enabled;
        if let Some((_, server, _)) = &mut endpoint.listener {
            server.set_keylog(enabled);
        }
    }

    pub fn set_parameters(&self, role: Role, id: ParameterId, value: impl Into<ParameterValue>) -> Result<(), qbase::param::error::Error> {
        let value = value.into();
        let mut endpoint = self.0.write().unwrap();
        match role {
            Role::Client => endpoint.client_parameters.set(id, value),
            Role::Server => endpoint.server_parameters.set(id, value),
        }
    }

    /// Start or replace the listener. Only successful handshakes reach the callback.
    /// Anonymous endpoints return [`io::ErrorKind::Unsupported`].
    pub fn listen(&self, scopes: impl Into<Scopes>, accept_cb: impl Fn(Accepted) + Send + Sync + 'static) -> io::Result<()> {
        let Some(identity) = self.endpoint() else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "anonymous QUIC endpoint cannot listen"));
        };
        let authority = Self::authority(&identity).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let key = Some(identity.name().to_ascii_lowercase());
        let scopes = scopes.into();
        let previous = {
            let endpoints = QuicEndpointRegistry::global().0.read().unwrap();
            if !endpoints.get(&key).is_some_and(|current| Arc::ptr_eq(&current.0, &self.0)) {
                return Err(io::Error::new(io::ErrorKind::NotFound, "endpoint was dismissed"));
            }
            let mut endpoint = self.0.write().unwrap();
            let mut server = qtls::TlsServer::new(qtls::ServerTlsConfig {
                provider: Arc::new(qtls::default_provider()),
                alpn: endpoint.alpn.clone(),
                authority,
                resumption: qtls::ServerResumptionConfig::Disabled,
                limits: Default::default(),
            })
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            server.set_keylog(endpoint.keylog);
            endpoint.listener.replace((scopes, server, Arc::new(accept_cb)))
        };
        drop(previous);
        Ok(())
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
        let (identity, alpn, keylog, mut client_params, defer_idle_timeout) = {
            let endpoint = self.0.read().unwrap();
            (
                endpoint.identity.clone(),
                endpoint.alpn.clone(),
                endpoint.keylog,
                endpoint.client_parameters.clone(),
                endpoint.defer_idle_timeout,
            )
        };
        let mut tls_client = qtls::TlsClient::new(qtls::ClientTlsConfig {
            provider: Arc::new(qtls::default_provider()),
            alpn,
            authority: identity
                .as_deref()
                .map(Self::authority)
                .transpose()
                .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?,
            resumption: qtls::ClientResumptionConfig::Disabled,
            limits: Default::default(),
        })
        .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        tls_client.set_keylog(keylog);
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
        paths.idle_timer().set_local_timeout(client_params.get(ParameterId::MaxIdleTimeout), defer_idle_timeout);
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

    fn authority(identity: &Endpoint) -> Result<qtls::LocalAuthority, qtls::InvalidLocalAuthority> {
        qtls::LocalAuthority::from_signing_key(
            Arc::from(identity.name()),
            identity.cert_chain().to_vec(),
            identity.signing_key().clone(),
            identity.ocsp().to_vec(),
        )
    }

    pub fn on_connected_with(
        &self,
        version: qtls::QuicVersion,
        hello: qtls::incoming::ClientHello,
        scid: ConnectionId,
        odcid: ConnectionId,
    ) -> Result<Incoming, Error> {
        let ((scopes, tls_server, accept_cb), mut server_parameters, defer_idle_timeout) = {
            let endpoint = self.0.read().unwrap();
            let listener = endpoint
                .listener
                .clone()
                .ok_or_else(|| QuicError::with_default_fty(ErrorKind::ConnectionRefused, "endpoint is no longer listening"))?;
            (listener, endpoint.server_parameters.clone(), endpoint.defer_idle_timeout)
        };
        server_parameters
            .set(ParameterId::InitialSourceConnectionId, scid)
            .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        server_parameters
            .set(ParameterId::OriginalDestinationConnectionId, odcid)
            .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
        let server_parameters = Arc::new(server_parameters);
        let mut encoded_server_parameters = BytesMut::new();
        encoded_server_parameters.put_parameters(&server_parameters);
        let (tls, client_parameters) = TlsContext::server(&tls_server, version, encoded_server_parameters.freeze(), hello)?;
        Ok(Incoming { tls, client_parameters, server_parameters, defer_idle_timeout, scopes, accept_cb })
    }
}

/// Connection-specific state captured when a listener accepts a ClientHello.
pub struct Incoming {
    pub tls: TlsContext,
    pub client_parameters: Arc<ClientParameters>,
    pub server_parameters: Arc<ServerParameters>,
    pub defer_idle_timeout: Duration,
    pub scopes: Scopes,
    pub accept_cb: Arc<AcceptCallback>,
}

/// Process-wide endpoints keyed by lowercase DNS name, with `None` for the anonymous client.
pub struct QuicEndpointRegistry(RwLock<HashMap<Option<String>, ArcQuicEndpoint>>);

impl QuicEndpointRegistry {
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<QuicEndpointRegistry> = OnceLock::new();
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
                let Some(initial_keys) = QuicEndpointRegistry::global().initial_keys(odcid) else {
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
        self.0.read().unwrap().values().find_map(|endpoint| {
            let endpoint = endpoint.0.read().unwrap();
            let (_, server, _) = endpoint.listener.as_ref()?;
            server.initial_keys(qtls::QuicVersion::V1, odcid.as_ref()).ok()
        })
    }

    fn get_or_insert(&self, identity: Option<impl Borrow<Endpoint> + Into<Arc<Endpoint>>>) -> ArcQuicEndpoint {
        let key = identity.as_ref().map(|identity| identity.borrow().name().to_ascii_lowercase());
        if let Some(endpoint) = self.0.read().unwrap().get(&key) {
            return endpoint.clone();
        }
        let mut endpoints = self.0.write().unwrap();
        endpoints.entry(key).or_insert_with(|| ArcQuicEndpoint::new(identity.map(Into::into))).clone()
    }

    /// Find a registered endpoint, including the anonymous client for `None`.
    pub fn get(&self, name: Option<&str>) -> Option<ArcQuicEndpoint> {
        self.0.read().unwrap().get(&name.map(str::to_ascii_lowercase)).cloned()
    }

    /// Select by SNI. Without SNI, only a single active listener can be selected.
    pub fn listener(&self, server_name: Option<&str>) -> Option<ArcQuicEndpoint> {
        if server_name.is_some() {
            return self.get(server_name).filter(|endpoint| endpoint.scopes().is_some());
        }
        let endpoints = self.0.read().unwrap();
        let mut listeners = endpoints.values().filter(|endpoint| endpoint.scopes().is_some());
        let endpoint = listeners.next()?;
        listeners.next().is_none().then(|| endpoint.clone())
    }
}
