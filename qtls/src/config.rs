use std::sync::Arc;

use bytes::Bytes;
use rustls::{ClientConfig, ServerConfig, pki_types::ServerName};

use crate::{
    BidirectionalKeys, ClientResumptionConfig, LocalAuthority, QuicVersion, RootCerts, ServerResumptionConfig, TlsConfigError, TlsError,
    TlsHandshake,
    handshake::{PeerState, Role},
    root::RootCertsSnapshot,
};

pub struct ClientTlsConfig {
    pub provider: Arc<rustls::crypto::CryptoProvider>,
    pub alpn: Vec<Vec<u8>>,
    pub authority: Option<LocalAuthority>,
    pub resumption: ClientResumptionConfig,
    pub limits: TlsLimits,
}

pub struct ServerTlsConfig {
    pub provider: Arc<rustls::crypto::CryptoProvider>,
    pub alpn: Vec<Vec<u8>>,
    pub authority: LocalAuthority,
    pub resumption: ServerResumptionConfig,
    pub limits: TlsLimits,
}

#[derive(Clone, Copy, Debug)]
pub struct TlsLimits {
    pub max_handshake_bytes: usize,
    pub max_flight_bytes: usize,
    pub max_certificate_chain_bytes: usize,
    pub max_certificates: usize,
    pub max_ocsp_bytes: usize,
    pub max_session_bytes: usize,
}

#[cfg(target_os = "espidf")]
const DEFAULT_TLS_LIMITS: TlsLimits = TlsLimits {
    max_handshake_bytes: 16 * 1024,
    max_flight_bytes: 16 * 1024,
    max_certificate_chain_bytes: 12 * 1024,
    max_certificates: 4,
    max_ocsp_bytes: 4 * 1024,
    max_session_bytes: 4 * 1024,
};
#[cfg(not(target_os = "espidf"))]
const DEFAULT_TLS_LIMITS: TlsLimits = TlsLimits {
    max_handshake_bytes: 256 * 1024,
    max_flight_bytes: 256 * 1024,
    max_certificate_chain_bytes: 256 * 1024,
    max_certificates: 16,
    max_ocsp_bytes: 64 * 1024,
    max_session_bytes: 64 * 1024,
};

impl Default for TlsLimits {
    fn default() -> Self {
        DEFAULT_TLS_LIMITS
    }
}

pub struct ClientStart {
    pub server_name: ServerName<'static>,
    pub quic_version: QuicVersion,
    pub local_transport_parameters: Bytes,
}

pub struct TlsClient {
    provider: Arc<rustls::crypto::CryptoProvider>,
    roots: RootCertsSnapshot,
    alpn: Arc<[Vec<u8>]>,
    authority: Option<LocalAuthority>,
    resumption: ClientResumptionConfig,
    limits: TlsLimits,
    keylog: bool,
    ocsp_must_staple: bool,
}

#[derive(Clone)]
pub struct TlsServer {
    provider: Arc<rustls::crypto::CryptoProvider>,
    roots: RootCertsSnapshot,
    alpn: Arc<[Vec<u8>]>,
    authority: LocalAuthority,
    resumption: ServerResumptionConfig,
    limits: TlsLimits,
    keylog: bool,
}

impl TlsClient {
    pub fn new(config: ClientTlsConfig) -> Result<Self, TlsConfigError> {
        validate_config(&config.provider, &config.alpn, config.limits)?;
        #[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
        if matches!(&config.resumption, ClientResumptionConfig::Enabled { .. }) {
            return Err(TlsConfigError::Invalid("external resumption storage requires the ring or aws-lc-rs feature".into()));
        }
        Ok(Self {
            provider: config.provider,
            roots: RootCerts::get()?,
            alpn: config.alpn.into(),
            authority: config.authority,
            resumption: config.resumption,
            limits: config.limits,
            keylog: false,
            ocsp_must_staple: false,
        })
    }

    /// Enable NSS key logging to the file named by SSLKEYLOGFILE for new handshakes.
    pub fn set_keylog(&mut self, enabled: bool) {
        self.keylog = enabled;
    }

    /// Require a stapled server OCSP response on subsequent handshakes.
    /// This forces full handshakes even if session storage is configured.
    pub fn ocsp_must_staple(&mut self) {
        self.ocsp_must_staple = true;
    }

    pub fn initial_keys(&self, quic_version: QuicVersion, dcid: &[u8]) -> Result<BidirectionalKeys, crate::CryptoError> {
        initial_keys(&self.provider, rustls::Side::Client, quic_version, dcid)
    }

    pub fn max_flight_bytes(&self) -> usize {
        self.limits.max_flight_bytes
    }

    pub fn start(&self, input: ClientStart) -> Result<TlsHandshake, TlsError> {
        let peer = PeerState::new();
        let verifier = Arc::new(crate::handshake::ServerVerifier::new(
            self.roots.clone(),
            self.provider.clone(),
            peer.clone(),
            self.limits,
            self.ocsp_must_staple,
        )?);
        let client_cert = Arc::new(crate::handshake::OptionalClientCert::new(self.authority.clone(), peer.clone(), self.limits));

        let mut config = ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| TlsConfigError::Invalid(error.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_client_cert_resolver(client_cert.clone());
        config.alpn_protocols = self.alpn.to_vec();
        if self.keylog {
            config.key_log = Arc::new(rustls::KeyLogFile::new());
        }
        config.enable_early_data = false;
        // A resumed handshake would skip the server certificate and its staple.
        config.resumption = match &self.resumption {
            ClientResumptionConfig::Enabled { namespace, store, seal_keys } if !self.ocsp_must_staple => {
                rustls::client::Resumption::store(Arc::new(crate::resumption::ClientStoreAdapter::new(
                    namespace.clone(),
                    input.quic_version,
                    self.provider.clone(),
                    store.clone(),
                    seal_keys.clone(),
                    verifier,
                    client_cert,
                    peer.clone(),
                    self.limits,
                )))
            }
            _ => rustls::client::Resumption::disabled(),
        };
        require_fips(config.fips())?;

        let connection = rustls::quic::ClientConnection::new(
            Arc::new(config),
            input.quic_version.into(),
            input.server_name,
            input.local_transport_parameters.to_vec(),
        )
        .map_err(crate::handshake::map_rustls_error)?;

        TlsHandshake::new(rustls::quic::Connection::Client(connection), Role::Client, peer, self.limits)
    }
}

impl TlsServer {
    /// Replace the protocol preferences for subsequent handshakes.
    pub fn set_alpn(&mut self, alpn: Vec<Vec<u8>>) -> Result<(), TlsConfigError> {
        validate_alpn(&alpn)?;
        self.alpn = alpn.into();
        Ok(())
    }

    pub fn new(config: ServerTlsConfig) -> Result<Self, TlsConfigError> {
        validate_config(&config.provider, &config.alpn, config.limits)?;
        #[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
        if matches!(&config.resumption, ServerResumptionConfig::Stateful { .. }) {
            return Err(TlsConfigError::Invalid("stateful resumption requires the ring or aws-lc-rs feature".into()));
        }
        Ok(Self {
            provider: config.provider,
            roots: RootCerts::get()?,
            alpn: config.alpn.into(),
            authority: config.authority,
            resumption: config.resumption,
            limits: config.limits,
            keylog: false,
        })
    }

    /// Enable NSS key logging to the file named by SSLKEYLOGFILE for new handshakes.
    pub fn set_keylog(&mut self, enabled: bool) {
        self.keylog = enabled;
    }

    pub fn initial_keys(&self, quic_version: QuicVersion, dcid: &[u8]) -> Result<BidirectionalKeys, crate::CryptoError> {
        initial_keys(&self.provider, rustls::Side::Server, quic_version, dcid)
    }

    pub fn max_flight_bytes(&self) -> usize {
        self.limits.max_flight_bytes
    }

    pub fn start(&self, quic_version: QuicVersion, local_transport_parameters: Bytes) -> Result<TlsHandshake, TlsError> {
        let peer = PeerState::new();
        let server_cert = Arc::new(crate::handshake::FixedServerCert::new(self.authority.clone(), peer.clone(), self.limits));

        let builder = ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| TlsConfigError::Invalid(error.to_string()))?;
        let verify_client =
            Arc::new(crate::handshake::ClientVerifier::new(self.roots.clone(), self.provider.clone(), peer.clone(), self.limits)?);
        let mut config = builder.with_client_cert_verifier(verify_client).with_cert_resolver(server_cert);
        // Use the ESP provider's accelerated suite when the peer offers it after AES-256.
        #[cfg(target_os = "espidf")]
        {
            config.ignore_client_order = true;
        }
        config.alpn_protocols = self.alpn.to_vec();
        if self.keylog {
            config.key_log = Arc::new(rustls::KeyLogFile::new());
        }
        config.max_early_data_size = 0;
        configure_server_resumption(&mut config, &self.resumption, quic_version, peer.clone(), self.limits);
        require_fips(config.fips())?;

        let connection = rustls::quic::ServerConnection::new(Arc::new(config), quic_version.into(), local_transport_parameters.to_vec())
            .map_err(crate::handshake::map_rustls_error)?;

        TlsHandshake::new(rustls::quic::Connection::Server(connection), Role::Server, peer, self.limits)
    }
}

/// Validate the protocol identifiers before publishing a new configuration.
pub fn validate_alpn(alpn: &[Vec<u8>]) -> Result<(), TlsConfigError> {
    if alpn.iter().any(|protocol| protocol.is_empty() || protocol.len() > u8::MAX as usize) {
        return Err(TlsConfigError::Invalid("each ALPN protocol must contain 1..=255 bytes".into()));
    }
    Ok(())
}

fn validate_config(provider: &rustls::crypto::CryptoProvider, alpn: &[Vec<u8>], limits: TlsLimits) -> Result<(), TlsConfigError> {
    if quic_suite(provider).is_none() {
        return Err(TlsConfigError::MissingQuicSuite);
    }
    if provider.kx_groups.is_empty() {
        return Err(TlsConfigError::Invalid("the crypto provider has no key exchange group".into()));
    }
    if provider.signature_verification_algorithms.supported_schemes().is_empty() {
        return Err(TlsConfigError::Invalid("the crypto provider has no signature verification algorithm".into()));
    }
    validate_alpn(alpn)?;
    if limits.max_handshake_bytes == 0
        || limits.max_flight_bytes == 0
        || limits.max_certificate_chain_bytes == 0
        || limits.max_certificates == 0
        || limits.max_ocsp_bytes == 0
        || limits.max_session_bytes == 0
    {
        return Err(TlsConfigError::Invalid("TLS limits must be non-zero".into()));
    }
    #[cfg(feature = "fips")]
    if !provider.fips() {
        return Err(TlsConfigError::FipsRequired);
    }
    Ok(())
}

fn configure_server_resumption(
    config: &mut ServerConfig,
    resumption: &ServerResumptionConfig,
    version: QuicVersion,
    peer: PeerState,
    limits: TlsLimits,
) {
    match resumption {
        ServerResumptionConfig::Disabled => {
            config.send_tls13_tickets = 0;
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        }
        ServerResumptionConfig::Stateful { namespace, store, seal_keys } => {
            config.session_storage = Arc::new(crate::resumption::ServerStoreAdapter::new(
                namespace.clone(),
                version,
                store.clone(),
                seal_keys.clone(),
                peer,
                limits,
            ));
        }
        ServerResumptionConfig::Stateless { ticket_keys } => {
            config.ticketer = Arc::new(crate::resumption::StatelessTicketAdapter::new(ticket_keys.ticketer.clone(), peer, limits));
        }
    }
}

fn require_fips(config_is_fips: bool) -> Result<(), TlsConfigError> {
    #[cfg(feature = "fips")]
    if !config_is_fips {
        return Err(TlsConfigError::FipsRequired);
    }
    let _ = config_is_fips;
    Ok(())
}

fn initial_keys(
    provider: &rustls::crypto::CryptoProvider,
    side: rustls::Side,
    version: QuicVersion,
    dcid: &[u8],
) -> Result<BidirectionalKeys, crate::CryptoError> {
    let suite = quic_suite(provider).ok_or(crate::CryptoError::OperationFailed)?;
    Ok(suite.keys(dcid, side, version.into()).into())
}

fn quic_suite(provider: &rustls::crypto::CryptoProvider) -> Option<rustls::quic::Suite> {
    provider.cipher_suites.iter().find_map(|suite| match (suite.suite(), suite.tls13()) {
        (rustls::CipherSuite::TLS13_AES_128_GCM_SHA256, Some(suite)) => suite.quic_suite(),
        _ => None,
    })
}
