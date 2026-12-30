// System name resolution and signed, interface-local DHTTP discovery.

use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock, RwLock},
};

use ddns::{
    AddrByIp, AddrResult, DhttpNameExt, E, Endpoint, EndpointAddr, Family, HostId, Resolve, Signer, SystemDns,
    io::{Class, RData, ResourceRecord},
};
use dmns::{MulticastNameExt, MulticastNameService};
use futures::{FutureExt, Stream, StreamExt, future::FusedFuture, stream};
use qbase::net::AddrFamily;
use qprotocol::ArcAddrBook;

use crate::{QuicEndpointRegistry, Scope};

/// Process-wide resolvers shared by all QUIC endpoints.
pub struct NameServices {
    system: SystemDns,
    mdns: MulticastNameService,
    cache: RwLock<HashMap<String, Vec<EndpointAddr>>>,
}

impl NameServices {
    /// Initialize once on the long-lived Tokio runtime, after configuring TLS roots.
    /// A failed initialization can be retried.
    pub fn global() -> io::Result<&'static Self> {
        static GLOBAL: OnceLock<NameServices> = OnceLock::new();
        static INIT: Mutex<()> = Mutex::new(());
        if let Some(services) = GLOBAL.get() {
            return Ok(services);
        }
        // Serialize fallible socket creation without caching an initialization error.
        let _guard = INIT.lock().unwrap();
        if let Some(services) = GLOBAL.get() {
            return Ok(services);
        }
        let roots = qtls::RootCerts::certificates().map_err(io::Error::other)?;
        let provider = Arc::new(qtls::default_provider());
        let schemes = provider.signature_verification_algorithms.supported_schemes();
        let mdns = MulticastNameService::with(move |name, index, ip| Self::multicast_record(name, index, ip, &schemes), roots, provider)
            .map_err(io::Error::other)?;
        Ok(GLOBAL.get_or_init(|| Self { system: SystemDns, mdns, cache: RwLock::default() }))
    }

    /// Manage interface memberships with the shared service's join and leave methods.
    pub fn mdns(&self) -> &MulticastNameService {
        &self.mdns
    }

    /// Replace the addresses for an exact lookup name, including its port or sequence.
    /// An empty iterator removes the override. TLS still authenticates the original name.
    pub fn insert(&self, name: impl Into<String>, ep_addrs: impl Iterator<Item = EndpointAddr>) -> Option<Vec<EndpointAddr>> {
        let name = name.into();
        let ep_addrs: Vec<_> = ep_addrs.collect();
        let mut cache = self.cache.write().unwrap();
        if ep_addrs.is_empty() {
            cache.remove(&name)
        } else {
            cache.insert(name, ep_addrs)
        }
    }

    /// Yield one complete map per successful backend, including empty maps.
    /// An exact cache match replaces network discovery for this lookup.
    /// Dropping the stream cancels outstanding waits. Neither backend uses a caller identity.
    pub fn resolve<'a>(
        &'a self,
        servname: &'a str,
        family: Option<Family>,
        _caller: Option<Arc<Endpoint>>,
    ) -> impl Stream<Item = HashMap<HostId, AddrByIp>> + Send + 'a {
        if let Some(addrs) = self.cache.read().unwrap().get(servname) {
            let addresses: Vec<_> = addrs.iter().copied().filter(|addr| family.is_none_or(|f| f == addr.addr().family())).collect();
            let mut hosts = HashMap::new();
            if !addresses.is_empty() {
                let (host, suffix) = servname.split_by_colon();
                let sequence = suffix.filter(|_| host.is_dhttp_name()).unwrap_or_default();
                let result = AddrResult { addresses, expire_at: None };
                hosts.insert(HostId::new(true, sequence), AddrByIp::from([(None, result)]));
            }
            return stream::iter([hosts]).left_stream();
        }
        let system = self.system.resolve(servname, family, None);
        let mdns = async move {
            if !servname.split_by_colon().0.is_dhttp_name() {
                return Err(io::ErrorKind::Unsupported.into());
            }
            let mut hosts = self.mdns.resolve(servname, None, None).await?;
            if let Some(family) = family {
                hosts.retain(|_, bindings| {
                    bindings.retain(|_, result| {
                        result.addresses.retain(|peer| peer.addr().family() == family);
                        !result.addresses.is_empty()
                    });
                    !bindings.is_empty()
                });
            }
            Ok(hosts)
        };
        batches(system, mdns).right_stream()
    }

    fn multicast_record(name: &str, ifindex: u32, from_ip: IpAddr, schemes: &[qtls::SignatureScheme]) -> Option<ResourceRecord> {
        if !name.is_dhttp_name() {
            return None;
        }
        let endpoint = QuicEndpointRegistry::global().listener(Some(name))?;
        if !endpoint.scopes()?.contains(Scope::Internal) {
            return None;
        }
        let addr = EndpointAddr::direct(ArcAddrBook::global().mdns_query(from_ip, ifindex)?);
        if !addr.is_valid() || addr.scope() != Some(Scope::Internal) {
            return None;
        }

        let owner = endpoint.endpoint()?;
        let usage = owner.usage();
        let record = E::new(usage.client_auth && usage.server_auth, owner.sequence(), None, [addr]);
        // Sign the final multicast name and TTL. The sender must preserve both.
        let mut rr = ResourceRecord::new(name.local_name(), Class::IN, 300, RData::E(record));
        let scheme = owner.signing_key().choose_scheme(schemes)?.scheme();
        rr.credential = Some(Signer::new(owner, scheme).sign(&rr).ok()?);
        Some(rr)
    }
}

fn batches(
    system: impl Future<Output = io::Result<HashMap<HostId, AddrByIp>>> + Send,
    mdns: impl Future<Output = io::Result<HashMap<HostId, AddrByIp>>> + Send,
) -> impl Stream<Item = HashMap<HostId, AddrByIp>> + Send {
    let pending = (Box::pin(system.fuse()), Box::pin(mdns.fuse()));
    stream::unfold(pending, |(mut system, mut mdns)| async move {
        loop {
            let (source, reply) = tokio::select! {
                reply = &mut system, if !system.is_terminated() => ("system", reply),
                reply = &mut mdns, if !mdns.is_terminated() => ("mdns", reply),
                else => return None,
            };
            match reply {
                Ok(hosts) => return Some((hosts, (system, mdns))),
                Err(error) if error.kind() == io::ErrorKind::Unsupported => {}
                Err(error) => tracing::debug!(source, %error, "name resolution failed"),
            }
        }
    })
}
