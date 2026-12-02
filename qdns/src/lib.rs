use std::{
    any::Any,
    fmt::{Debug, Display},
    io,
    net::IpAddr,
    sync::{Arc, OnceLock, RwLock},
};

use futures::{
    FutureExt, StreamExt,
    future::{self, BoxFuture},
    stream::{self, BoxStream, FuturesUnordered},
};
pub use qbase::net::{Family, addr::EndpointAddr};
use smallvec::SmallVec;

mod sys;
pub use sys::{SystemDNS, split_name_port};

pub type PublishFuture<'a> = BoxFuture<'a, io::Result<()>>;

/// Publishes local endpoints using the name and backend configured by the implementation.
/// Read any needed endpoints before returning; the future must not borrow the iterator.
pub trait Publish: Any + Send + Sync + Display + Debug {
    fn publish<'a>(&'a self, endpoints: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a>;
}

/// Origin of a resolved endpoint. mDNS records identify the receiving interface's local IP.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Source {
    System,
    Mdns { nic_ip: IpAddr },
    Doh { url: Arc<str> },
    Dht,
}

impl Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Mdns { nic_ip } => write!(f, "MDNS Resolver({nic_ip})"),
            Source::Doh { url } => write!(f, "DoH Resolver({url})"),
            Source::System => write!(f, "System DNS Resolver"),
            Source::Dht => write!(f, "DHT"),
        }
    }
}

pub type Record = (Source, EndpointAddr);
pub type RecordStream = BoxStream<'static, Record>;
pub type ResolveResult = io::Result<RecordStream>;
pub type ResolveFuture<'r> = BoxFuture<'r, ResolveResult>;

/// Resolves names into QUIC peer endpoints.
///
/// The result is a stream to allow implementations that yield endpoints over time
/// (e.g. multi-source resolvers, DoH, mDNS).
pub trait Resolve: Any + Send + Sync + Display + Debug {
    /// Resolves `hostname` and `servname` into peer endpoints.
    ///
    /// `hostname` may include a numeric port, which takes precedence over
    /// `servname`. An IPv6 address with a port must use `[address]:port` syntax;
    /// an unbracketed IPv6 address is treated as a hostname without a port.
    /// `servname` may be a service name such as `"https"` or a numeric port such
    /// as `"443"`; an empty `servname` defaults to `"443"`. A `family` of `None`
    /// corresponds to `AF_UNSPEC`; `Some(Family::V4)` and `Some(Family::V6)`
    /// correspond to `AF_INET` and `AF_INET6`, respectively.
    fn lookup<'l>(&'l self, hostname: &'l str, servname: &'l str, family: Option<Family>) -> ResolveFuture<'l>;
}

/// A name service backend supporting both resolution and publication.
/// Resolution-only backends implement [`Publish`] as a successful no-op.
pub trait Service: Resolve + Publish {}

impl<T: Resolve + Publish> Service for T {}

/// A snapshot of the process-wide name services. The registry is empty by default.
///
/// Register sources explicitly with [`Self::add`] and take a snapshot with
/// [`Self::get`] for resolution and publication. Lookups and result streams are polled
/// concurrently, preserving each record's source. No configuration lock is held
/// while a service runs. Later registrations affect subsequent snapshots only.
///
/// ```no_run
/// # async fn example() -> std::io::Result<()> {
/// qdns::NameService::add(std::sync::Arc::new(qdns::SystemDNS));
/// let service = qdns::NameService::get();
/// let records = service.lookup("example.com", "443", None).await?;
/// service.publish(&mut std::iter::empty()).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct NameService {
    services: Vec<Arc<dyn Service>>,
}

impl NameService {
    /// Snapshot all registered services for aggregate lookup and publication.
    pub fn get() -> Arc<dyn Service> {
        Arc::new(Self { services: Self::global().read().unwrap().clone() })
    }

    /// Add a service for subsequent snapshots. System DNS is opt-in like any other source.
    pub fn add(service: Arc<dyn Service>) {
        Self::global().write().unwrap().push(service);
    }

    fn global() -> &'static RwLock<Vec<Arc<dyn Service>>> {
        static SERVICES: OnceLock<RwLock<Vec<Arc<dyn Service>>>> = OnceLock::new();
        SERVICES.get_or_init(|| RwLock::new(Vec::new()))
    }
}

impl Display for NameService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Name Service ({} sources)", self.services.len())
    }
}

impl Resolve for NameService {
    /// Return as soon as one resolver supplies a stream, then merge it with all
    /// other streams as they become available. A slow lookup or stream does not
    /// block records from another source. Records are not deduplicated.
    ///
    /// Failed sources are skipped. If every lookup fails, return the last error;
    /// a successful empty stream counts as success. Errors arriving after a
    /// successful lookup are also skipped because `RecordStream` carries records
    /// only. Dropping the future or stream drops its pending child operations.
    fn lookup<'l>(&'l self, hostname: &'l str, servname: &'l str, family: Option<Family>) -> ResolveFuture<'l> {
        let hostname: Arc<str> = Arc::from(hostname);
        let servname: Arc<str> = Arc::from(servname);
        let mut pending = self
            .services
            .iter()
            .cloned()
            .map(|service| {
                let hostname = hostname.clone();
                let servname = servname.clone();
                async move { service.lookup(&hostname, &servname, family).await }.boxed()
            })
            .collect::<FuturesUnordered<_>>();
        async move {
            let mut error = io::Error::new(io::ErrorKind::NotFound, "no name services registered");
            while let Some(result) = pending.next().await {
                match result {
                    Ok(first) => {
                        let remaining = pending.filter_map(|result| future::ready(result.ok())).flatten_unordered(None);
                        return Ok(stream::select(first, remaining).boxed());
                    }
                    Err(failed) => error = failed,
                }
            }
            Err(error)
        }
        .boxed()
    }
}

impl Publish for NameService {
    /// Publish the complete list to every service concurrently, including empty
    /// lists used to withdraw records. Wait for all services even if one fails;
    /// return the last error if any failed. With no services this is a no-op.
    /// Dropping the future cancels pending publications.
    fn publish<'a>(&'a self, endpoints: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        let endpoints: SmallVec<[EndpointAddr; 8]> = endpoints.collect();
        let mut pending =
            self.services.iter().map(|service| service.publish(&mut endpoints.iter().copied())).collect::<FuturesUnordered<_>>();
        async move {
            let mut error = None;
            while let Some(result) = pending.next().await {
                if let Err(failed) = result {
                    error = Some(failed);
                }
            }
            error.map_or(Ok(()), Err)
        }
        .boxed()
    }
}
