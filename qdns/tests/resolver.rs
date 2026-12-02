use std::{
    fmt,
    sync::{Arc, Mutex},
};

use futures::{FutureExt, StreamExt, stream};
use qdns::{EndpointAddr, Family, NameService, Publish, PublishFuture, Resolve, ResolveFuture, Source, SystemDNS};

#[derive(Debug)]
struct ExtraResolver(Arc<Mutex<Vec<Vec<EndpointAddr>>>>);

impl fmt::Display for ExtraResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("extra resolver")
    }
}

impl Resolve for ExtraResolver {
    fn lookup<'l>(&'l self, hostname: &'l str, servname: &'l str, family: Option<Family>) -> ResolveFuture<'l> {
        async move {
            assert_eq!(hostname, "127.0.0.1");
            assert_eq!(servname, "8443");
            assert_eq!(family, Some(Family::V4));
            Ok(stream::iter([(
                Source::Dht,
                EndpointAddr::mediate("198.51.100.1:3478".parse().unwrap(), "203.0.113.1:8443".parse().unwrap()),
            )])
            .boxed())
        }
        .boxed()
    }
}

impl Publish for ExtraResolver {
    fn publish<'a>(&'a self, endpoints: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        self.0.lock().unwrap().push(endpoints.collect());
        futures::future::ready(Ok(())).boxed()
    }
}

// Keep global configuration checks in one test in this separate test process.
#[test]
fn registry_starts_empty_and_only_uses_explicit_sources() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let snapshot = NameService::get();
        let pending = snapshot.lookup("127.0.0.1", "8443", Some(Family::V4));
        let published = Arc::new(Mutex::new(Vec::new()));
        NameService::add(Arc::new(ExtraResolver(published.clone())));

        assert_eq!(pending.await.err().unwrap().kind(), std::io::ErrorKind::NotFound);
        let endpoint = EndpointAddr::direct("203.0.113.10:8443".parse().unwrap());
        snapshot.publish(&mut std::iter::once(endpoint)).await.unwrap();
        assert!(published.lock().unwrap().is_empty(), "old snapshots do not publish to later registrations");
        let mock_only = NameService::get();
        NameService::add(Arc::new(SystemDNS));
        let records = mock_only.lookup("127.0.0.1", "8443", Some(Family::V4)).await.unwrap().collect::<Vec<_>>().await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, Source::Dht);

        let records = NameService::get().lookup("127.0.0.1", "8443", Some(Family::V4)).await.unwrap().collect::<Vec<_>>().await;
        assert!(records.iter().any(|(source, _)| *source == Source::System));
        assert!(records.iter().any(|(source, _)| *source == Source::Dht));

        NameService::get().publish(&mut std::iter::once(endpoint)).await.unwrap();
        mock_only.publish(&mut std::iter::empty()).await.unwrap();
        assert_eq!(*published.lock().unwrap(), vec![vec![endpoint], Vec::new()]);
    });
}
