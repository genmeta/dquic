// Compile the library source here to keep white-box tests out of src.
include!("../src/lib.rs");

#[cfg(test)]
mod tests {
    use std::{
        any::Any,
        fmt::{self, Debug, Display},
    };

    use futures::FutureExt;

    use super::*;

    #[derive(Debug)]
    struct TestPublisher {
        name: String,
    }

    impl Display for TestPublisher {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("test publisher")
        }
    }

    impl Publish for TestPublisher {
        fn publish<'a>(&'a self, endpoints: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
            let endpoints: Vec<_> = endpoints.collect();
            async move {
                assert_eq!(self.name, "demo.dhttp.net");
                assert_eq!(endpoints.len(), 1);
                Ok(())
            }
            .boxed()
        }
    }

    #[test]
    fn publish_trait_accepts_endpoint_iterator() {
        let publisher: &dyn Publish = &TestPublisher { name: "demo.dhttp.net".into() };
        let endpoint = EndpointAddr::direct("203.0.113.10:4433".parse().unwrap());
        let mut endpoints = std::iter::once(endpoint);

        futures::executor::block_on(publisher.publish(&mut endpoints)).expect("publish succeeds");
    }

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn resolve_trait_objects_upcast_to_any() {
        assert_send_sync::<SystemDNS>();
        let resolver: &dyn Resolve = &SystemDNS;
        let any: &dyn Any = resolver;

        assert!(any.is::<SystemDNS>());
    }

    #[test]
    fn publish_trait_objects_upcast_to_any() {
        assert_send_sync::<TestPublisher>();
        let publisher: &dyn Publish = &TestPublisher { name: "demo.dhttp.net".into() };
        let any: &dyn Any = publisher;

        assert!(any.is::<TestPublisher>());
    }

    #[test]
    fn system_dns_service_supports_resolution_and_noop_publication() {
        let service: Arc<dyn Service> = Arc::new(SystemDNS);
        let resolver: Arc<dyn Resolve> = service.clone();
        let any: &dyn Any = resolver.as_ref();
        assert!(any.is::<SystemDNS>());

        let publisher: Arc<dyn Publish> = service;
        for endpoints in [vec![EndpointAddr::direct("203.0.113.10:4433".parse().unwrap())], Vec::new()] {
            let mut endpoints = endpoints.into_iter();
            let publishing = publisher.publish(&mut endpoints);
            drop(endpoints);
            futures::executor::block_on(publishing).unwrap();
        }
    }

    #[test]
    fn doh_source_display_identifies_the_resolver_url() {
        let source = Source::Doh { url: Arc::from("https://dns.genmeta.net:4433/dns-query") };

        assert_eq!(source.to_string(), "DoH Resolver(https://dns.genmeta.net:4433/dns-query)");
    }

    #[test]
    fn mdns_source_display_identifies_the_local_ip() {
        for ip in ["192.168.1.10", "fd00::10"] {
            let source = Source::Mdns { nic_ip: ip.parse().unwrap() };
            assert_eq!(source.to_string(), format!("MDNS Resolver({ip})"));
        }
    }
}
