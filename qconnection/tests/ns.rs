mod common;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn global_service_resolves_system_names_and_only_multicasts_dhttp_names() {
    use futures::StreamExt;
    use qconnection::{
        NameServices,
        ddns::{EndpointAddr, Family, HostId},
    };

    assert!(NameServices::global().is_err(), "missing roots must not cache a broken service");
    common::identity();
    let first = tokio::spawn(async { NameServices::global().unwrap() });
    let services = NameServices::global().unwrap();
    assert!(std::ptr::eq(services, first.await.unwrap()));
    assert!(std::ptr::eq(services.mdns(), NameServices::global().unwrap().mdns()));
    let relay = EndpointAddr::mediate("127.0.0.1:20002".parse().unwrap(), "192.168.2.1:4000".parse().unwrap());
    let direct = EndpointAddr::direct("127.0.0.1:9123".parse().unwrap());
    let v6 = EndpointAddr::direct("[::1]:9123".parse().unwrap());
    let name = "127.0.0.1:8123";
    assert_eq!(services.insert(name, [relay, direct, relay].into_iter()), None);
    let mocked = services.resolve(name, None, None).collect::<Vec<_>>().await;
    assert_eq!(mocked.len(), 1);
    let result = &mocked[0][&HostId::new(true, 0u8.into())][&None];
    assert_eq!(result.addresses, [relay, direct, relay]);
    assert_eq!(result.expire_at, None);
    assert_eq!(services.resolve(name, Some(Family::V6), None).collect::<Vec<_>>().await, [std::collections::HashMap::new()]);
    assert_eq!(services.insert(name, [direct, v6].into_iter()), Some(vec![relay, direct, relay]));
    let filtered = services.resolve(name, Some(Family::V6), None).collect::<Vec<_>>().await;
    assert_eq!(filtered[0][&HostId::new(true, 0u8.into())][&None].addresses, [v6]);
    assert_eq!(services.insert(name, std::iter::empty()), Some(vec![direct, v6]));
    let hosts = services.resolve("127.0.0.1:8123", None, None).collect::<Vec<_>>().await;
    assert_eq!(hosts.len(), 1);
    let result = &hosts[0].values().next().unwrap()[&None];
    assert_eq!(result.addresses[0].port(), 8123);
    assert_eq!(result.expire_at, None);
    assert_eq!(services.resolve("127.0.0.1", Some(Family::V6), None).collect::<Vec<_>>().await, [std::collections::HashMap::new()]);
    let ip = std::net::Ipv4Addr::LOCALHOST.into();
    let index = common::loopback_ifindex();
    services.mdns().join(index, ip).unwrap();
    let target = "missing.dhttp.net:65536";
    services.insert(target, std::iter::once(direct));
    let mocked = services.resolve(target, None, None).collect::<Vec<_>>().await;
    assert_eq!(mocked.len(), 1);
    assert_eq!(mocked[0][&HostId::new(true, 65536u32.into())][&None].addresses, [direct]);
    services.insert(target, std::iter::empty());
    let replies = services.resolve("missing.dhttp.net:65536", None, None).collect::<Vec<_>>().await;
    assert_eq!(replies, [std::collections::HashMap::new()]);
    services.mdns().leave(index, ip).unwrap();
    assert_eq!(services.resolve("missing.dhttp.net", None, None).count().await, 0);
}
