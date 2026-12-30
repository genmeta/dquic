use std::net::{Ipv4Addr, Ipv6Addr};

use dbasis::net::{
    Ipv4AddrExt,
    addr::{EndpointAddr, Routable},
};

#[test]
fn ipv4_unicast_includes_loopback_and_private_addresses() {
    assert!(Ipv4Addr::LOCALHOST.is_unicast());
    assert!(Ipv4Addr::new(192, 168, 1, 2).is_unicast());
    assert!(!Ipv4Addr::UNSPECIFIED.is_unicast());
    assert!(!Ipv4Addr::new(224, 0, 0, 1).is_unicast());
    assert!(!Ipv4Addr::BROADCAST.is_unicast());
}

#[test]
fn endpoint_validity_is_independent_of_global_routing() {
    let private = Ipv4Addr::new(192, 168, 1, 2);
    let endpoint = EndpointAddr::direct((private, 443).into());
    assert!(endpoint.is_valid());
    assert!(!private.is_globally_routable());
    assert!(!endpoint.is_globally_routable());

    let public = "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap();
    let endpoint = EndpointAddr::direct((public, 0).into());
    assert!(!endpoint.is_valid());
    assert!(public.is_globally_routable());
    assert!(endpoint.addr().is_globally_routable());
    assert!(endpoint.is_globally_routable());
    let peer = (public, 443).into();
    assert!(!endpoint.addr().can_route_to(&peer));
    assert!(!peer.can_route_to(&endpoint.addr()));
}

#[test]
fn ipv4_routes_allow_nat_but_exclude_loopback_and_non_unicast_peers() {
    let private = Ipv4Addr::new(192, 168, 1, 2);
    let public = Ipv4Addr::new(8, 8, 4, 4);
    assert!(private.can_route_to(&public));
    assert!(public.can_route_to(&private));
    for peer in [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 1)] {
        assert!(!private.can_route_to(&peer));
        assert!(!peer.can_route_to(&private));
    }
}

#[test]
fn ipv6_routes_require_compatible_scopes() {
    let [public, nat64, ula, link] = ["2606:4700::1", "64:ff9b::1", "fd00::1", "fe80::1"].map(|ip| ip.parse::<Ipv6Addr>().unwrap());
    for peer in ["2001:db8::1", "2002::1", "3fff::1", "2001:2::1"] {
        let peer = peer.parse::<Ipv6Addr>().unwrap();
        assert!(!public.can_route_to(&peer), "{public} -> {peer}");
        assert!(!peer.can_route_to(&public), "{peer} -> {public}");
    }
    assert!(public.can_route_to(&nat64));
    assert!(!ula.can_route_to(&link));
    assert!(!public.can_route_to(&Ipv6Addr::UNSPECIFIED));
    assert!(Ipv6Addr::LOCALHOST.can_route_to(&Ipv4Addr::LOCALHOST.to_ipv6_mapped()));
}

#[test]
fn matches_peer_allows_nat_across_non_loopback_scopes() {
    let endpoints = ["192.168.1.10:4433", "8.8.4.4:50000", "100.64.0.1:4433"].map(|addr| EndpointAddr::direct(addr.parse().unwrap()));
    for local in endpoints {
        for peer in endpoints {
            assert!(local.can_route_to(&peer));
        }
    }
    let local = endpoints[0];
    for invalid_peer in ["0.0.0.0:443", "1.1.1.1:0", "224.0.0.1:443", "255.255.255.255:443", "[::1]:443"] {
        assert!(!local.can_route_to(&EndpointAddr::direct(invalid_peer.parse().unwrap())));
    }
}

#[test]
fn ipv6_pairs_only_with_the_same_scope_and_link_zone() {
    let peers = ["[fe80::2%7]:443", "[fd00::2]:443", "[2606:4700::2]:443"].map(|s| EndpointAddr::direct(s.parse().unwrap()));
    for (index, local) in ["[fe80::1%7]:443", "[fc00::1]:443", "[2001:4860::1]:443"].iter().enumerate() {
        let local = EndpointAddr::direct(local.parse().unwrap());
        for (i, peer) in peers.into_iter().enumerate() {
            assert_eq!(local.can_route_to(&peer), index == i, "{local} -> {peer}");
            assert_eq!(local.addr().can_route_to(&peer.addr()), index == i);
        }
    }
    let link = peers[0].addr();
    assert!(!link.can_route_to(&"[fe80::3%8]:443".parse().unwrap()));
    assert!(link.can_route_to(&"[fe80::3]:443".parse().unwrap()));
    assert!(!EndpointAddr::mediate(peers[2].addr(), link).is_valid());
}

#[test]
fn ipv6_unique_local_addresses_only_pair_with_each_other() {
    let ula = EndpointAddr::direct("[fd00::1]:4433".parse().unwrap());
    let neighbor = EndpointAddr::direct("[fc01::2]:443".parse().unwrap());
    let public = EndpointAddr::direct("[2606:4700::1]:443".parse().unwrap());
    assert!(ula.can_route_to(&neighbor));
    assert!(!ula.can_route_to(&public));
    assert!(!public.can_route_to(&ula));
    assert!(ula.addr().can_route_to(&neighbor.addr()));
    assert!(!ula.addr().can_route_to(&public.addr()));
    assert!(!public.addr().can_route_to(&ula.addr()));

    let agent = "[2001:4860::1]:20002".parse().unwrap();
    let mapped = EndpointAddr::mediate(agent, public.addr());
    assert!(!mapped.can_route_to(&EndpointAddr::mediate(agent, ula.addr())));
    assert!(!mapped.can_route_to(&EndpointAddr::mediate(ula.addr(), public.addr())));
}

#[test]
fn loopback_peers_match_in_both_families_including_mapped_ipv4() {
    for (local, peer, non_loopback) in [
        ("127.0.0.1:4433", "127.0.0.2:443", "1.1.1.1:443"),
        ("127.0.0.1:4433", "127.0.0.2:443", "192.168.1.10:443"),
        ("[::1]:4433", "[::1]:443", "[2001:4860:4860::8888]:443"),
        ("[::ffff:127.0.0.1]:4433", "[::ffff:127.0.0.2]:443", "[fd00::1]:443"),
    ] {
        let local = EndpointAddr::direct(local.parse().unwrap());
        let peer = EndpointAddr::direct(peer.parse().unwrap());
        let non_loopback = EndpointAddr::direct(non_loopback.parse().unwrap());
        assert!(local.can_route_to(&peer));
        assert!(!local.can_route_to(&non_loopback));
        assert!(!non_loopback.can_route_to(&local));
    }
}

#[test]
fn matches_peer_validates_mediated_addresses() {
    let local = EndpointAddr::mediate("127.0.0.1:20002".parse().unwrap(), "8.8.4.4:50000".parse().unwrap());
    let peer = EndpointAddr::mediate("127.0.0.1:20003".parse().unwrap(), "1.0.0.1:60000".parse().unwrap());
    assert!(local.can_route_to(&peer));
    let loopback = EndpointAddr::mediate(*local, "127.0.0.1:50000".parse().unwrap());
    assert!(loopback.can_route_to(&peer));
    assert!(!loopback.addr().can_route_to(&peer.addr()));
    assert!(!EndpointAddr::direct(*local).can_route_to(&peer));
    for outer in ["0.0.0.0:50000", "8.8.4.4:0", "224.0.0.1:50000", "[fd00::1]:50000"] {
        let invalid = EndpointAddr::mediate(*local, outer.parse().unwrap());
        assert!(!invalid.can_route_to(&peer));
        assert!(!peer.can_route_to(&invalid));
    }
}

#[test]
fn ipv4_public_reachability() {
    for addr in ["8.8.8.8:443", "192.0.0.9:443", "192.0.0.10:443", "192.31.196.1:443"] {
        assert!(EndpointAddr::direct(addr.parse().unwrap()).is_globally_routable(), "{addr} should be publicly reachable");
    }

    for addr in [
        "0.0.0.0:443",
        "10.0.0.1:443",
        "100.64.0.1:443",
        "127.0.0.1:443",
        "169.254.1.1:443",
        "172.16.0.1:443",
        "192.0.0.1:443",
        "192.0.2.1:443",
        "192.88.99.1:443",
        "192.168.1.1:443",
        "198.18.0.1:443",
        "198.51.100.1:443",
        "203.0.113.1:443",
        "224.0.0.1:443",
        "240.0.0.1:443",
        "255.255.255.255:443",
    ] {
        assert!(!EndpointAddr::direct(addr.parse().unwrap()).is_globally_routable(), "{addr} should not be publicly reachable");
    }
}

#[test]
fn ipv6_public_reachability() {
    for addr in [
        "[64:ff9b::1]:443",
        "[2001:1::1]:443",
        "[2001:1::2]:443",
        "[2001:1::3]:443",
        "[2001:3::1]:443",
        "[2001:4:112::1]:443",
        "[2001:20::1]:443",
        "[2001:30::1]:443",
        "[2001:4860:4860::8888]:443",
    ] {
        assert!(EndpointAddr::direct(addr.parse().unwrap()).is_globally_routable(), "{addr} should be publicly reachable");
    }

    for addr in [
        "[::]:443",
        "[::1]:443",
        "[::2]:443",
        "[::ffff:c000:201]:443",
        "[64:ff9b:1::1]:443",
        "[100::1]:443",
        "[100:0:0:1::1]:443",
        "[2001::1]:443",
        "[2001:1::4]:443",
        "[2001:2::1]:443",
        "[2001:10::1]:443",
        "[2001:db8::1]:443",
        "[2002::1]:443",
        "[3fff::1]:443",
        "[4000::1]:443",
        "[5f00::1]:443",
        "[fd00::1]:443",
        "[fec0::1]:443",
        "[fe80::1]:443",
        "[ff02::1]:443",
    ] {
        assert!(!EndpointAddr::direct(addr.parse().unwrap()).is_globally_routable(), "{addr} should not be publicly reachable");
    }
}

#[test]
fn mediate_endpoint_is_publicly_reachable_through_its_agent() {
    assert!(EndpointAddr::mediate("8.8.8.8:3478".parse().unwrap(), "192.168.1.2:50000".parse().unwrap(),).is_globally_routable());
}
