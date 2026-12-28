use dmaterial::net::{AddrFamily, SocketAddr, SocketAddrSize, WriteSocketAddr, addr::EndpointAddr, be_socket_addr, route::*};

#[test]
fn pathway_scope_classifies_remote_endpoints() {
    let local = "127.0.0.1:4433".parse::<EndpointAddr>().unwrap();
    for (remote, expected) in [
        ("127.0.0.1:4433", Scope::Loopback),
        ("[::1]:4433", Scope::Loopback),
        ("[::ffff:127.0.0.1]:4433", Scope::Loopback),
        ("192.168.1.1:4433", Scope::Internal),
        ("169.254.1.1:4433", Scope::Internal),
        ("[fd00::1]:4433", Scope::Internal),
        ("[fe80::1]:4433", Scope::Internal),
        ("[::ffff:192.168.1.1]:4433", Scope::Internal),
        ("1.1.1.1:4433", Scope::External),
        ("[2001:4860:4860::8888]:4433", Scope::External),
        ("8.8.8.8:3478-192.168.1.1:4433", Scope::External),
    ] {
        let pathway = Pathway::new(local, remote.parse().unwrap());
        for scope in [Scope::Loopback, Scope::Internal, Scope::External] {
            assert_eq!(pathway.belongs_to(scope.into()), scope == expected, "{remote}",);
        }
        assert!(pathway.belongs_to(Scopes::ALL), "{remote}");
        assert_eq!(pathway.belongs_to(Scope::Loopback | Scope::Internal), expected != Scope::External, "{remote}",);
    }
}

#[test]
fn pathway_scope_excludes_unroutable_remote_endpoints() {
    let local = "127.0.0.1:4433".parse::<EndpointAddr>().unwrap();
    for remote in ["0.0.0.0:4433", "192.0.2.1:4433", "224.0.0.1:4433", "[::]:4433", "[2001:db8::1]:4433"] {
        let pathway = Pathway::new(local, remote.parse().unwrap());
        assert!(!pathway.belongs_to(Scopes::ALL), "{remote}");
    }
}

#[test]
fn test_endpoint_addr_from_str() {
    // Test direct format
    let addr = "127.0.0.1:8080".parse::<EndpointAddr>().unwrap();
    assert!(matches!(addr, EndpointAddr::Direct { .. }));

    // Test agent format
    let addr = "127.0.0.1:8080-192.168.1.1:9000".parse::<EndpointAddr>().unwrap();
    assert!(matches!(addr, EndpointAddr::Mediate { .. }));

    // Test with whitespace
    let addr = "  127.0.0.1:8080  -  192.168.1.1:9000  ".parse::<EndpointAddr>().unwrap();
    assert!(matches!(addr, EndpointAddr::Mediate { .. }));

    // Test invalid format
    assert!("invalid".parse::<EndpointAddr>().is_err());
}

#[test]
fn socket_and_link_encoding_preserves_family_size_and_trailing_data() {
    assert_eq!(SocketAddr::MAX_SIZE, 18);
    assert_eq!(Link::MAX_SIZE, 37);
    for (src, dst, size) in [("127.0.0.1:443", "192.168.1.2:8080", 6), ("[::1]:443", "[fd00::2]:8080", 18)] {
        let src = src.parse::<SocketAddr>().unwrap();
        let mut bytes = Vec::new();
        bytes.put_socket_addr(&src);
        assert_eq!(bytes.len(), size);
        assert_eq!(bytes.len(), src.encoding_size());
        assert_eq!(&bytes[..2], &443u16.to_be_bytes());
        assert_eq!(be_socket_addr(&bytes, src.family()).unwrap(), (&[][..], src));

        bytes.clear();
        let link = Link::new(src, dst.parse().unwrap());
        bytes.put_link(&link);
        assert_eq!(bytes.len(), 1 + 2 * size);
        assert_eq!(bytes.len(), link.encoding_size());
        assert!(be_link(&bytes[..bytes.len() - 1]).is_err());
        bytes.push(42);
        assert_eq!(be_link(&bytes).unwrap(), (&[42][..], link));
    }
}

#[test]
fn pathway_encoding_preserves_direct_and_mediated_endpoints() {
    for (local, remote) in [("127.0.0.1:443", "8.8.8.8:3478-192.168.1.2:443"), ("[fd00::1]:443", "[fd00::2]:3478-[::1]:443")] {
        let local = local.parse::<EndpointAddr>().unwrap();
        let remote = remote.parse::<EndpointAddr>().unwrap();
        for path in [Pathway::new(local, remote), Pathway::new(remote, local)] {
            let mut bytes = Vec::new();
            bytes.put_pathway(&path);
            assert_eq!(bytes.len(), local.encoding_size() + remote.encoding_size());
            bytes.push(42);
            let decoded = be_pathway(&bytes, local.addr().family(), path.local().kind(), path.remote().kind()).unwrap();
            assert_eq!(decoded, (&[42][..], path));
        }
    }
}
