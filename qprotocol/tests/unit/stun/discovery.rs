use super::*;

#[test]
fn bootstrap_addresses_are_independent_and_snapshots_remain_stable() {
    let protocol = StunProtocol::new();
    assert!(protocol.stun_servers4().is_empty());
    assert!(protocol.stun_servers6().is_empty());
    let v4 = "192.0.2.1:3478".parse().unwrap();
    let v6 = SocketAddrV6::new("fe80::1".parse().unwrap(), 3478, 17, 3);
    protocol.set_servers4([v4, v4]);
    let first4: Arc<[SocketAddrV4]> = protocol.stun_servers4();
    assert!(protocol.stun_servers6().is_empty());
    protocol.set_servers6([v6, v6]);
    let first6: Arc<[SocketAddrV6]> = protocol.stun_servers6();
    assert!(Arc::ptr_eq(&first4, &protocol.stun_servers4()));
    assert_eq!(&*first6, &[v6, v6]);

    let next4 = "192.0.2.2:3479".parse().unwrap();
    protocol.set_servers4([next4]);
    assert_eq!(&*protocol.stun_servers4(), &[next4]);
    assert!(Arc::ptr_eq(&first6, &protocol.stun_servers6()));
    protocol.set_servers6([]);
    assert!(protocol.stun_servers6().is_empty());
    assert_eq!(&*protocol.stun_servers4(), &[next4]);
    protocol.set_servers4([]);
    assert!(protocol.stun_servers4().is_empty());
    assert_eq!(&*first4, &[v4, v4]);
    assert_eq!(&*first6, &[v6, v6]);
}
