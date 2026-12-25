use std::net::SocketAddr;

use qbase::{
    error::ErrorKind,
    frame::NewCandidateFrame,
    net::{NatType, addr::EndpointAddr, route::Link},
};
use qtraversal::addr::PunchAddresses;

#[test]
fn default_group_prefers_nat_priority_and_falls_back_to_another_binding() {
    let mut addresses = PunchAddresses::default();
    let restricted = EndpointAddr::direct("127.0.0.1:5000".parse().unwrap());
    let cone = EndpointAddr::direct("127.0.0.1:5001".parse().unwrap());
    for (endpoint, nat) in [(restricted, NatType::RestrictedPort), (cone, NatType::FullCone)] {
        addresses.add_local(Link::new(endpoint.addr(), endpoint.addr()), 0, nat);
    }
    let remote = NewCandidateFrame::new(9, "127.0.0.1:6000".parse().unwrap(), 0, NatType::FullCone);
    assert_eq!(addresses.pick_local(remote).unwrap().link.dst, cone.addr());
    addresses.remove_local_link(Link::new(cone.addr(), cone.addr()));
    assert_eq!(addresses.pick_local(remote).unwrap().link.dst, restricted.addr());
    let other_group = NewCandidateFrame::new(9, *remote, 1, NatType::FullCone);
    assert!(addresses.pick_local(other_group).is_none());
    let other_family = NewCandidateFrame::new(9, "[::1]:6000".parse().unwrap(), 0, NatType::FullCone);
    assert!(addresses.pick_local(other_family).is_none());
}

#[test]
fn a_shared_address_is_not_a_punch_target_even_with_a_different_peer_sequence() {
    let mut addresses = PunchAddresses::default();
    let endpoint = EndpointAddr::direct("127.0.0.1:5000".parse().unwrap());
    addresses.add_local(Link::new(endpoint.addr(), endpoint.addr()), 0, NatType::FullCone);
    let remote = NewCandidateFrame::new(9, endpoint.addr(), 0, NatType::FullCone);
    assert!(addresses.pick_local(remote).is_none());
}

#[test]
fn local_and_remote_addresses_keep_connection_sequences() {
    let mut addresses = PunchAddresses::default();
    let bound: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let link = Link::new(bound, "198.51.100.1:5000".parse().unwrap());
    let (local, _) = addresses.add_local(link, 7, NatType::RestrictedCone);
    let remote = NewCandidateFrame::new(9, "198.51.100.2:6000".parse().unwrap(), 7, NatType::FullCone);
    assert_eq!(addresses.pick_local(remote).unwrap().frame, local);
    addresses.set_limits(16, 16);
    assert!(addresses.add_remote(remote).unwrap().0);
    assert!(!addresses.add_remote(remote).unwrap().0);
    assert_eq!(addresses.remove_local_link(link).len(), 1);
    assert!(addresses.pick_local(remote).is_none());
}

#[test]
fn loopback_and_bridge_candidates_cannot_pair_in_either_direction() {
    let loopback = EndpointAddr::direct("127.0.0.1:5000".parse().unwrap());
    let bridge = EndpointAddr::direct("192.168.215.0:5001".parse().unwrap());
    for (local, remote) in [(loopback, bridge), (bridge, loopback)] {
        let mut addresses = PunchAddresses::default();
        addresses.add_local(Link::new(local.addr(), local.addr()), 0, NatType::RestrictedPort);
        let remote = NewCandidateFrame::new(9, remote.addr(), 0, NatType::RestrictedPort);
        assert!(addresses.pick_local(remote).is_none());
    }
    let mut addresses = PunchAddresses::default();
    addresses.add_local(Link::new(bridge.addr(), bridge.addr()), 0, NatType::RestrictedPort);
    let public = NewCandidateFrame::new(9, "8.8.8.8:6000".parse().unwrap(), 0, NatType::RestrictedPort);
    assert!(addresses.pick_local(public).is_some(), "private-to-public NAT candidates remain valid");
}

#[test]
fn removing_a_link_preserves_another_socket_with_the_same_outer_address() {
    let mut addresses = PunchAddresses::default();
    let outer = "8.8.8.8:5000".parse().unwrap();
    let first = Link::new("192.168.1.2:5000".parse().unwrap(), outer);
    let second = Link::new("192.168.1.3:5000".parse().unwrap(), outer);
    let (first_frame, _) = addresses.add_local(first, 0, NatType::RestrictedCone);
    let (second_frame, _) = addresses.add_local(second, 0, NatType::RestrictedCone);
    let removed = addresses.remove_local_link(first);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].seq_num.inner(), u64::from(first_frame.seq_num()));
    assert_eq!(addresses.local_for_seq(second_frame.seq_num()).unwrap().link, second);
    assert_eq!(addresses.local_frames(), vec![second_frame]);
}

fn candidate(seq: u32) -> NewCandidateFrame {
    NewCandidateFrame::new(seq, "198.51.100.2:6000".parse().unwrap(), 0, NatType::FullCone)
}

fn remote_seqs(addresses: &PunchAddresses) -> Vec<u32> {
    addresses.remote_frames().iter().map(NewCandidateFrame::seq_num).collect()
}

#[test]
fn exceeding_the_candidate_limit_is_a_protocol_violation() {
    let mut addresses = PunchAddresses::default();
    addresses.set_limits(4, 4);
    for seq in 0..4 {
        assert!(addresses.add_remote(candidate(seq)).unwrap().0);
    }
    assert_eq!(addresses.add_remote(candidate(4)).unwrap_err().kind(), ErrorKind::ProtocolViolation);
    // A huge sequence number is rejected without allocating up to it.
    assert!(addresses.add_remote(candidate(u32::MAX)).is_err());
    assert_eq!(remote_seqs(&addresses), [0, 1, 2, 3]);
}

#[test]
fn retire_prior_to_retires_older_candidates() {
    let mut addresses = PunchAddresses::default();
    addresses.set_limits(4, 4);
    for seq in 0..4 {
        addresses.add_remote(candidate(seq)).unwrap();
    }
    let (added, retired) = addresses.add_remote(candidate(4).with_retire_prior_to(2)).unwrap();
    assert!(added);
    assert_eq!(retired, [0, 1]);
    assert_eq!(remote_seqs(&addresses), [2, 3, 4]);
    // A retransmission of a retired candidate does not revive it.
    assert_eq!(addresses.add_remote(candidate(1)).unwrap(), (false, vec![]));
    // Retiring beyond everything received so far leaves only the new one.
    let (_, retired) = addresses.add_remote(candidate(100).with_retire_prior_to(100)).unwrap();
    assert_eq!(retired, [2, 3, 4]);
    assert_eq!(remote_seqs(&addresses), [100]);
}

#[test]
fn a_retirement_that_overtakes_its_candidate_is_remembered() {
    let mut addresses = PunchAddresses::default();
    addresses.set_limits(4, 4);
    assert!(addresses.remove_remote(1).is_none());
    assert_eq!(addresses.add_remote(candidate(1)).unwrap(), (false, vec![]));
    assert!(addresses.add_remote(candidate(0)).unwrap().0);
    assert_eq!(remote_seqs(&addresses), [0]);
}

#[test]
fn local_candidates_stay_within_the_peer_limit_in_any_delivery_order() {
    let mut local = PunchAddresses::default();
    local.set_limits(2, 3);
    let link = |port| Link::new(SocketAddr::from(([127, 0, 0, 1], port)), SocketAddr::from(([198, 51, 100, 1], port)));
    let mut sent = Vec::new();
    for port in 5000..5003 {
        sent.push(local.add_local(link(port), 0, NatType::FullCone));
    }
    // A hole left by RETIRE_CANDIDATE, which may be delivered last.
    local.remove_local_link(link(5001));
    for port in 5003..5005 {
        sent.push(local.add_local(link(port), 0, NatType::FullCone));
    }
    assert_eq!(sent[3].1, [0]);
    assert!(local.local_frames().len() <= 3);

    for reversed in [false, true] {
        let mut frames = sent.iter().map(|(frame, _)| *frame).collect::<Vec<_>>();
        if reversed {
            frames.reverse();
        }
        let mut remote = PunchAddresses::default();
        remote.set_limits(3, 2);
        for frame in frames {
            remote.add_remote(frame).unwrap();
        }
    }
}
