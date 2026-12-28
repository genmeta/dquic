#![cfg(feature = "ring")]

use rustls::{
    CipherSuite, NamedGroup, Side,
    crypto::ring,
    pki_types::PrivatePkcs8KeyDer,
    quic::{Suite, Version},
};

fn initial_suite(provider: &qtls::CryptoProvider) -> Suite {
    provider
        .cipher_suites
        .iter()
        .find(|suite| suite.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256)
        .unwrap()
        .tls13()
        .unwrap()
        .quic_suite()
        .unwrap()
}

fn hex(input: &str) -> Vec<u8> {
    (0..input.len()).step_by(2).map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn rejects_unloadable_private_key() {
    assert!(qtls::load_private_key(PrivatePkcs8KeyDer::from(vec![0]).into()).is_err());
}

#[test]
fn server_initial_matches_rfc_9001_a3() {
    let suite = initial_suite(&qtls::default_provider());
    let keys = suite.keys(&hex("8394c8f03e515708"), Side::Server, Version::V1).local;
    let mut header = hex("c1000000010008f067a5502a4262b50040750001");
    let mut data = hex(concat!(
        "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739",
        "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94",
        "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304",
    ));
    let tag = keys.packet.encrypt_in_place(1, &header, &mut data).unwrap();
    data.extend_from_slice(tag.as_ref());
    let (first, pn) = header.split_at_mut(18);
    keys.header.encrypt_in_place(&data[2..18], &mut first[0], pn).unwrap();
    assert_eq!(header, hex("cf000000010008f067a5502a4262b5004075c0d9"));
    assert_eq!(
        data,
        hex(concat!(
            "5a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb3",
            "8cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9",
            "c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f",
            "58891850abbdca3d20398c276456cbc42158407dd074ee",
        ))
    );
}

#[test]
fn packet_protection_interoperates_with_ring_and_rejects_tampering() {
    let local = initial_suite(&qtls::default_provider()).keys(b"test cid", Side::Client, Version::V2);
    let peer = initial_suite(&ring::default_provider()).keys(b"test cid", Side::Server, Version::V2);
    for (send, recv) in [(&local.local.packet, &peer.remote.packet), (&peer.local.packet, &local.remote.packet)] {
        for len in [0, 1, 15, 16, 17, 1200, 1536, 32] {
            let pn = (1 << 35) + len as u64;
            let mut packet = vec![0x5a; len];
            let tag = send.encrypt_in_place_for_path(7, pn, b"header", &mut packet).unwrap();
            packet.extend_from_slice(tag.as_ref());
            let open = |path, header: &[u8], data: &mut [u8]| recv.decrypt_in_place_for_path(path, pn, header, data).is_ok();
            assert!(!open(0, b"header", &mut packet.clone()));
            assert!(!open(7, b"other", &mut packet.clone()));
            let mut tampered = packet.clone();
            tampered[len] ^= 1;
            assert!(!open(7, b"header", &mut tampered));
            assert!(!open(7, b"header", &mut packet[..15]));
            assert_eq!(recv.decrypt_in_place_for_path(7, pn, b"header", &mut packet).unwrap(), vec![0x5a; len]);
        }
    }
}

#[test]
fn p256_interoperates_with_ring_and_rejects_invalid_points() {
    let provider = qtls::default_provider();
    let group = provider.kx_groups.iter().find(|g| g.name() == NamedGroup::secp256r1).unwrap();
    let local = group.start().unwrap();
    let peer = ring::kx_group::SECP256R1.start().unwrap();
    let public = local.pub_key().to_vec();
    let secret = local.complete(peer.pub_key()).unwrap();
    assert_eq!(secret.secret_bytes().len(), 32);
    assert_eq!(secret.secret_bytes(), peer.complete(&public).unwrap().secret_bytes());

    let mut invalid = [0; 65];
    invalid[0] = 4;
    for point in [&public[..64], &[2; 65], &invalid] {
        assert!(group.start().unwrap().complete(point).is_err());
    }
}
