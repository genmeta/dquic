use std::sync::Arc;

use qbase::endpoint::*;
use qtls::PrivateKeyDer;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};

const CERT: &[u8] = include_bytes!("keychain/localhost/server.cert");
const KEY: &[u8] = include_bytes!("keychain/localhost/server.key");
const OTHER_CERT: &[u8] = include_bytes!("keychain/localhost/client.cert");

fn certificate(pem: &[u8]) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(pem).unwrap()
}

fn endpoint(certs: Vec<CertificateDer<'static>>) -> Arc<Endpoint> {
    Endpoint::new("a different name", certs, PrivateKeyDer::from_pem_slice(KEY).unwrap(), b"ocsp".to_vec()).unwrap()
}

fn assert_no_usage(usage: ExtendedKeyUsage<'_>) {
    assert!(!usage.any && !usage.client_auth && !usage.server_auth && !usage.code_signing);
    assert!(!usage.email_protection && !usage.time_stamping && !usage.ocsp_signing && usage.other.is_empty());
}

#[test]
fn construction_defers_certificate_checks() {
    // Even invalid names, malformed/empty chains and mismatched keys are
    // preserved for the handshake layer to validate.
    for certs in [vec![], vec![CertificateDer::from(vec![0])], vec![certificate(OTHER_CERT)]] {
        let endpoint = endpoint(certs);
        assert_eq!(endpoint.name(), "a different name");
        assert_eq!(endpoint.ocsp(), b"ocsp");
    }
}

#[test]
fn construction_rejects_unloadable_private_key() {
    let result = Endpoint::new("localhost", vec![certificate(CERT)], PrivatePkcs8KeyDer::from(vec![0]).into(), b"ocsp".to_vec());
    assert!(result.is_err());
}

#[test]
fn construction_defers_ocsp_requirements_to_the_handshake() {
    for name in ["localhost", "client.dhttp.net"] {
        let endpoint = Endpoint::new(name, vec![certificate(CERT)], PrivateKeyDer::from_pem_slice(KEY).unwrap(), Vec::new()).unwrap();
        assert!(endpoint.ocsp().is_empty());
    }
}

#[test]
fn leaf_sequence_and_extended_usages_are_independent_of_the_chain() {
    let leaf = certificate(include_bytes!("keychain/localhost/dhttp.cert"));
    let client = certificate(OTHER_CERT);
    let mixed = endpoint(vec![leaf.clone(), client.clone()]);
    assert_eq!(mixed.sequence(), 65536);
    assert_eq!(mixed.subject_id(), (65536u32.into(), "0123456789abcdef".repeat(4)));
    let usage = mixed.usage();
    assert!(usage.client_auth && usage.server_auth && usage.code_signing);

    let ordinary = endpoint(vec![client, leaf]);
    assert_eq!(ordinary.sequence(), 0);
    assert_eq!(ordinary.subject_id(), Default::default());
    let usage = ordinary.usage();
    assert!(usage.client_auth && !usage.server_auth && !usage.code_signing);
}

#[test]
fn subject_id_accepts_two_or_three_fields_and_ignores_the_middle_field() {
    let mut leaf = certificate(include_bytes!("keychain/localhost/dhttp-primary.cert")).to_vec();
    let original = format!("42:0:{}", "0123456789abcdef".repeat(4));
    let offset = leaf.windows(original.len()).position(|bytes| bytes == original.as_bytes()).unwrap();
    // Pad the sequence with leading zeros to preserve the DER length.
    let mut with_ski = |value: &str| {
        let ski = format!("{value:0>width$}", width = original.len());
        leaf[offset..offset + original.len()].copy_from_slice(ski.as_bytes());
        endpoint(vec![leaf.clone().into()])
    };

    let two = with_ski("4294967296:Alice");
    let (sequence, id) = two.subject_id();
    assert_eq!(sequence, 4_294_967_296);
    assert_eq!(id, "Alice");
    assert_eq!(two.sequence(), sequence);

    let three = with_ski("7:ignored:Bob");
    assert_eq!(three.subject_id(), (7u32.into(), "Bob".to_owned()));
    assert_eq!(three.sequence(), 7);

    for ski in ["7", "7:a:b:c", "x:Alice", "4611686018427387904:Alice"] {
        assert_eq!(with_ski(ski).subject_id(), Default::default());
    }
}

#[test]
fn usage_preserves_unrecognized_oids() {
    let mut leaf = certificate(OTHER_CERT).to_vec();
    // Replace clientAuth (1.3.6.1.5.5.7.3.2) with an unrecognized purpose of the same size.
    let client_auth = b"\x2b\x06\x01\x05\x05\x07\x03\x02";
    let offset = leaf.windows(client_auth.len()).position(|bytes| bytes == client_auth).unwrap();
    leaf[offset + client_auth.len() - 1] = 42;
    let usage = endpoint(vec![leaf.into()]).usage();
    assert!(!usage.client_auth);
    assert_eq!(usage.other.len(), 1);
    assert_eq!(usage.other[0].to_id_string(), "1.3.6.1.5.5.7.3.42");
}

#[test]
fn subject_key_identifier_does_not_imply_extended_key_usage() {
    let primary = endpoint(vec![certificate(include_bytes!("keychain/localhost/dhttp-primary.cert"))]);
    assert_eq!(primary.sequence(), 42);
    assert_no_usage(primary.usage());

    let client = endpoint(vec![certificate(include_bytes!("keychain/localhost/dhttp-client.cert"))]);
    assert_eq!(client.sequence(), 7);
    assert_no_usage(client.usage());
}

#[test]
fn missing_or_malformed_metadata_has_no_usage() {
    let mut trailing = certificate(include_bytes!("keychain/localhost/dhttp.cert")).to_vec();
    trailing.push(0);
    for certs in [vec![], vec![CertificateDer::from(vec![0])], vec![trailing.into()], vec![certificate(CERT)]] {
        let endpoint = endpoint(certs);
        assert_eq!(endpoint.sequence(), 0);
        assert_eq!(endpoint.subject_id(), Default::default());
        assert_no_usage(endpoint.usage());
    }
}
