use std::sync::Arc;

use qtls::{CertificateDer, ClientResumptionConfig, ClientTlsConfig, RootCerts, TlsClient, TlsConfigError};
use rustls::pki_types::pem::PemObject;

const CA_CERT: &[u8] = include_bytes!("keychain/localhost/ca.cert");

#[test]
fn tls_endpoints_require_an_explicit_nonempty_root_store() {
    let config = || ClientTlsConfig {
        provider: Arc::new(qtls::default_provider()),
        alpn: Vec::new(),
        authority: None,
        resumption: ClientResumptionConfig::Disabled,
        limits: Default::default(),
    };

    assert!(matches!(TlsClient::new(config()), Err(TlsConfigError::RootCertsNotSet)));
    assert!(matches!(RootCerts::certificates(), Err(TlsConfigError::RootCertsNotSet)));
    assert!(RootCerts::set([]).is_err());

    let first = CertificateDer::from_pem_slice(CA_CERT).unwrap();
    RootCerts::set([first.clone()]).unwrap();
    TlsClient::new(config()).unwrap();

    let snapshot = RootCerts::certificates().unwrap();
    let second = CertificateDer::from_pem_slice(include_bytes!("keychain/root/rootCA-ECC.crt")).unwrap();
    RootCerts::set([second.clone()]).unwrap();
    assert_eq!(&*snapshot, &[first]);
    assert_eq!(&*RootCerts::certificates().unwrap(), &[second]);
}
