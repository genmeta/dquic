use crate::{
    support::tls::{drive, server_config},
    *,
};

fn client() -> TlsClient {
    TlsClient::new(ClientTlsConfig {
        provider: Arc::new(crypto_provider()),
        alpn: vec![b"h3".to_vec()],
        authority: None,
        resumption: ClientResumptionConfig::Disabled,
        limits: TlsLimits::default(),
    })
    .unwrap()
}

fn connect(client: &TlsClient, certificate: CertificateDer<'static>, ocsp: &[u8], name: &str) -> Result<HandshakeSummary, qtls::TlsError> {
    let client = client
        .start(ClientStart {
            server_name: name.to_owned().try_into().unwrap(),
            quic_version: QuicVersion::V1,
            local_transport_parameters: Bytes::from_static(b"client-params"),
        })
        .unwrap();
    let server = rustls::quic::ServerConnection::new(
        Arc::new(server_config(certificate, PrivateKeyDer::from_pem_slice(SERVER_KEY).unwrap(), ocsp.to_vec())),
        rustls::quic::Version::V1,
        b"server-params".to_vec(),
    )
    .unwrap();
    drive(client, server.into()).map(|(summary, _)| summary)
}

#[test]
fn server_ocsp_is_optional_until_required() {
    let _roots = set_roots();
    let mut client = client();
    let certificate = CertificateDer::from_pem_slice(SERVER_CERT).unwrap();
    assert_eq!(connect(&client, certificate.clone(), &[], "localhost").unwrap().remote.unwrap().name(), "localhost");
    client.ocsp_must_staple();
    assert_rejected(connect(&client, certificate.clone(), &[], "localhost"), rustls::AlertDescription::BadCertificateStatusResponse);
    connect(&client, certificate, SERVER_OCSP, "localhost").unwrap();
}

#[test]
fn supplied_server_ocsp_still_requires_matching_good_status() {
    let _roots = set_roots();
    let certificate = CertificateDer::from_pem_slice(SERVER_CERT).unwrap();
    let client = client();
    let summary = connect(&client, certificate.clone(), SERVER_OCSP, "localhost").unwrap();
    assert_eq!(summary.remote.unwrap().name(), "localhost");
    for staple in [&[1_u8][..], CLIENT_OCSP, SERVER_REVOKED_OCSP] {
        assert_rejected(connect(&client, certificate.clone(), staple, "localhost"), rustls::AlertDescription::BadCertificateStatusResponse);
    }
}

#[test]
fn missing_server_ocsp_preserves_name_chain_signature_and_validity_checks() {
    let _roots = set_roots();
    let certificate = CertificateDer::from_pem_slice(SERVER_CERT).unwrap();
    assert_rejected(connect(&client(), certificate.clone(), &[], "other.example"), rustls::AlertDescription::BadCertificate);
    let mut damaged = certificate.as_ref().to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    assert_rejected(connect(&client(), CertificateDer::from(damaged), &[], "localhost"), rustls::AlertDescription::DecryptError);
    assert_rejected(
        connect(&client(), CertificateDer::from_pem_slice(include_bytes!("../keychain/localhost/expired.cert")).unwrap(), &[], "localhost"),
        rustls::AlertDescription::CertificateExpired,
    );
    RootCerts::set([CertificateDer::from_pem_slice(include_bytes!("../keychain/root/rootCA-ECC.crt")).unwrap()]).unwrap();
    assert_rejected(connect(&client(), certificate, &[], "localhost"), rustls::AlertDescription::UnknownCA);
}
