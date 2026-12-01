use der::{Decode as _, Encode as _};
use pkix_path::{SignatureVerifier as _, VerificationError};
use pkix_revocation::{OcspChecker, RevocationChecker as _};
use rustls::{
    CertificateError,
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{CertificateDer, UnixTime},
};
use spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef, der::referenced::OwnedToRef as _};
use x509_cert::Certificate;

use crate::root::RootCertsSnapshot;

/// Validate a fetched local staple using the same issuer/signature/status/time checks as TLS.
/// Daily fetching is the caller's policy; no renewal deadline is returned.
pub fn validate_ocsp(response: &[u8], certificates: &[CertificateDer<'_>], now: UnixTime) -> Result<(), rustls::Error> {
    if response.is_empty() || response.len() > crate::TlsLimits::default().max_ocsp_bytes {
        return Err(invalid());
    }
    let (leaf, intermediates) = certificates.split_first().ok_or_else(invalid)?;
    let certificate = Certificate::from_der(leaf.as_ref()).map_err(|_| invalid())?;
    let validity = certificate.tbs_certificate().validity();
    if now.as_secs() < validity.not_before.to_unix_duration().as_secs() || now.as_secs() > validity.not_after.to_unix_duration().as_secs() {
        return Err(rustls::Error::InvalidCertificate(CertificateError::Expired));
    }
    let roots = crate::RootCerts::get().map_err(|error| rustls::Error::General(error.to_string()))?;
    verify(response, leaf, intermediates, &roots, now, crate::default_provider().signature_verification_algorithms)
}

pub(crate) fn verify(
    response: &[u8],
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    roots: &RootCertsSnapshot,
    now: UnixTime,
    algorithms: WebPkiSupportedAlgorithms,
) -> Result<(), rustls::Error> {
    if response.is_empty() {
        return if cfg!(feature = "ocsp-must-staple") {
            Err(invalid())
        } else {
            Ok(())
        };
    }

    let certificate = Certificate::from_der(end_entity.as_ref()).map_err(|_| invalid())?;
    let verifier = ProviderVerifier { algorithms };
    let checker = OcspChecker::new(response, now.as_secs(), verifier).map_err(|error| {
        eprintln!("OCSP diagnostic: parsing/time: {error:?}");
        invalid()
    })?;

    for issuer in intermediates.iter().chain(roots.certificates.iter()) {
        let Ok(issuer_certificate) = Certificate::from_der(issuer.as_ref()) else {
            continue;
        };
        if !issued_by(&certificate, &issuer_certificate, verifier) {
            continue;
        }
        return checker.check_revocation(&certificate, &issuer_certificate).map_err(|error| {
            eprintln!("OCSP diagnostic: status/signature: {error:?}");
            invalid()
        });
    }

    eprintln!("OCSP diagnostic: no valid issuer matched certificate");
    Err(invalid())
}

fn issued_by(certificate: &Certificate, issuer: &Certificate, verifier: ProviderVerifier) -> bool {
    if certificate.tbs_certificate().issuer() != issuer.tbs_certificate().subject() {
        return false;
    }
    let Ok(message) = certificate.tbs_certificate().to_der() else {
        return false;
    };
    verifier
        .verify_signature(
            certificate.signature_algorithm().owned_to_ref(),
            issuer.tbs_certificate().subject_public_key_info().owned_to_ref(),
            &message,
            certificate.signature().raw_bytes(),
        )
        .is_ok()
}

#[derive(Clone, Copy)]
struct ProviderVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl pkix_path::SignatureVerifier for ProviderVerifier {
    fn verify_signature(
        &self,
        signature_algorithm: AlgorithmIdentifierRef<'_>,
        issuer_spki: SubjectPublicKeyInfoRef<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerificationError> {
        let signature_algorithm =
            algorithm_identifier_value(signature_algorithm).map_err(|_| VerificationError::unsupported_algorithm())?;
        let public_key_algorithm = algorithm_identifier_value(issuer_spki.algorithm).map_err(|_| VerificationError::malformed_key())?;
        let public_key = issuer_spki.subject_public_key.raw_bytes();

        self.algorithms
            .all
            .iter()
            .find(|algorithm| {
                algorithm.signature_alg_id().as_ref() == signature_algorithm
                    && algorithm.public_key_alg_id().as_ref() == public_key_algorithm
            })
            .ok_or_else(VerificationError::unsupported_algorithm)?
            .verify_signature(public_key, message, signature)
            .map_err(|_| VerificationError::invalid_signature())
    }
}

fn algorithm_identifier_value(algorithm: AlgorithmIdentifierRef<'_>) -> Result<Vec<u8>, der::Error> {
    let mut encoded = algorithm.oid.to_der()?;
    if let Some(parameters) = algorithm.parameters {
        encoded.extend(parameters.to_der()?);
    }
    Ok(encoded)
}

fn invalid() -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::InvalidOcspResponse)
}

#[cfg(test)]
mod tests {
    use pkix_path::VerificationErrorKind;
    use rustls::pki_types::pem::PemObject;

    use super::*;

    #[test]
    fn provider_verifier_checks_signatures_with_pkix_types() {
        let certificate = CertificateDer::from_pem_slice(include_bytes!("../tests/keychain/localhost/server.cert")).unwrap();
        let issuer = CertificateDer::from_pem_slice(include_bytes!("../tests/keychain/localhost/ca.cert")).unwrap();
        let certificate = Certificate::from_der(certificate.as_ref()).unwrap();
        let issuer = Certificate::from_der(issuer.as_ref()).unwrap();
        let verifier = ProviderVerifier { algorithms: crate::default_provider().signature_verification_algorithms };
        let mut message = certificate.tbs_certificate().to_der().unwrap();
        let verify = |message: &[u8]| {
            pkix_path::SignatureVerifier::verify_signature(
                &verifier,
                certificate.signature_algorithm().owned_to_ref(),
                issuer.tbs_certificate().subject_public_key_info().owned_to_ref(),
                message,
                certificate.signature().raw_bytes(),
            )
        };

        verify(&message).unwrap();
        message[0] ^= 1;
        assert_eq!(verify(&message).unwrap_err().kind(), VerificationErrorKind::InvalidSignature);
    }
}
