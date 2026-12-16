use std::{fmt, sync::Arc};

use qtls::{CertificateDer, PrivateKeyDer, SigningKey};
pub use x509_parser::extensions::ExtendedKeyUsage;
use x509_parser::{
    certificate::X509Certificate, extensions::ParsedExtension, oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER, parse_x509_certificate,
};

use crate::varint::VarInt;

const NO_USAGE: ExtendedKeyUsage<'static> = ExtendedKeyUsage {
    any: false,
    server_auth: false,
    client_auth: false,
    code_signing: false,
    email_protection: false,
    time_stamping: false,
    ocsp_signing: false,
    other: Vec::new(),
};

/// A local name and immutable certificate/key/OCSP material for this process.
#[derive(Clone)]
pub struct Endpoint {
    name: String,
    cert: Vec<CertificateDer<'static>>,
    key: Arc<dyn SigningKey>,
    ocsp: Vec<u8>,
}

#[derive(Debug)]
pub struct Anonymous;

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint").field("name", &self.name).finish_non_exhaustive()
    }
}

impl Endpoint {
    /// Loads the private key with the default qtls crypto provider.
    ///
    /// Names and certificate material are retained as supplied. The handshake
    /// checks the certificate chain, key match, validity and trust.
    /// An unusable private key is returned immediately as an error.
    /// Empty OCSP is rejected when the `ocsp-must-staple` feature is enabled.
    pub fn new(
        name: &str,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        ocsp: Vec<u8>,
    ) -> Result<Arc<Self>, qtls::RustlsError> {
        if ocsp.is_empty() && cfg!(feature = "ocsp-must-staple") {
            return Err(qtls::RustlsError::General("endpoint OCSP staple is empty".into()));
        }
        let signing_key = qtls::default_provider().key_provider.load_private_key(key)?;
        Ok(Arc::new(Self { name: name.to_owned(), cert: certs, key: signing_key, ocsp }))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read `sequence:id` or `sequence:kind:id` from the leaf subject key identifier.
    /// Returns zero and an empty ID if the identifier is missing or malformed.
    pub fn subject_id(&self) -> (VarInt, String) {
        self.leaf_cert()
            .and_then(|cert| {
                let extension = cert.get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER).ok()??;
                let ParsedExtension::SubjectKeyIdentifier(ski) = extension.parsed_extension() else {
                    return None;
                };
                let mut fields = str::from_utf8(ski.0).ok()?.split(':');
                let sequence = VarInt::from_u64(fields.next()?.parse().ok()?).ok()?;
                let second = fields.next()?;
                let id = fields.next().unwrap_or(second);
                fields.next().is_none().then(|| (sequence, id.to_owned()))
            })
            .unwrap_or_default()
    }

    /// Extended key usages explicitly declared by the leaf certificate.
    pub fn usage(&self) -> ExtendedKeyUsage<'static> {
        let Some(cert) = self.leaf_cert() else {
            return NO_USAGE;
        };
        match cert.extended_key_usage() {
            Ok(Some(eku)) => ExtendedKeyUsage { other: eku.value.other.iter().map(|oid| oid.to_owned()).collect(), ..*eku.value },
            Ok(None) | Err(_) => NO_USAGE,
        }
    }

    /// DHTTP sequence from the leaf subject key identifier, or zero if unavailable.
    pub fn sequence(&self) -> VarInt {
        self.subject_id().0
    }

    pub fn leaf_cert(&self) -> Option<X509Certificate<'_>> {
        let (rest, cert) = parse_x509_certificate(self.cert.first()?).ok()?;
        rest.is_empty().then_some(cert)
    }

    pub fn cert_chain(&self) -> &[CertificateDer<'static>] {
        &self.cert
    }

    pub fn signing_key(&self) -> &Arc<dyn SigningKey> {
        &self.key
    }

    pub fn ocsp(&self) -> &[u8] {
        &self.ocsp
    }
}
