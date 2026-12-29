mod common;

use std::sync::Arc;

use qbase::endpoint::Endpoint;
use qconnection::{ArcQuicEndpoint, QuicEndpointRegistry, Scopes};

#[test]
fn missing_server_name_requires_exactly_one_listener() {
    let registry = QuicEndpointRegistry::global();
    let anonymous = ArcQuicEndpoint::anonymous();
    assert!(registry.get(None).unwrap().endpoint().is_none());
    let first = common::quic_endpoint();
    let identity = first.endpoint().unwrap();
    let other = Endpoint::new("other.test", identity.cert_chain().to_vec(), identity.signing_key().clone(), identity.ocsp().to_vec());
    let second = ArcQuicEndpoint::from(other);
    assert!(registry.get(Some("LOCALHOST")).is_some());
    assert!(registry.get(Some("other.test")).is_some());
    assert!(registry.listener(None).is_none());
    assert!(registry.listener(Some("localhost")).is_none());

    first.listen(Scopes::ALL, |_| {}).unwrap();
    assert!(Arc::ptr_eq(&identity, &registry.listener(None).unwrap().endpoint().unwrap()));
    assert!(registry.listener(Some("unknown.test")).is_none());
    assert!(registry.listener(Some("other.test")).is_none());

    second.listen(Scopes::ALL, |_| {}).unwrap();
    assert!(registry.listener(None).is_none());
    assert!(Arc::ptr_eq(&identity, &registry.listener(Some("LOCALHOST")).unwrap().endpoint().unwrap()));
    assert!(registry.listener(Some("other.test")).is_some());
    assert!(registry.listener(Some("unknown.test")).is_none());

    second.dismiss();
    assert!(Arc::ptr_eq(&identity, &registry.listener(None).unwrap().endpoint().unwrap()));
    first.dismiss();
    assert!(registry.listener(None).is_none());

    let stale: ArcQuicEndpoint = None::<Endpoint>.into();
    let shared: ArcQuicEndpoint = None::<Arc<Endpoint>>.into();
    shared.dismiss();
    assert!(registry.get(None).is_none());
    let replacement = ArcQuicEndpoint::anonymous();
    anonymous.dismiss();
    stale.dismiss();
    assert!(registry.get(None).is_some());
    replacement.dismiss();
    assert!(registry.get(None).is_none());
}
