mod common;

use std::sync::{Arc, Barrier};

use qbase::endpoint::{Anonymous, Endpoint};
use qconnection::{ArcQuicEndpoint, QuicEndpointRegistry, Scopes};

struct UnusedScopes;

impl From<UnusedScopes> for Scopes {
    fn from(_: UnusedScopes) -> Self {
        panic!("anonymous listen must not process scopes");
    }
}

#[test]
fn anonymous_listen_is_unsupported_without_a_runtime() {
    let endpoints: [ArcQuicEndpoint; 3] = [Anonymous.into(), None::<Endpoint>.into(), None::<Arc<Endpoint>>.into()];
    for endpoint in endpoints {
        assert_eq!(endpoint.name(), None);
        assert!(endpoint.endpoint().is_none());
        let error = endpoint.listen(UnusedScopes, |_| panic!("anonymous endpoint cannot accept")).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert!(endpoint.scopes().is_none());
        endpoint.dismiss();
    }
}

#[test]
fn concurrent_registration_keeps_one_identity_until_explicit_dismissal() {
    let base = common::identity();
    let barrier = Barrier::new(4);
    let owners = std::thread::scope(|scope| {
        let threads = std::array::from_fn::<_, 4, _>(|_| {
            scope.spawn(|| {
                let identity = Endpoint::new("shared.test", base.cert_chain().to_vec(), base.signing_key().clone(), vec![]);
                barrier.wait();
                ArcQuicEndpoint::from(identity).endpoint().unwrap()
            })
        });
        threads.map(|thread| thread.join().unwrap())
    });
    let registered = QuicEndpointRegistry::global().get(Some("shared.test")).unwrap();
    for owner in owners {
        assert!(Arc::ptr_eq(&owner, &registered.endpoint().unwrap()));
    }
    registered.dismiss();
}

#[test]
fn the_first_identity_owns_the_name_until_dismissed() {
    let registry = QuicEndpointRegistry::global();
    let identity = common::identity();
    let replacement = Endpoint::new("LOCALHOST", identity.cert_chain().to_vec(), identity.signing_key().clone(), vec![]);
    let first = ArcQuicEndpoint::from(identity.clone());
    let handles: [ArcQuicEndpoint; 4] = [
        identity.as_ref().clone().into(),
        Some(identity.as_ref().clone()).into(),
        Some(identity.clone()).into(),
        replacement.clone().into(),
    ];
    let callback = Arc::new(());
    let weak = Arc::downgrade(&callback);
    first.listen(Scopes::ALL, move |_| drop(callback.clone())).unwrap();
    ArcQuicEndpoint::anonymous().listen(UnusedScopes, |_| panic!("cannot accept")).unwrap_err();
    for handle in &handles {
        assert_eq!(handle.name().as_deref(), Some("localhost"));
        assert!(Arc::ptr_eq(&identity, &handle.endpoint().unwrap()));
        assert_eq!(handle.scopes(), Some(Scopes::ALL));
    }

    first.dismiss();
    assert!(weak.upgrade().is_none());
    assert!(registry.get(Some("localhost")).is_none());
    assert!(handles[0].scopes().is_none());
    let new = ArcQuicEndpoint::from(replacement.clone());
    assert!(Arc::ptr_eq(&replacement, &new.endpoint().unwrap()));
    new.listen(Scopes::ALL, |_| {}).unwrap();
    assert_eq!(handles[0].listen(Scopes::ALL, |_| {}).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    for stale in handles {
        stale.dismiss();
    }
    assert!(registry.listener(Some("localhost")).is_some());
    new.dismiss();
    assert_eq!(Arc::strong_count(&replacement), 1);
}
