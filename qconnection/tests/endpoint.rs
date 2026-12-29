mod common;

use std::{sync::Arc, time::Duration};

use qbase::endpoint::{Anonymous, Endpoint};
use qconnection::{QuicEndpoint, Scopes, ServerRegistry};

struct UnusedScopes;

impl From<UnusedScopes> for Scopes {
    fn from(_: UnusedScopes) -> Self {
        panic!("anonymous listen must not process scopes");
    }
}

#[test]
fn anonymous_listen_is_a_noop_without_a_runtime() {
    let endpoints: [QuicEndpoint; 3] = [Anonymous.into(), None::<Endpoint>.into(), None::<Arc<Endpoint>>.into()];
    for endpoint in endpoints {
        assert_eq!(endpoint.name(), None);
        assert!(endpoint.endpoint().is_none());
        endpoint.listen(UnusedScopes, |_| panic!("anonymous endpoint cannot accept")).unwrap();
    }
}

#[tokio::test]
async fn converted_identities_listen_and_anonymous_listen_preserves_the_listener() {
    let identity = common::identity();
    let shared = QuicEndpoint::from(identity.clone());
    assert!(Arc::ptr_eq(&identity, &shared.endpoint().unwrap()));
    let endpoints: [QuicEndpoint; 4] =
        [identity.as_ref().clone().into(), Some(identity.as_ref().clone()).into(), shared, Some(identity).into()];
    for mut endpoint in endpoints {
        assert_eq!(endpoint.name(), Some("localhost"));
        endpoint.listen(Scopes::ALL, |_| {}).unwrap();
        let registered = ServerRegistry::global().get(Some("localhost")).unwrap();
        let anonymous: QuicEndpoint = Anonymous.into();
        anonymous.listen(UnusedScopes, |_| panic!("cannot accept")).unwrap();
        assert!(Arc::ptr_eq(&registered, &ServerRegistry::global().get(Some("localhost")).unwrap(),));
        endpoint.keep_alive(Duration::ZERO);
        assert_eq!(registered.defer_idle_timeout, Duration::from_secs(60));
        endpoint.listen(Scopes::ALL, |_| {}).unwrap();
        assert_eq!(ServerRegistry::global().get(Some("localhost")).unwrap().defer_idle_timeout, Duration::ZERO);
        ServerRegistry::global().remove("localhost");
    }
}
