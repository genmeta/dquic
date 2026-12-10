use std::{sync::Arc, time::Duration};

use qbase::{cid::ConnectionId, handshake::HandshakeFacts};
use qtransport::{
    ArcLocalCids, ArcReliableFrames, ArcRemoteCids, CidRegistry, Paths, Role,
    keys::ArcKeys,
    packet::channel,
    router::QuicRouter,
    space::{DataSpace, InitialSpace},
};

/// Own a Data space and its terminator without starting path sending tasks.
pub(crate) fn paths(data_space: &Arc<DataSpace>, role: Role) -> Arc<Paths> {
    let facts = Arc::new(HandshakeFacts::with_role(role));
    facts.quit_mp_replaying();
    let odcid = ConnectionId::from_slice(b"original");
    let keys =
        qtls::default_provider().cipher_suites.iter().find_map(|suite| suite.tls13().and_then(|suite| suite.quic_suite())).unwrap().keys(
            odcid.as_ref(),
            if role == Role::Client {
                tls_backend::Side::Client
            } else {
                tls_backend::Side::Server
            },
            tls_backend::quic::Version::V1,
        );
    let mpbuf_states = qrecovery::mphs::ArcMultiBufMap::new();
    let initial = Arc::new(InitialSpace::new(
        data_space.initial_scid,
        ArcKeys::new(Arc::new(keys.into())),
        None,
        facts.clone(),
        mpbuf_states.clone(),
    ));
    // CID construction queues NEW_CONNECTION_ID; keep it out of the Data packet fixture.
    let reliable = ArcReliableFrames::with_capacity(0);
    let router = Arc::new(QuicRouter::new());
    let (inbox, _) = channel::new();
    let local = ArcLocalCids::new(role, odcid, data_space.initial_scid, router.registry_on_issuing_scid(inbox, reliable.clone()));
    let remote = match role {
        Role::Client => ArcRemoteCids::client(odcid, reliable.clone()),
        Role::Server => ArcRemoteCids::server(odcid, reliable.clone()),
    };
    let paths = Paths::new(initial, facts, mpbuf_states, CidRegistry::new(local, remote), reliable, Duration::ZERO, Duration::ZERO);
    paths.progress.install_data(data_space.clone());
    paths.terminator.register(Arc::new(data_space.streams.clone()));
    paths
}
