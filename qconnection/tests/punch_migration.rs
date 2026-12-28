//! Real UDP regression for address discovery, punching, validation and path loss.
//! Keep this in its own test process: Dock, ArcAddrBook and the router are globals.
mod common;

use std::{sync::Arc, time::Duration};

use futures::FutureExt;
use qbase::{
    cid::{ConnectionId, GenUniqueCid},
    net::{
        NatType,
        addr::EndpointAddr,
        route::{Link, Pathway},
    },
    packet::{GetDcid, GetScid},
    param::{ClientParameters, ParameterId},
    role::Role,
    token::{ArcTokenRegistry, handy::NoopTokenRegistry},
};
use qconnection::{
    ArcConnection, ArcLocalCids, ArcReliableFrames, Error, Paths, Scope, ServerRegistry, TlsContext, client_growing, server_growing,
};
use qprotocol::{ArcAddrBook, Dock, EphemeralSocket, QuicProtocol, UdpSocket};
use qtransport::{StreamReader, StreamWriter, keys::ArcKeys, packet::channel, router::QuicRouter, space::InitialSpace};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{sleep, timeout},
};

const STEP_TIMEOUT: Duration = Duration::from_secs(3);
static MIGRATION_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Socket(Arc<UdpSocket>, Option<EphemeralSocket>);

impl Socket {
    fn new() -> Self {
        Dock::global().with_socket_factory(Arc::new(|addr| UdpSocket::bind(addr, crate::common::loopback_ifindex())));
        let owner = Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let socket = owner.socket().clone();
        Self(socket, Some(owner))
    }

    fn endpoint(&self) -> EndpointAddr {
        self.0.address().into()
    }

    fn publish(&self) {
        let bound = self.0.address();
        ArcAddrBook::global().add_sock_addr(bound);
        ArcAddrBook::global().add_candidate(Link::new(bound, bound), NatType::FullCone);
    }

    fn withdraw(&mut self) {
        ArcAddrBook::global().del_sock_addr(self.0.address());
        self.1.take();
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.withdraw();
    }
}

struct Peer {
    connection: ArcConnection,
    paths: Arc<Paths>,
    growing: JoinHandle<Error>,
}

impl Peer {
    async fn lifecycle_status(&mut self) -> String {
        if self.growing.is_finished() {
            format!("{:?}", (&mut self.growing).await)
        } else {
            "running".to_owned()
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        // Test cleanup also runs after a failed stage; none of this drives migration.
        self.connection.clone().close(0u32.into(), "migration test finished");
        self.paths.cid_registry.local.clear();
        common::retire_all(&self.paths);
        self.growing.abort();
    }
}

/// Use the production lifecycle while retaining read-only access to its paths.
async fn connect(server_socket: &Socket, mut parameters: ClientParameters, disable_server: bool) -> (Peer, Peer) {
    let (accepted, mut incoming) = mpsc::unbounded_channel();
    let mut endpoint = common::quic_endpoint();
    if disable_server {
        endpoint.set_parameters(Role::Server, ParameterId::EnableNatTraversal, false).unwrap();
    }
    endpoint
        .listen(Scope::Loopback, move |result| {
            accepted.send(result).unwrap();
        })
        .unwrap();
    let server = ServerRegistry::global().get(Some("localhost")).unwrap();
    let (created, mut server_state) = mpsc::unbounded_channel();
    QuicRouter::global().on_incoming(move |packet, pathway, link| {
        let odcid = *packet.dcid();
        let router = QuicRouter::global();
        let (inbox, received) = channel::new();
        let reliable = ArcReliableFrames::with_capacity(0);
        let registry = router.insert(odcid.into(), inbox.clone(), reliable.clone());
        let scid = registry.gen_unique_cid();
        let local_cids = ArcLocalCids::new(Role::Server, odcid, scid, registry);
        let facts = common::handshake_facts(Role::Server, true);
        let mpbuf_states = qrecovery::mphs::ArcMultiBufMap::new();
        let initial_space = Arc::new(InitialSpace::new(
            scid,
            ArcKeys::new(Arc::new(server.tls_server.initial_keys(qtls::QuicVersion::V1, odcid.as_ref()).unwrap())),
            None,
            facts.clone(),
            mpbuf_states.clone(),
        ));
        let paths = Paths::new(
            initial_space.clone(),
            facts,
            mpbuf_states,
            qconnection::CidRegistry::new(local_cids, qconnection::ArcRemoteCids::server(*packet.scid(), reliable.clone())),
            reliable,
        );

        assert!(inbox.try_send_initial(packet, pathway, link));
        let tick = qconnection::recv::tick(paths.clone());
        let growing = server_growing(initial_space, received, paths.clone(), ArcTokenRegistry::with_provider(Arc::new(NoopTokenRegistry)));
        let growing = tokio::spawn(async move { tokio::join!(growing, tick).0 });
        created.send((paths, growing)).unwrap();
    });

    let client = common::anonymous_client();
    let odcid = ConnectionId::random_gen(8);
    let reliable = ArcReliableFrames::with_capacity(0);
    let (inbox, received) = channel::new();
    let registry = QuicRouter::global().registry_on_issuing_scid(inbox, reliable.clone());
    let scid = registry.gen_unique_cid();
    parameters.set(ParameterId::InitialSourceConnectionId, scid).unwrap();
    let tls = TlsContext::client(&client, "localhost".try_into().unwrap(), &parameters).unwrap();
    let local_cids = ArcLocalCids::new(Role::Client, odcid, scid, registry);
    let facts = common::handshake_facts(Role::Client, true);
    let mpbuf_states = qrecovery::mphs::ArcMultiBufMap::new();
    let initial_space = Arc::new(InitialSpace::new(
        scid,
        ArcKeys::new(Arc::new(client.initial_keys(qtls::QuicVersion::V1, odcid.as_ref()).unwrap())),
        None,
        facts.clone(),
        mpbuf_states.clone(),
    ));
    let paths = Paths::new(
        initial_space.clone(),
        facts,
        mpbuf_states,
        qconnection::CidRegistry::new(local_cids, qconnection::ArcRemoteCids::client(odcid, reliable.clone())),
        reliable,
    );

    let (deliver, connected) = oneshot::channel();
    let tick = qconnection::recv::tick(paths.clone());
    let growing = client_growing(
        initial_space,
        format!("localhost:{}", server_socket.0.address().port()),
        parameters,
        paths.clone(),
        received,
        tls,
        ArcTokenRegistry::with_sink("localhost".into(), Arc::new(NoopTokenRegistry)),
        move |result| {
            let _ = deliver.send(result);
        },
    );
    let growing = tokio::spawn(async move { tokio::join!(growing, tick).0 });
    let client_connection = timeout(STEP_TIMEOUT, connected).await.expect("stage 1: client handshake timed out").unwrap().unwrap().2;
    let server_connection = timeout(STEP_TIMEOUT, incoming.recv()).await.expect("stage 1: server handshake timed out").unwrap().2;
    let (server_paths, server_growing) = server_state.recv().await.unwrap();
    (
        Peer { connection: client_connection, paths, growing },
        Peer { connection: server_connection, paths: server_paths, growing: server_growing },
    )
}

async fn wait_for(mut ready: impl FnMut() -> bool) -> bool {
    timeout(STEP_TIMEOUT, async {
        while !ready() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

fn describe(paths: &Paths) -> String {
    paths
        .entries
        .lock()
        .unwrap()
        .values()
        .map(|path| format!("{:?}: validated={}, retired={}", path.pathway, path.validation.is_validated(), path.validation.is_cancelled()))
        .collect::<Vec<_>>()
        .join("; ")
}

async fn write_counted(writer: &mut StreamWriter, bytes: &[u8], count: &mut usize) -> std::io::Result<()> {
    while *count < bytes.len() {
        let n = AsyncWriteExt::write(writer, &bytes[*count..]).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        *count += n;
    }
    Ok(())
}

async fn read_counted(reader: &mut StreamReader, bytes: &mut [u8], count: &mut usize) -> std::io::Result<()> {
    while *count < bytes.len() {
        let n = reader.read(&mut bytes[*count..]).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        *count += n;
    }
    Ok(())
}

async fn echo(client: &mut (StreamReader, StreamWriter), server: &mut (StreamReader, StreamWriter), payload: &[u8]) -> Result<(), String> {
    let (mut client_written, mut server_read, mut server_written, mut client_read) = (0, 0, 0, 0);
    let result = timeout(STEP_TIMEOUT, async {
        let request = async {
            write_counted(&mut client.1, payload, &mut client_written).await?;
            let mut echoed = vec![0; payload.len()];
            read_counted(&mut client.0, &mut echoed, &mut client_read).await?;
            assert_eq!(echoed, payload);
            Ok::<_, std::io::Error>(())
        };
        let response = async {
            let mut received = vec![0; payload.len()];
            read_counted(&mut server.0, &mut received, &mut server_read).await?;
            assert_eq!(received, payload);
            write_counted(&mut server.1, &received, &mut server_written).await
        };
        tokio::try_join!(request, response)
    })
    .await;
    result.map_err(|_| format!("echo timed out: client wrote {client_written}, server read {server_read}, server wrote {server_written}, client read {client_read} of {} bytes", payload.len()))?
        .map(|_| ()).map_err(|error| error.to_string())
}

#[tokio::test]
async fn plain_and_opted_out_peers_can_transfer_and_close_with_candidates_present() {
    let _guard = MIGRATION_TESTS.lock().await;
    common::use_system_resolver();
    let mut plain = ClientParameters::new();
    let mut disabled = ClientParameters::default();
    disabled.set(ParameterId::EnableNatTraversal, false).unwrap();
    for (&id, value) in disabled.iter() {
        if !matches!(id, ParameterId::EnableNatTraversal | ParameterId::ActiveCandidateLimit) {
            plain.set(id, value.clone()).unwrap();
        }
    }
    for (params, disable_server, server_mode) in
        [(plain, false, None), (disabled, false, Some(false)), (ClientParameters::default(), true, Some(false))]
    {
        let server_socket = Socket::new();
        let client_socket = Socket::new();
        server_socket.publish();
        client_socket.publish();
        let (mut client, mut server) = connect(&server_socket, params, disable_server).await;
        assert!(wait_for(|| client.paths.progress.facts().is_handshake_done()).await);
        let (_, mut request) = client.connection.open_bi_stream().await.unwrap().unwrap();
        request.1.write_all(b"x").await.unwrap();
        let (_, mut response) = timeout(STEP_TIMEOUT, server.connection.accept_bi_stream()).await.unwrap().unwrap();
        response.0.read_exact(&mut [0]).await.unwrap();
        let extra = Socket::new();
        extra.publish();
        echo(&mut request, &mut response, b"ordinary QUIC").await.unwrap();
        assert_eq!(client.paths.puncher.wait_for_candidates().now_or_never(), Some(false));
        assert_eq!(server.paths.puncher.wait_for_candidates().now_or_never(), server_mode);
        for peer in [&client, &server] {
            assert!(peer.paths.entries.lock().unwrap().keys().all(|p| p.local() != extra.endpoint() && p.remote() != extra.endpoint()));
        }
        client.paths.terminator.terminate();
        server.paths.terminator.terminate();
        timeout(STEP_TIMEOUT, &mut client.growing).await.unwrap().unwrap();
        timeout(STEP_TIMEOUT, &mut server.growing).await.unwrap().unwrap();
        ServerRegistry::global().remove("localhost");
    }
}

#[tokio::test]
async fn added_address_punches_validates_and_keeps_the_stream_alive_after_old_socket_loss() {
    let _guard = MIGRATION_TESTS.lock().await;
    common::use_system_resolver();
    let server_socket = Socket::new();
    let old_socket = Socket::new();
    server_socket.publish();
    old_socket.publish();
    let (mut client, mut server) = connect(&server_socket, ClientParameters::default(), false).await;
    let old_route = Pathway::new(old_socket.endpoint(), server_socket.endpoint());
    assert!(
        wait_for(|| client.paths.progress.facts().is_handshake_done()
            && client.paths.entries.lock().unwrap().get(&old_route).is_some_and(|p| p.validation.is_validated()))
        .await,
        "stage 1: handshake confirmation missing"
    );
    let old_client_path = client.paths.entries.lock().unwrap().get(&old_route).cloned().unwrap();
    let old_server_path = server.paths.entries.lock().unwrap().get(&old_route.flip()).cloned().unwrap();
    let (_, mut client_stream) = client.connection.open_bi_stream().await.unwrap().unwrap();
    client_stream.1.write_all(b"open").await.unwrap();
    let (_, mut server_stream) = timeout(STEP_TIMEOUT, server.connection.accept_bi_stream()).await.unwrap().unwrap();
    let mut opening = [0; 4];
    server_stream.0.read_exact(&mut opening).await.unwrap();
    assert_eq!(&opening, b"open");
    echo(&mut client_stream, &mut server_stream, b"before migration").await.unwrap();

    // Only publish a new address. The test must not manually wire observe_candidates,
    // call on_local_added/start_validation, or mark the new Path as validated.
    let new_socket = Socket::new();
    let new_route = Pathway::new(new_socket.endpoint(), server_socket.endpoint());
    new_socket.publish();
    let punched = wait_for(|| {
        client.paths.entries.lock().unwrap().contains_key(&new_route)
            && server.paths.entries.lock().unwrap().contains_key(&new_route.flip())
    })
    .await;
    if !punched {
        panic!(
            "stage 2: publishing the address did not create the punched path\nclient: {}; lifecycle: {}\nserver: {}; lifecycle: {}",
            describe(&client.paths),
            client.lifecycle_status().await,
            describe(&server.paths),
            server.lifecycle_status().await
        );
    }
    assert!(
        wait_for(|| client.paths.entries.lock().unwrap().get(&new_route).is_some_and(|p| p.validation.is_validated())
            && server.paths.entries.lock().unwrap().get(&new_route.flip()).is_some_and(|p| p.validation.is_validated()))
        .await,
        "stage 3: new path validation did not complete\nclient: {}\nserver: {}",
        describe(&client.paths),
        describe(&server.paths)
    );

    // Remove the old socket, not the Path. Its sender must detect the failure itself.
    drop(old_socket);
    assert!(wait_for(|| Dock::global().find_socket(old_route.local().addr()).is_none()).await);
    assert!(QuicProtocol::global().find_socket(old_route.local()).is_none());
    assert!(Dock::global().find_socket(old_route.local().addr()).is_none());
    let payload: Vec<_> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    if let Err(error) = echo(&mut client_stream, &mut server_stream, &payload).await {
        panic!(
            "stage 4: {error}\nclient: {}\nserver: {}\nold paths: {:?}/{:?}",
            describe(&client.paths),
            describe(&server.paths),
            old_client_path.validation.is_cancelled(),
            old_server_path.validation.is_cancelled()
        );
    }
    assert!(
        wait_for(|| old_client_path.validation.is_cancelled()).await,
        "stage 4: the old client sender did not retire its unusable path"
    );
    assert!(client.paths.entries.lock().unwrap().get(&new_route).is_some_and(|p| p.validation.is_validated()));
    assert!(server.paths.entries.lock().unwrap().get(&new_route.flip()).is_some_and(|p| p.validation.is_validated()));
    ServerRegistry::global().remove("localhost");
}
