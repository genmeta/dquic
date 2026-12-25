use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

use futures::{StreamExt, future::poll_fn};
use qbase::{
    error::{ErrorKind, QuicError},
    frame::io::DEFAULT_ACK_DELAY_EXPONENT,
    handshake::ArcHandshakeDone,
    net::{addr::EndpointAddr, route::Pathway},
    param::{ClientParameters, ParameterId, Requirements},
    role::Role,
    sid::handy::ConsistentConcurrency,
    token::ArcTokenRegistry,
};
use qprotocol::ArcAddrBook;
use qtransport::{
    keys::{ArcKeys, ArcOneRttKeys},
    packet::channel::RcvdPacket,
    space::{DataSpace, HandshakeSpace, InitialSpace},
};

use super::any;
use crate::{
    ArcParameters, Connected, DataStreams, Error, Paths, TlsContext,
    recv::{receive_1rtt_pkt_and_deliver_frames, recv_ih_pkt_and_deliver_frames},
    tls::{read_space_to_tls, read_tls_to_space},
};

/// Grow an already routed client and discover paths from the DNS result stream.
/// DNS discovery runs independently; the last Paths owner performs resource cleanup.
/// The caller runs [`crate::recv::tick`] alongside this future.
#[allow(clippy::too_many_arguments)]
pub async fn client_growing(
    initial_space: Arc<InitialSpace>,
    server_name: String,
    client_params: ClientParameters,
    paths: Arc<Paths>,
    rcvd_pkt: RcvdPacket,
    tls_context: TlsContext,
    token_registry: ArcTokenRegistry,
    established: impl FnOnce(Result<Connected, Error>),
) -> Error {
    let progress = &paths.progress;
    let terminator = paths.terminator.clone();
    terminator.register(Arc::new(tls_context.clone()));

    let reliable_frames = paths.reliable_frames.clone();
    let cid_registry = &paths.cid_registry;
    let scid = initial_space.initial_scid;
    let odcid = cid_registry.local.origin_dcid();
    cid_registry.remote.set_limit(client_params.get(ParameterId::ActiveConnectionIdLimit));
    let hs_dcid = cid_registry.remote.apply_dcid();

    tokio::spawn({
        let paths = paths.clone();
        let terminator = terminator.clone();
        let service = qdns::NameService::get();
        async move {
            if let Err(error) = resolve_name_and_match_path(&paths, service, &server_name).await {
                terminator.close(error.into(), paths.closing_pto());
            }
        }
    });
    tokio::spawn(read_tls_to_space(tls_context.clone(), initial_space.as_ref(), paths.clone()));
    tokio::spawn(read_space_to_tls(tls_context.clone(), initial_space.as_ref(), paths.clone()));
    let hs_ack_delay_exp = Arc::new(AtomicU8::new(DEFAULT_ACK_DELAY_EXPONENT as u8));
    tokio::spawn(recv_ih_pkt_and_deliver_frames((rcvd_pkt.initial, hs_ack_delay_exp.clone(), None), initial_space.clone(), paths.clone()));

    let result = {
        let establish = async {
            let handshake_keys = tls_context.read_keys().await?;
            let hs_space = Arc::new(HandshakeSpace::new(scid, ArcKeys::from(handshake_keys), progress.facts(), paths.mpbuf_states.clone()));
            assert!(progress.install_handshake(hs_space.clone()), "first Handshake key installation");
            let server_scid = poll_fn(|cx| hs_dcid.poll_borrow(cx)).await.expect("handshake CID is available");
            hs_dcid.refresh();

            tokio::spawn(read_tls_to_space(tls_context.clone(), hs_space.as_ref(), paths.clone()));
            tokio::spawn(read_space_to_tls(tls_context.clone(), hs_space.as_ref(), paths.clone()));
            tokio::spawn(recv_ih_pkt_and_deliver_frames(
                (rcvd_pkt.handshake, hs_ack_delay_exp.clone(), None),
                hs_space.clone(),
                paths.clone(),
            ));

            let parameters =
                ArcParameters::new(Role::Client, Arc::new(client_params), Arc::new(tls_context.read_server_parameters().await?));
            parameters.authenticate_cids(Requirements::require_server(server_scid, odcid))?;
            paths.idle_timer().set_peer_timeout(parameters.negotiated_max_idle_timeout());
            let peer_ack_delay_exp = parameters.remote::<u64>(ParameterId::AckDelayExponent) as u32;
            hs_ack_delay_exp.store(peer_ack_delay_exp as u8, Ordering::Relaxed);
            cid_registry.local.set_limit(parameters.remote::<u64>(ParameterId::ActiveConnectionIdLimit))?;
            let keys = ArcOneRttKeys::from(tls_context.read_keys().await?);
            let concurrency = Box::new(ConsistentConcurrency::new(
                parameters.local(ParameterId::InitialMaxStreamsBidi),
                parameters.local(ParameterId::InitialMaxStreamsUni),
            ));
            let streams = DataStreams::new(parameters.clone(), concurrency, reliable_frames.clone(), paths.metrics.clone());
            terminator.register(Arc::new(streams.clone()));
            let data_space = Arc::new(DataSpace::new(
                scid,
                keys,
                streams,
                reliable_frames.clone(),
                parameters.local::<u64>(ParameterId::AckDelayExponent) as u32,
                progress.facts(),
                paths.mpbuf_states.clone(),
            ));
            progress.install_data(data_space.clone());
            let puncher = paths.puncher.clone();
            puncher.set_candidate_limits(
                parameters.local(ParameterId::ActiveCandidateLimit),
                parameters.remote(ParameterId::ActiveCandidateLimit),
            );

            let hs_done = ArcHandshakeDone::new_client();
            tokio::spawn(receive_1rtt_pkt_and_deliver_frames(
                (rcvd_pkt.one_rtt, peer_ack_delay_exp, None),
                data_space.clone(),
                paths.clone(),
                token_registry,
                hs_done.clone(),
            ));

            tokio::spawn(read_tls_to_space(tls_context.clone(), data_space.as_ref(), paths.clone()));
            tokio::spawn(read_space_to_tls(tls_context.clone(), data_space.as_ref(), paths.clone()));

            let summary = tls_context.finished().await?;
            progress.on_tls_finished();
            let remote_authority =
                summary.remote.ok_or_else(|| QuicError::with_default_fty(ErrorKind::Crypto(120), "server identity is missing"))?;

            Ok::<_, Error>((
                (
                    summary.local,
                    remote_authority,
                    qtransport::ArcConnection::new(summary.alpn.unwrap_or_default(), data_space, paths.clone()),
                ),
                hs_done,
                puncher,
            ))
        };
        any(establish, terminator.clone()).await.and_then(std::convert::identity)
    };

    let (connected, handshake_done, puncher) = match result {
        Ok(established_connection) => established_connection,
        Err(reason) => {
            established(Err(reason.clone()));
            return terminator.close(reason.into(), paths.closing_pto()).await;
        }
    };
    established(Ok(connected));

    tokio::select! {
        biased;
        reason = terminator.clone() => reason,
        () = handshake_done => {
            progress.on_handshake_done(&paths);
            // Keep Paths alive until observation stops applying address events.
            let (sender, candidates) = tokio::sync::mpsc::unbounded_channel();
            ArcAddrBook::global().attach_puncher(sender);
            let _observer = puncher.observe_candidates(
                candidates,
                crate::Scopes::ALL,
                {
                    let paths = paths.clone();
                    async move {
                        paths.terminator.clone().await;
                        drop(paths);
                    }
                },
            );
            terminator.clone().await
        }
    }
}

/// Create paths from matching DNS records; Paths owns subsequent transport failures.
pub(crate) async fn resolve_name_and_match_path(
    paths: &Arc<Paths>,
    resolver: Arc<dyn qdns::Resolve>,
    server_name: &str,
) -> Result<(), Error> {
    let addresses = ArcAddrBook::global();
    let mut had_path = !paths.entries.lock().unwrap().is_empty();
    let error = match resolver.lookup(server_name, "", None).await {
        Ok(mut records) => {
            while let Some((source, peer)) = records.next().await {
                match source {
                    qdns::Source::Mdns { nic_ip } => {
                        if let Some(bound) = addresses.mdns_query(nic_ip) {
                            let local = EndpointAddr::direct(bound);
                            if local.can_connect_to(peer) {
                                paths.add_path(Pathway::new(local, peer));
                                had_path = true;
                            }
                        }
                    }
                    _ => {
                        for local in addresses.matches(peer) {
                            paths.add_path(Pathway::new(local, peer));
                            had_path = true;
                        }
                    }
                }
            }
            None
        }
        Err(error) => Some(error),
    };
    // Once a path has been created, its later failure belongs to Paths.
    if had_path || !paths.entries.lock().unwrap().is_empty() {
        return Ok(());
    }
    let reason = match error {
        Some(error) => format!("DNS lookup for {server_name} failed: {error}"),
        None => format!("DNS lookup for {server_name} ended without a usable path"),
    };
    Err(QuicError::with_default_fty(ErrorKind::NoViablePath, reason).into())
}
