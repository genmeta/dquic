use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

use futures::future::poll_fn;
use qbase::{
    error::{ErrorKind, QuicError},
    frame::io::DEFAULT_ACK_DELAY_EXPONENT,
    handshake::ArcHandshakeDone,
    param::{ParameterId, Requirements},
    role::Role,
    sid::handy::ConsistentConcurrency,
    token::ArcTokenRegistry,
};
use qtransport::{
    keys::{ArcKeys, ArcOneRttKeys},
    packet::channel::RcvdPacket,
    space::{DataSpace, HandshakeSpace, InitialSpace},
};
use tokio::io::AsyncWriteExt;

use super::{any, interceptor::read_crypto_stream_to_interceptor};
use crate::{
    ArcParameters, CloseReason, DataStreams, Error, Interceptor, Paths, ServerRegistry,
    recv::{receive_1rtt_pkt_and_deliver_frames, recv_ih_pkt_and_deliver_frames},
    tls::{read_space_to_tls, read_tls_to_space},
};

/// Select a listening server from an already routed Initial, then grow the connection.
/// The caller runs [`crate::recv::tick`] alongside this future.
#[allow(clippy::too_many_arguments)]
pub async fn server_growing(initial_space: Arc<InitialSpace>, rcvd_pkt: RcvdPacket, paths: Arc<Paths>, token: ArcTokenRegistry) -> Error {
    let progress = &paths.progress;
    let terminator = paths.terminator.clone();
    let reliable_frames = paths.reliable_frames.clone();
    let cid_registry = &paths.cid_registry;
    let scid = initial_space.initial_scid;
    let origin_dcid = cid_registry.local.origin_dcid();
    let hs_dcid = cid_registry.remote.apply_dcid();

    let hs_ack_delay_exp = Arc::new(AtomicU8::new(DEFAULT_ACK_DELAY_EXPONENT as u8));
    let recv = recv_ih_pkt_and_deliver_frames((rcvd_pkt.initial, hs_ack_delay_exp.clone(), None), initial_space.clone(), paths.clone());
    let interceptor = Interceptor::new();
    // Release the interceptor's read buffer as soon as ClientHello is complete.
    let feed = Box::pin(read_crypto_stream_to_interceptor(interceptor.clone(), initial_space.crypto.clone(), paths.clone()));

    let grow = async {
        let hello = any(interceptor.read(), terminator.clone()).await.and_then(std::convert::identity);
        let hello = match hello {
            Ok(hello) => hello,
            Err(reason) => {
                return terminator.close(reason.into(), paths.closing_pto()).await;
            }
        };
        let Some(server) = ServerRegistry::global().get(hello.server_name()) else {
            return terminator
                .close(
                    CloseReason::Internal(QuicError::with_default_fty(ErrorKind::ConnectionRefused, "no matching server is listening")),
                    paths.closing_pto(),
                )
                .await;
        };
        paths.idle_timer().set_local_timeout(server.server_parameters.get(ParameterId::MaxIdleTimeout), server.defer_idle_timeout);
        let (tls_ctx, client_parameters, server_parameters) =
            match server.spawn_connection_with(qtls::QuicVersion::V1, hello, scid, origin_dcid) {
                Ok(ready) => ready,
                Err(error) => {
                    tracing::warn!(%error, "QUIC server handshake failed");
                    return terminator.close(error.into(), paths.closing_pto()).await;
                }
            };
        terminator.register(Arc::new(tls_ctx.clone()));
        let scopes = server.scopes;
        let establish = async {
            let parameters = ArcParameters::new(Role::Server, client_parameters, server_parameters);
            let client_scid = poll_fn(|cx| hs_dcid.poll_borrow(cx)).await.expect("handshake CID is available");
            hs_dcid.refresh();
            parameters.authenticate_cids(Requirements::require_client(client_scid))?;
            paths.idle_timer().set_peer_timeout(parameters.negotiated_max_idle_timeout());
            let peer_ack_delay_exp = parameters.remote::<u64>(ParameterId::AckDelayExponent) as u32;
            hs_ack_delay_exp.store(peer_ack_delay_exp as u8, Ordering::Relaxed);
            cid_registry.local.set_limit(parameters.remote::<u64>(ParameterId::ActiveConnectionIdLimit))?;
            cid_registry.remote.set_limit(parameters.local(ParameterId::ActiveConnectionIdLimit));

            let hs_keys = tls_ctx.read_keys().await?;
            let hs_space = Arc::new(HandshakeSpace::new(scid, ArcKeys::from(hs_keys), progress.facts(), paths.mpbuf_states.clone()));
            let _ = progress.install_handshake(hs_space.clone());

            tokio::spawn(read_space_to_tls(tls_ctx.clone(), hs_space.as_ref(), paths.clone()));
            tokio::spawn(recv_ih_pkt_and_deliver_frames(
                (rcvd_pkt.handshake, hs_ack_delay_exp, Some(scopes)),
                hs_space.clone(),
                paths.clone(),
            ));

            let keys = ArcOneRttKeys::from(tls_ctx.read_keys().await?);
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
            let puncher = paths.puncher.clone();
            puncher.set_candidate_limits(
                parameters.local(ParameterId::ActiveCandidateLimit),
                parameters.remote(ParameterId::ActiveCandidateLimit),
            );

            for space in [&initial_space.space, &hs_space.0] {
                let flight = tls_ctx.read_msg_at(space.epoch).await?;
                space
                    .crypto
                    .writer()
                    .write_all(&flight)
                    .await
                    .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
                while let Some(bytes) = tls_ctx.try_read_msg_at(space.epoch)? {
                    space
                        .crypto
                        .writer()
                        .write_all(&bytes)
                        .await
                        .map_err(|error| QuicError::with_default_fty(ErrorKind::Internal, error.to_string()))?;
                }
            }

            for space in [&initial_space.space, &hs_space.0] {
                tokio::spawn(read_tls_to_space(tls_ctx.clone(), space, paths.clone()));
            }
            tokio::spawn(read_tls_to_space(tls_ctx.clone(), data_space.as_ref(), paths.clone()));

            // Receiving Finished selects the handshake path before waking TLS.
            // Publish Data only after the peer Finished has been authenticated.
            let summary = tls_ctx.finished().await?;
            progress.on_tls_finished();
            progress.install_data(data_space.clone());
            let hs_done = ArcHandshakeDone::new_server(reliable_frames.clone());
            tokio::spawn(read_space_to_tls(tls_ctx.clone(), data_space.as_ref(), paths.clone()));
            tokio::spawn(receive_1rtt_pkt_and_deliver_frames(
                (rcvd_pkt.one_rtt, peer_ack_delay_exp, Some(scopes)),
                data_space.clone(),
                paths.clone(),
                token,
                hs_done.clone(),
            ));
            hs_done.done();

            let local = summary.local.ok_or_else(|| QuicError::with_default_fty(ErrorKind::Crypto(120), "server identity is missing"))?;
            progress.on_handshake_done(&paths);

            Ok::<_, Error>((
                (summary.remote, local, qtransport::ArcConnection::new(summary.alpn.unwrap_or_default(), data_space, paths.clone())),
                puncher,
            ))
        };
        let result = any(establish, terminator.clone()).await.and_then(std::convert::identity);

        let (connection, puncher) = match result {
            Ok(connection) => connection,
            Err(reason) => {
                tracing::warn!(error = %reason, "QUIC server handshake failed");
                return terminator.close(reason.into(), paths.closing_pto()).await;
            }
        };

        // Keep Paths alive until observation stops applying address events.
        let (sender, candidates) = tokio::sync::mpsc::unbounded_channel();
        qprotocol::ArcAddrBook::global().attach_puncher(sender);
        let _observer = puncher.observe_candidates(candidates, scopes, {
            let paths = paths.clone();
            async move {
                paths.terminator.clone().await;
                drop(paths);
            }
        });
        (server.accept_cb)(connection);
        terminator.await
    };

    let facts = progress.facts();
    let mut joined = std::pin::pin!(async { tokio::join!(biased; recv, feed, grow).2 });
    poll_fn(|cx| {
        let result = joined.as_mut().poll(cx);
        // Coalesce any CRYPTO produced this poll without waiting for a missing ClientHello fragment.
        if !facts.can_send() && (facts.has_received_initial() || result.is_ready()) {
            facts.allow_send();
            paths.wake_all_to_send();
        }
        result
    })
    .await
}
