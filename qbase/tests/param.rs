#[path = "param/io.rs"]
mod io;

use std::{sync::Arc, time::Duration};

use qbase::{
    cid::ConnectionId,
    error::{ErrorKind, QuicError},
    frame::FrameType,
    param::*,
    role::Role,
};

#[test]
fn local_defaults_advertise_usable_flow_control_and_idle_timeout() {
    fn check<R>(params: &core::Parameters<R>) {
        for (id, expected) in [
            (ParameterId::MaxUdpPayloadSize, 1536),
            (ParameterId::InitialMaxStreamsBidi, 100),
            (ParameterId::InitialMaxStreamsUni, 100),
            (ParameterId::InitialMaxData, 1 << 20),
            (ParameterId::InitialMaxStreamDataBidiLocal, 1 << 20),
            (ParameterId::InitialMaxStreamDataBidiRemote, 1 << 20),
            (ParameterId::InitialMaxStreamDataUni, 1 << 20),
            (ParameterId::ActiveConnectionIdLimit, 10),
            (ParameterId::ActiveCandidateLimit, 64),
        ] {
            assert!(params.contains(id), "{id:?} must be advertised");
            assert_eq!(params.get::<u64>(id), expected);
        }
        assert_eq!(params.get::<Duration>(ParameterId::MaxIdleTimeout), Duration::from_secs(60));
        assert!(params.get::<bool>(ParameterId::EnableNatTraversal));
        assert!(!params.contains(ParameterId::InitialSourceConnectionId));
    }
    check(&ClientParameters::default());
    check(&ServerParameters::default());
}

#[test]
fn absent_peer_parameters_keep_protocol_defaults() {
    fn check<R>(params: &core::Parameters<R>) {
        assert!(!params.contains(ParameterId::MaxUdpPayloadSize));
        assert_eq!(params.get::<u64>(ParameterId::MaxUdpPayloadSize), 65527);
        assert!(!params.contains(ParameterId::InitialMaxData));
        assert_eq!(params.get::<u64>(ParameterId::InitialMaxData), 0);
        assert_eq!(params.get::<u64>(ParameterId::InitialMaxStreamsBidi), 0);
        assert_eq!(params.get::<u64>(ParameterId::ActiveConnectionIdLimit), 2);
        assert_eq!(params.get::<u64>(ParameterId::ActiveCandidateLimit), 2);
        assert!(!params.get::<bool>(ParameterId::EnableNatTraversal));
        assert_eq!(params.get::<Duration>(ParameterId::MaxIdleTimeout), Duration::ZERO);
    }
    check(&ClientParameters::parse_from_bytes(&[15, 0]).unwrap());
    check(&ServerParameters::parse_from_bytes(&[0, 0, 15, 0]).unwrap());
    check(&ServerParameters::try_from_remembered_bytes(&[]).unwrap());
}

fn parameter_sets() -> (ClientParameters, ServerParameters) {
    let mut client = ClientParameters::default();
    client.set(ParameterId::InitialSourceConnectionId, ConnectionId::from_slice(b"client")).unwrap();
    client.set(ParameterId::InitialMaxData, 11u32).unwrap();
    let mut server = ServerParameters::default();
    server.set(ParameterId::InitialSourceConnectionId, ConnectionId::from_slice(b"server")).unwrap();
    server.set(ParameterId::OriginalDestinationConnectionId, ConnectionId::from_slice(b"origin")).unwrap();
    server.set(ParameterId::InitialMaxData, 22u32).unwrap();
    (client, server)
}

fn parameters(role: Role) -> ArcParameters {
    let (client, server) = parameter_sets();
    ArcParameters::new(role, Arc::new(client), Arc::new(server))
}

fn requirements(role: Role, initial_scid: ConnectionId) -> Requirements {
    match role {
        Role::Client => Requirements::require_server(initial_scid, ConnectionId::from_slice(b"origin")),
        Role::Server => Requirements::require_client(initial_scid),
    }
}

#[test]
fn both_parameter_sets_are_immediately_available_for_both_roles() {
    for role in [Role::Client, Role::Server] {
        let params = parameters(role);
        assert_eq!(params.client().get::<u64>(ParameterId::InitialMaxData), 11);
        assert_eq!(params.server().get::<u64>(ParameterId::InitialMaxData), 22);
        let expected = if role == Role::Client {
            (11, 22)
        } else {
            (22, 11)
        };
        assert_eq!((params.local::<u64>(ParameterId::InitialMaxData), params.remote::<u64>(ParameterId::InitialMaxData)), expected);
        assert!(params.remembered().is_none());
    }
}

#[test]
fn requirements_can_be_prepared_before_parameters() {
    for (role, cid) in [(Role::Client, b"server"), (Role::Server, b"client")] {
        let requirements = requirements(role, ConnectionId::from_slice(cid));
        let params = parameters(role);
        assert_eq!(params.authenticate_cids(requirements), Ok(()));
        assert_eq!(params.clone().authenticate_cids(requirements), Ok(()));
    }
}

#[test]
fn initial_cid_mismatches_return_transport_parameter_errors() {
    for role in [Role::Client, Role::Server] {
        let requirements = requirements(role, ConnectionId::from_slice(b"wrong"));
        let params = parameters(role);
        let reason = if role == Role::Client {
            "Initial Source Connection ID from server mismatch"
        } else {
            "Initial Source Connection ID from client mismatch"
        };
        assert_eq!(
            params.authenticate_cids(requirements),
            Err(QuicError::new(ErrorKind::TransportParameter, FrameType::Crypto.into(), reason))
        );
    }
}

#[test]
fn requirements_must_match_the_endpoint_role() {
    for role in [Role::Client, Role::Server] {
        let wrong_role = if role == Role::Client {
            Role::Server
        } else {
            Role::Client
        };
        let requirements = requirements(
            wrong_role,
            ConnectionId::from_slice(if wrong_role == Role::Client {
                b"server"
            } else {
                b"client"
            }),
        );
        let params = parameters(role);
        assert!(params.authenticate_cids(requirements).is_err());
    }
}

#[test]
fn remembered_parameters_survive_authentication_and_cloning() {
    let requirements = requirements(Role::Client, ConnectionId::from_slice(b"server"));
    let remembered = Arc::new(ServerParameters::default());
    let params = parameters(Role::Client).with_remembered(Some(remembered.clone()));
    assert_eq!(params.authenticate_cids(requirements), Ok(()));
    let cloned = params.clone();
    assert!(Arc::ptr_eq(params.remembered().unwrap(), &remembered));
    assert!(Arc::ptr_eq(cloned.remembered().unwrap(), &remembered));
    assert_eq!(params.remote::<u64>(ParameterId::InitialMaxData), 22);
    assert!(params.with_remembered(None).remembered().is_none());
}

#[test]
fn get_returns_defaults_and_try_get_preserves_absence() {
    let mut params = ClientParameters::new();
    assert_eq!(params.get::<u64>(ParameterId::InitialMaxData), 0);
    assert!(!params.get::<bool>(ParameterId::DisableActiveMigration));
    assert_eq!(params.try_get::<ConnectionId>(ParameterId::InitialSourceConnectionId), None);

    let scid = ConnectionId::from_slice(b"client");
    params.set(ParameterId::InitialSourceConnectionId, scid).unwrap();
    assert_eq!(params.get::<ConnectionId>(ParameterId::InitialSourceConnectionId), scid);
}

#[test]
fn test_validate_remote_params() {
    // Test invalid max_udp_payload_size
    assert_eq!(
        ClientParameters::parse_from_bytes(&[
            1, 1, 0, // max_idle_timeout
            3, 2, 0x43, 0xE8, // max_udp_payload_size: 1000
            4, 1, 0, // initial_max_data
            5, 1, 0, // initial_max_stream_data_bidi_local
            6, 1, 0, // initial_max_stream_data_bidi_remote
            7, 1, 0, // initial_max_stream_data_uni
            8, 1, 0, // initial_max_streams_bidi
            9, 1, 0, // initial_max_streams_uni
            10, 1, 3, // ack_delay_exponent
            11, 1, 25, // max_ack_delay
            14, 1, 2, // active_connection_id_limit
            15, 0, // initial_source_connection_id
            32, 4, 128, 0, 255, 255, // max_datagram_frame_size
        ]),
        Err(QuicError::new(
            ErrorKind::TransportParameter,
            FrameType::Crypto.into(),
            "MaxUdpPayloadSize's value 1000 is out of bounds 1200..=65527",
        ))
    );
}

#[test]
fn missing_initial_cids_return_errors_instead_of_panicking() {
    for role in [Role::Client, Role::Server] {
        let requirements = requirements(role, ConnectionId::default());
        let (mut client, mut server) = parameter_sets();
        match role {
            Role::Client => server = ServerParameters::default(),
            Role::Server => client = ClientParameters::default(),
        }
        let params = ArcParameters::new(role, Arc::new(client), Arc::new(server));
        assert!(params.authenticate_cids(requirements).is_err());
    }
}

#[test]
fn original_dcid_requires_an_independent_matching_observation() {
    let requirements = Requirements::require_server(ConnectionId::from_slice(b"server"), ConnectionId::from_slice(b"wrong"));
    let params = parameters(Role::Client);
    assert_eq!(
        params.authenticate_cids(requirements),
        Err(QuicError::new(ErrorKind::TransportParameter, FrameType::Crypto.into(), "Original Destination Connection ID mismatch"))
    );

    let requirements = Requirements::require_server(ConnectionId::from_slice(b"server"), ConnectionId::from_slice(b"origin"));
    let (client, _) = parameter_sets();
    let mut server = ServerParameters::default();
    server.set(ParameterId::InitialSourceConnectionId, ConnectionId::from_slice(b"server")).unwrap();
    server.set(ParameterId::InitialMaxData, 22u32).unwrap();
    let params = ArcParameters::new(Role::Client, Arc::new(client), Arc::new(server));
    assert!(params.authenticate_cids(requirements).is_err());
}

#[test]
fn retry_cid_must_match_presence_and_value() {
    let retry = ConnectionId::from_slice(b"retry");
    for advertised in [None, Some(retry), Some(ConnectionId::from_slice(b"wrong"))] {
        for received_retry in [false, true] {
            let mut requirements = requirements(Role::Client, ConnectionId::from_slice(b"server"));
            if received_retry {
                requirements.retry_scid_from_server_need_equal(retry);
            }
            let (client, mut server) = parameter_sets();
            if let Some(cid) = advertised {
                server.set(ParameterId::RetrySourceConnectionId, cid).unwrap();
            }
            let params = ArcParameters::new(Role::Client, Arc::new(client), Arc::new(server));
            let expected = if advertised == received_retry.then_some(retry) {
                Ok(())
            } else {
                Err(QuicError::new(ErrorKind::TransportParameter, FrameType::Crypto.into(), "Retry Source Connection ID mismatch"))
            };
            assert_eq!(params.authenticate_cids(requirements), expected);
        }
    }
}

#[test]
fn idle_timeout_is_symmetric_and_uses_the_minimum_nonzero_value() {
    let short = Duration::from_secs(3);
    let long = Duration::from_secs(9);
    for role in [Role::Client, Role::Server] {
        for (client, server, expected) in [
            (Duration::ZERO, Duration::ZERO, Duration::MAX),
            (Duration::ZERO, short, short),
            (short, Duration::ZERO, short),
            (short, long, short),
            (long, short, short),
        ] {
            let (mut client_params, mut server_params) = parameter_sets();
            client_params.set(ParameterId::MaxIdleTimeout, client).unwrap();
            server_params.set(ParameterId::MaxIdleTimeout, server).unwrap();
            let params = ArcParameters::new(role, Arc::new(client_params), Arc::new(server_params));
            assert_eq!(params.negotiated_max_idle_timeout(), expected);
        }
    }
}

#[test]
fn traversal_flag_and_candidate_limit_are_encoded_independently() {
    let (mut client, mut server) = parameter_sets();
    for enabled in [false, true] {
        client.set(ParameterId::EnableNatTraversal, enabled).unwrap();
        server.set(ParameterId::EnableNatTraversal, enabled).unwrap();
        let mut buf = Vec::new();
        buf.put_parameters(&client);
        let peer = ClientParameters::parse_from_bytes(&buf).unwrap();
        assert_eq!(peer.get::<bool>(ParameterId::EnableNatTraversal), enabled);
        assert!(peer.contains(ParameterId::ActiveCandidateLimit));
        buf.clear();
        buf.put_parameters(&server);
        let peer = ServerParameters::parse_from_bytes(&buf).unwrap();
        assert_eq!(peer.get::<bool>(ParameterId::EnableNatTraversal), enabled);
        assert!(peer.contains(ParameterId::ActiveCandidateLimit));
    }
    let mut reduced = server.clone();
    reduced.set(ParameterId::ActiveCandidateLimit, 2u32).unwrap();
    assert!(server.is_0rtt_accepted(&reduced));
}

#[test]
fn traversal_flag_requires_an_empty_value() {
    assert!(ClientParameters::parse_from_bytes(&[0x80, 0x3d, 0x7e, 0x91, 1, 1, 15, 0]).is_err());
}

#[test]
fn active_candidate_limit_is_parsed_and_bounded() {
    // ID 0x3d7e90 as a 4-byte varint, one byte of value, then initial_source_connection_id.
    let params = ClientParameters::parse_from_bytes(&[0x80, 0x3d, 0x7e, 0x90, 1, 5, 15, 0]).unwrap();
    assert_eq!(params.get::<u64>(ParameterId::ActiveCandidateLimit), 5);
    assert!(ClientParameters::parse_from_bytes(&[0x80, 0x3d, 0x7e, 0x90, 1, 1, 15, 0]).is_err());
}
