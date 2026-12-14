mod support {
    pub mod data;
    pub mod path;
    pub mod paths;
    pub mod tls;
}
use std::sync::Arc;

use bytes::Bytes;
use qbase::error::AppError;
use qtransport::{ArcConnection, Error, Role};

#[tokio::test(start_paused = true)]
async fn transport_shares_stream_ids_and_termination_with_the_connection() {
    use qbase::sid::Dir;
    use qtransport::{StreamId, Transport};

    let data = support::data::data();
    let paths = support::paths::paths(&data, Role::Client);
    let connection = ArcConnection::new(Bytes::from_static(b"h3"), data, paths);
    assert_eq!(connection.role(), Role::Client);
    let (bi, _halves) = connection.open_bi().await.unwrap().unwrap();
    let (uni, _writer) = connection.open_uni().await.unwrap().unwrap();
    assert_eq!(bi, StreamId::new(Role::Client, Dir::Bi, 0));
    assert_eq!(uni, StreamId::new(Role::Client, Dir::Uni, 0));

    let mut accepting = std::pin::pin!(connection.accept_uni());
    assert!(futures::poll!(&mut accepting).is_pending());
    drop(Transport::close(&connection, 42u32.into(), "done"));
    let expected = Error::App(AppError::new(42u32.into(), "done"));
    assert_eq!(futures::poll!(&mut accepting).map(Result::err), std::task::Poll::Ready(Some(expected.clone())));
    assert_eq!(connection.accept_bi().await.err(), Some(expected.clone()));
    assert_eq!(connection.open_uni_stream().await.err(), Some(expected.clone()));
    assert_eq!(Transport::close(&connection, 99u32.into(), "later").await, expected);
}

#[tokio::test]
async fn explicit_key_updates_share_handshake_and_ack_authorization_with_the_data_space() {
    let data = support::data::data();
    let paths = support::paths::paths(&data, Role::Client);
    let connection = ArcConnection::new(Bytes::new(), data.clone(), paths);
    assert!(connection.update_keys().is_err(), "the handshake has not been confirmed");
    data.keys.allow_update();
    connection.update_keys().unwrap();
    assert!(data.keys.update().is_err(), "the connection must consume the Data space's update permission");
    data.keys.on_ack(0);
    assert!(connection.update_keys().is_err(), "an old-generation ACK must not allow another update");
    data.keys.on_ack(1);
    connection.clone().update_keys().unwrap();
    assert!(connection.update_keys().is_err(), "cloned handles must share update authorization");
}

#[tokio::test(start_paused = true)]
async fn owned_paths_track_validation_and_close_with_the_largest_pto() {
    use std::time::Duration;

    use qbase::{Epoch, handshake::HandshakeFacts, net::route::Pathway, role::Role, time::heartbeat::ArcHeartbeat};
    use tokio::time::Instant;

    let data = support::data::data();
    let paths = support::paths::paths(&data, Role::Client);
    let entries = [4401, 4402, 4403].map(|port| {
        Arc::new(support::path::path(
            paths.cid_registry.remote.clone(),
            Pathway::new("127.0.0.1:4400".parse().unwrap(), format!("127.0.0.1:{port}").parse().unwrap()),
            Arc::new(HandshakeFacts::with_role(Role::Client)),
            paths.spaces.clone(),
            Default::default(),
            ArcHeartbeat::new(Duration::ZERO, Duration::ZERO),
            paths.terminator.clone(),
        ))
    });
    for path in &entries {
        paths.entries.lock().unwrap().insert(path.pathway, path.clone());
    }
    entries[0].validation.grant().unwrap();
    entries[1].cc.set_ack_delays(Duration::ZERO, Duration::from_millis(100));
    entries[2].validation.grant().unwrap();
    entries[2].close();
    let largest = entries[1].cc.pto_base(Epoch::Data);
    assert!(largest > entries[0].cc.pto_base(Epoch::Data));

    let terminator = paths.terminator.clone();
    let connection = ArcConnection::new(Bytes::new(), data, paths.clone());
    assert_eq!(connection.validated_paths(), [entries[0].pathway]);
    let start = Instant::now();
    let closing = connection.clone().close(42u32.into(), "close with live paths");
    assert!(matches!(closing.await, Error::App(error) if error.error_code() == 42));
    assert!(matches!(terminator.await, Error::App(error) if error.error_code() == 42));
    assert_eq!(Instant::now() - start, largest * 3);

    entries[1].validation.grant().unwrap();
    assert_eq!(connection.validated_paths(), [entries[0].pathway, entries[1].pathway]);
    entries[0].close();
    assert_eq!(connection.validated_paths(), [entries[1].pathway]);
    assert!(paths.del_path(&entries[1]));
    assert!(connection.validated_paths().is_empty());
    paths.clean();
    assert!(connection.validated_paths().is_empty());
}

#[tokio::test(start_paused = true)]
async fn connection_retains_data_and_paths_until_the_last_handle_is_released() {
    use tokio::io::AsyncWriteExt;

    let space = support::data::data();
    let paths = support::paths::paths(&space, Role::Client);
    let terminator = paths.terminator.clone();
    let retained_paths = Arc::downgrade(&paths);
    let connection = ArcConnection::new(Bytes::from_static(b"h3"), space.clone(), paths);
    let data = Arc::downgrade(&space);
    drop(space);
    assert!(data.upgrade().is_some());
    assert!(retained_paths.upgrade().is_some());

    let (_, mut writer) = connection.open_uni_stream().await.unwrap().unwrap();
    writer.write_all(b"pending").await.unwrap();
    let close = terminator;
    let last = connection.clone();
    connection.close(42u32.into(), "stop");
    assert!(writer.flush().await.is_err());
    assert!(matches!(
        close.await,
        Error::App(error) if error == AppError::new(42u32.into(), "stop")
    ));
    assert!(data.upgrade().is_some());
    assert!(retained_paths.upgrade().is_some());
    drop(last);
    assert!(data.upgrade().is_none());
    assert!(retained_paths.upgrade().is_none());
}

#[tokio::test(start_paused = true)]
async fn explicit_close_wakes_the_driver_and_preserves_the_first_reason() {
    let data = support::data::data();
    let paths = support::paths::paths(&data, Role::Client);
    let close = paths.terminator.clone();
    let connection = ArcConnection::new(Bytes::from_static(b"h3"), data, paths);
    assert!(futures::poll!(std::pin::pin!(close.wait())).is_pending());
    connection.clone().close(42u32.into(), "first");
    connection.close(99u32.into(), "later");
    let Error::App(error) = close.clone().await else {
        panic!("expected application close");
    };
    assert_eq!(error, AppError::new(42u32.into(), "first"));
    assert_eq!(close.await, Error::App(error));
}

#[tokio::test(start_paused = true)]
async fn only_the_last_handle_drop_notifies_the_driver() {
    let data = support::data::data();
    let paths = support::paths::paths(&data, Role::Client);
    let close = paths.terminator.clone();
    let connection = ArcConnection::new(Bytes::from_static(b"h3"), data, paths);
    drop(connection.clone());
    assert!(futures::poll!(std::pin::pin!(close.wait())).is_pending());
    drop(connection);
    let Error::App(error) = close.await else {
        panic!("expected application close");
    };
    assert_eq!(error.error_code(), 0);
    assert_eq!(error.reason(), "last connection handle dropped");
}
