use std::{sync::Arc, time::Duration};

use qbase::{error::ErrorKind, role::Role};

use crate::common::path_fixtures::{paths, paths_with_timeouts, pathway};

mod common;

#[tokio::test]
async fn get_admits_a_missing_path() {
    let paths = paths(Role::Server);
    let route = pathway(30002);
    let path = paths.get_or_create_path(&route);
    assert!(paths.entries.lock().unwrap().contains_key(&route));
    assert!(Arc::ptr_eq(&path, &paths.get_or_create_path(&route)));
    assert!(Arc::ptr_eq(&path, &paths.add_path(route)));
    assert!(paths.validations.get(&route).is_some());

    let response = path.validation.respond();
    assert!(paths.del_path(&path));
    assert!(!paths.del_path(&path));
    assert!(paths.entries.lock().unwrap().is_empty());
    assert!(paths.validations.get(&route).is_none());
    assert!(response.await.is_err());
    common::wait_for_sender_exit(&path).await;
    common::retire_all(&paths);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_get_and_add_reuse_the_same_path() {
    let paths = paths(Role::Server);
    let route = pathway(30002);
    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let mut tasks = Vec::new();
    for index in 0..16 {
        let paths = paths.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            if index % 2 == 0 {
                paths.get_or_create_path(&route)
            } else {
                paths.add_path(route)
            }
        }));
    }
    let path = tasks.pop().unwrap().await.unwrap();
    for task in tasks {
        assert!(Arc::ptr_eq(&path, &task.await.unwrap()));
    }
    assert_eq!(paths.entries.lock().unwrap().len(), 1);
    common::retire_all(&paths);
}

#[tokio::test(start_paused = true)]
async fn paths_have_independent_heartbeats_and_retirement_cancels_only_one() {
    use qbase::packet::PacketContent;
    use tokio::time::Instant;

    let paths = paths_with_timeouts(Role::Server, Duration::from_secs(60), Duration::from_secs(60));
    paths.progress.facts().on_handshake_done();
    let first = paths.add_path(pathway(30002));
    let second = paths.add_path(pathway(30003));
    first.heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).unwrap();
    tokio::time::advance(Duration::from_secs(20)).await;
    assert!(common::take_heartbeat(&first));
    assert!(!common::take_heartbeat(&second));
    paths.del_path(&first);
    assert!(first.heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).is_err());
    assert!(second.heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).is_ok());
    common::retire_all(&paths);
}

#[tokio::test(start_paused = true)]
async fn heartbeats_wait_for_confirmation_and_use_the_negotiated_timeout_on_all_paths() {
    use qbase::packet::PacketContent;
    use tokio::time::Instant;

    let [_, server] = common::spaces::pair();
    let paths = &server.paths;
    let first = paths.add_path(pathway(30002));
    paths.idle_timer().set_local_timeout(Duration::from_secs(60), Duration::from_secs(60));
    paths.idle_timer().set_peer_timeout(Duration::from_secs(12));
    first.heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(!common::take_heartbeat(&first));

    paths.progress.install_handshake(server.spaces.handshake.clone());
    paths.progress.install_data(server.spaces.data.clone());
    first.heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).unwrap();
    paths.progress.on_handshake_done(paths);
    let second = paths.add_path(pathway(30003));
    second.heartbeat.on_rcvd_at(PacketContent::EffectivePayload, Instant::now()).unwrap();
    assert!(!common::take_heartbeat(&first));
    assert!(!common::take_heartbeat(&second));
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(common::take_heartbeat(&first));
    assert!(common::take_heartbeat(&second));
    common::retire_all(paths);
}

#[tokio::test(start_paused = true)]
async fn disabled_keep_alive_or_a_one_second_timeout_suppresses_pings() {
    for (max, defer) in [(60, 0), (1, 60)] {
        let paths = paths_with_timeouts(Role::Server, Duration::from_secs(max), Duration::from_secs(defer));
        paths.progress.facts().on_handshake_done();
        let path = paths.add_path(pathway(30002));
        path.heartbeat.on_rcvd_at(qbase::packet::PacketContent::EffectivePayload, tokio::time::Instant::now()).unwrap();
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(!common::take_heartbeat(&path));
        common::retire_all(&paths);
    }
}

#[tokio::test(start_paused = true)]
async fn terminator_does_not_retain_paths() {
    let paths = paths(Role::Server);
    let terminator = paths.terminator.clone();
    let weak = Arc::downgrade(&paths);
    drop(paths);
    assert!(weak.upgrade().is_none());
    terminator.close(
        qtransport::CloseReason::Internal(qbase::error::QuicError::with_default_fty(ErrorKind::Internal, "closed after owner dropped")),
        Duration::from_secs(1),
    );
    assert_eq!(terminator.await.kind(), ErrorKind::Internal);
}
