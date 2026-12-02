// Compile the library source here to keep white-box tests out of src.
include!("../src/lib.rs");

use std::{fmt, sync::Mutex};

use futures::{
    channel::{mpsc, oneshot},
    executor::block_on,
};

#[derive(Debug)]
struct ControlledResolver(Mutex<Option<oneshot::Receiver<ResolveResult>>>);

impl Display for ControlledResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("controlled resolver")
    }
}

impl Resolve for ControlledResolver {
    fn lookup<'l>(&'l self, hostname: &'l str, servname: &'l str, family: Option<Family>) -> ResolveFuture<'l> {
        assert_eq!(hostname, "example.test");
        assert_eq!(servname, "8443");
        assert_eq!(family, Some(Family::V4));
        let ready = self.0.lock().unwrap().take().unwrap();
        async move { ready.await.unwrap() }.boxed()
    }
}

impl Publish for ControlledResolver {
    fn publish<'a>(&'a self, _endpoints: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        futures::future::ready(Ok(())).boxed()
    }
}

fn controlled() -> (Arc<dyn Service>, oneshot::Sender<ResolveResult>) {
    let (sender, receiver) = oneshot::channel();
    (Arc::new(ControlledResolver(Mutex::new(Some(receiver)))), sender)
}

fn record(source: Source, port: u16) -> Record {
    (source, EndpointAddr::direct(([192, 0, 2, 1], port).into()))
}

#[test]
fn merges_streams_while_other_lookups_and_streams_are_pending() {
    block_on(async {
        let (slow, release_slow) = controlled();
        let (fast, release_fast) = controlled();
        let resolver = NameService { services: vec![slow, fast] };
        let mut lookup = resolver.lookup("example.test", "8443", Some(Family::V4));
        assert!(futures::poll!(&mut lookup).is_pending());

        let (fast_tx, fast_rx) = mpsc::unbounded();
        assert!(release_fast.send(Ok(fast_rx.boxed())).is_ok());
        let mut records = match futures::poll!(&mut lookup) {
            std::task::Poll::Ready(Ok(records)) => records,
            _ => panic!("a slow lookup must not block a ready stream"),
        };
        drop(lookup);
        drop(resolver);
        let first = record(Source::Dht, 1);
        fast_tx.unbounded_send(first.clone()).unwrap();
        assert_eq!(records.next().await, Some(first));

        let second = record(Source::System, 2);
        assert!(release_slow.send(Ok(stream::iter([second.clone()]).boxed())).is_ok());
        // The first stream is still open but idle; the newly ready one must progress.
        assert_eq!(records.next().await, Some(second));
        let third = record(Source::Dht, 3);
        fast_tx.unbounded_send(third.clone()).unwrap();
        drop(fast_tx);
        assert_eq!(records.next().await, Some(third));
        assert_eq!(records.next().await, None);
    });
}

#[test]
fn failed_sources_before_and_after_success_do_not_stop_results() {
    block_on(async {
        let (early, fail_early) = controlled();
        let (success, release) = controlled();
        let (late, fail_late) = controlled();
        let resolver = NameService { services: vec![early, success, late] };
        let mut lookup = resolver.lookup("example.test", "8443", Some(Family::V4));
        assert!(fail_early.send(Err(io::ErrorKind::NotFound.into())).is_ok());
        assert!(futures::poll!(&mut lookup).is_pending());
        let expected = record(Source::Dht, 1);
        assert!(release.send(Ok(stream::iter([expected.clone()]).boxed())).is_ok());
        let mut records = lookup.await.unwrap();
        assert!(fail_late.send(Err(io::ErrorKind::TimedOut.into())).is_ok());
        assert_eq!(records.next().await, Some(expected));
        assert_eq!(records.next().await, None);
    });
}

#[test]
fn all_failed_lookups_return_the_last_error() {
    block_on(async {
        let (first, fail_first) = controlled();
        let (last, fail_last) = controlled();
        let resolver = NameService { services: vec![first, last] };
        let mut lookup = resolver.lookup("example.test", "8443", Some(Family::V4));
        assert!(fail_first.send(Err(io::ErrorKind::NotFound.into())).is_ok());
        assert!(futures::poll!(&mut lookup).is_pending());
        assert!(fail_last.send(Err(io::ErrorKind::TimedOut.into())).is_ok());
        match lookup.await {
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::TimedOut),
            Ok(_) => panic!("all sources failed"),
        }
    });
}

#[test]
fn an_empty_successful_stream_is_not_a_lookup_error() {
    block_on(async {
        let (success, release) = controlled();
        let (failed, fail) = controlled();
        let resolver = NameService { services: vec![success, failed] };
        assert!(release.send(Ok(stream::empty().boxed())).is_ok());
        assert!(fail.send(Err(io::ErrorKind::NotFound.into())).is_ok());
        let mut records = resolver.lookup("example.test", "8443", Some(Family::V4)).await.unwrap();
        assert_eq!(records.next().await, None);
    });
}

#[test]
fn dropping_aggregate_operations_cancels_children() {
    block_on(async {
        let (pending, sender) = controlled();
        let resolver = NameService { services: vec![pending] };
        let mut lookup = resolver.lookup("example.test", "8443", Some(Family::V4));
        assert!(futures::poll!(&mut lookup).is_pending());
        drop(lookup);
        assert!(sender.is_canceled());

        let (success, release) = controlled();
        let (pending, sender) = controlled();
        let resolver = NameService { services: vec![success, pending] };
        let mut lookup = resolver.lookup("example.test", "8443", Some(Family::V4));
        assert!(futures::poll!(&mut lookup).is_pending());
        let (stream_tx, stream_rx) = mpsc::unbounded();
        assert!(release.send(Ok(stream_rx.boxed())).is_ok());
        let records = lookup.await.unwrap();
        drop(records);
        assert!(sender.is_canceled());
        assert!(stream_tx.is_closed());
    });
}

#[derive(Debug)]
struct ControlledPublisher(mpsc::UnboundedSender<(Vec<EndpointAddr>, oneshot::Sender<io::Result<()>>)>);

impl Display for ControlledPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("controlled publisher")
    }
}

impl Resolve for ControlledPublisher {
    fn lookup<'l>(&'l self, _: &'l str, _: &'l str, _: Option<Family>) -> ResolveFuture<'l> {
        future::ready(Ok(stream::empty().boxed())).boxed()
    }
}

impl Publish for ControlledPublisher {
    fn publish<'a>(&'a self, endpoints: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        let (complete, pending) = oneshot::channel();
        self.0.unbounded_send((endpoints.collect(), complete)).unwrap();
        async move { pending.await.unwrap() }.boxed()
    }
}

#[test]
fn publication_broadcasts_complete_lists_and_empty_withdrawals() {
    block_on(async {
        let (first, mut first_calls) = mpsc::unbounded();
        let (second, mut second_calls) = mpsc::unbounded();
        let service = NameService { services: vec![Arc::new(ControlledPublisher(first)), Arc::new(ControlledPublisher(second))] };
        let direct = record(Source::System, 443).1;
        let relay = EndpointAddr::mediate("198.51.100.1:3478".parse().unwrap(), "203.0.113.1:8443".parse().unwrap());
        for endpoints in [vec![direct, relay], Vec::new()] {
            let mut input = endpoints.clone().into_iter();
            let mut publishing = service.publish(&mut input);
            drop(input);
            assert!(futures::poll!(&mut publishing).is_pending());
            let (first_endpoints, first_complete) = first_calls.next().await.unwrap();
            let (second_endpoints, second_complete) = second_calls.next().await.unwrap();
            assert_eq!(first_endpoints, endpoints);
            assert_eq!(second_endpoints, endpoints);
            first_complete.send(Ok(())).unwrap();
            assert!(futures::poll!(&mut publishing).is_pending());
            second_complete.send(Ok(())).unwrap();
            publishing.await.unwrap();
        }
    });
}

#[test]
fn publication_waits_for_every_service_and_returns_errors_despite_noop_success() {
    block_on(async {
        for last_error in [None, Some(io::ErrorKind::TimedOut)] {
            let (first, mut first_calls) = mpsc::unbounded();
            let (second, mut second_calls) = mpsc::unbounded();
            let service = NameService {
                services: vec![Arc::new(SystemDNS), Arc::new(ControlledPublisher(first)), Arc::new(ControlledPublisher(second))],
            };
            let mut publishing = service.publish(&mut std::iter::empty());
            assert!(futures::poll!(&mut publishing).is_pending());
            let (_, first_complete) = first_calls.next().await.unwrap();
            let (_, second_complete) = second_calls.next().await.unwrap();
            first_complete.send(Err(io::ErrorKind::PermissionDenied.into())).unwrap();
            assert!(futures::poll!(&mut publishing).is_pending());
            second_complete.send(last_error.map_or(Ok(()), |error| Err(error.into()))).unwrap();
            assert_eq!(publishing.await.unwrap_err().kind(), last_error.unwrap_or(io::ErrorKind::PermissionDenied));
        }
    });
}

#[test]
fn dropping_publication_cancels_all_pending_services() {
    block_on(async {
        let (first, mut first_calls) = mpsc::unbounded();
        let (second, mut second_calls) = mpsc::unbounded();
        let service = NameService { services: vec![Arc::new(ControlledPublisher(first)), Arc::new(ControlledPublisher(second))] };
        let mut publishing = service.publish(&mut std::iter::empty());
        assert!(futures::poll!(&mut publishing).is_pending());
        let (_, first_complete) = first_calls.next().await.unwrap();
        let (_, second_complete) = second_calls.next().await.unwrap();
        drop(publishing);
        assert!(first_complete.is_canceled());
        assert!(second_complete.is_canceled());
    });
}
