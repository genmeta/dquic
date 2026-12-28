use std::{
    cell::Cell,
    future::pending,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use dmaterial::{Cancelled, FutureResult, FutureValue, ReceivingResult, ReceivingValue};

#[derive(Default)]
struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn poll<F: Future + Unpin>(future: &mut F, counter: &Arc<WakeCounter>) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(&Waker::from(counter.clone())))
}

#[test]
fn shared_waiters_are_independent_even_on_the_same_task() {
    let shared = FutureValue::default();
    let (mut first, mut second, mut dropped) = (shared.clone(), shared.clone(), shared.clone());
    let first_task = Arc::new(WakeCounter::default());
    let second_task = Arc::new(WakeCounter::default());

    assert!(poll(&mut first, &first_task).is_pending());
    assert!(poll(&mut dropped, &first_task).is_pending());
    assert!(poll(&mut second, &first_task).is_pending());
    assert!(poll(&mut second, &second_task).is_pending());
    drop(dropped);
    assert!(shared.try_get().is_none());
    assert!(shared.with_value(7));
    assert!(!shared.with_value(9));
    shared.cancel();

    assert_eq!(first_task.0.load(Ordering::Relaxed), 1);
    assert_eq!(second_task.0.load(Ordering::Relaxed), 1);
    assert!(matches!(poll(&mut first, &first_task), Poll::Ready(Ok(7))));
    assert!(matches!(poll(&mut second, &second_task), Poll::Ready(Ok(7))));
    assert!(matches!(shared.try_get(), Some(Ok(7))));
}

#[tokio::test]
async fn shared_factories_publish_to_current_and_late_readers() {
    let value = FutureValue::default();
    let (first, second, published) = tokio::join!(value.clone(), value.clone(), value.with_async(async || 7));
    assert!(published);
    assert_eq!(first.unwrap(), 7);
    assert_eq!(second.unwrap(), 7);
    assert!(!value.with_async(async || panic!("already published")).await);
    assert_eq!(value.await.unwrap(), 7);

    let result = FutureResult::<u32, _>::default();
    assert!(result.with_async(async || Err("failed")).await);
    assert!(matches!(result.clone().await, Err(Ok("failed"))));
    assert!(matches!(result.try_get(), Some(Err(Ok("failed")))));
    assert!(matches!(result.await, Err(Ok("failed"))));
}

#[tokio::test]
async fn pending_shared_factories_stop_on_first_completion() {
    let value = FutureValue::default();
    let published = tokio::join!(biased; value.with_async(pending), value.with_async(async || 8));
    assert_eq!(published, (false, true));
    assert_eq!(value.await.unwrap(), 8);

    let result = FutureResult::<_, &str>::default();
    let producer = result.with_async(pending);
    assert!(result.with_result(Ok(8)));
    assert!(!producer.await);
    assert_eq!(result.clone().await.unwrap(), 8);
    assert_eq!(result.await.unwrap(), 8);
}

#[test]
fn local_factories_are_lazy_and_can_borrow_without_a_runtime() {
    let calls = Rc::new(Cell::new(0));
    let shared = FutureValue::default();
    let receiver = ReceivingValue::default();
    let factory = async || {
        calls.set(calls.get() + 1);
        calls.clone()
    };
    let mut first = Box::pin(shared.with_async(factory));
    let mut second = Box::pin(receiver.with_async(factory));
    let counter = Arc::new(WakeCounter::default());
    assert_eq!(calls.get(), 0);
    assert_eq!(poll(&mut first, &counter), Poll::Ready(true));
    assert_eq!(poll(&mut second, &counter), Poll::Ready(true));
    assert_eq!(calls.get(), 2);
}

#[tokio::test]
async fn a_factory_outlives_the_handle_that_started_it() {
    let value = FutureResult::<_, &str>::default();
    let reader = value.clone();
    let text = String::from("ready");
    let producer = tokio::spawn(value.with_async(async move || Ok(text)));
    drop(value);
    assert!(producer.await.unwrap());
    assert_eq!(reader.await.unwrap(), "ready");

    let receiver = ReceivingValue::default();
    let reader = receiver.clone();
    let producer = tokio::spawn(receiver.with_async(async || 42));
    drop(receiver);
    assert!(producer.await.unwrap());
    assert_eq!(reader.await.unwrap(), Some(42));
}

#[tokio::test]
async fn a_factory_panic_cancels_pending_readers() {
    let shared = FutureResult::<u8, &str>::default();
    let producer = tokio::spawn(shared.with_async(async || panic!("factory failed")));
    assert!(producer.await.unwrap_err().is_panic());
    assert!(matches!(shared.await, Err(Err(Cancelled))));
}

#[test]
fn cancelled_result_wakes_all_waiters_and_rejects_publication() {
    let mut result = FutureResult::<u32, &str>::default();
    let mut other = result.clone();
    let counter = Arc::new(WakeCounter::default());
    assert!(poll(&mut result, &counter).is_pending());
    assert!(poll(&mut other, &counter).is_pending());
    other.cancel();
    assert_eq!(counter.0.load(Ordering::Relaxed), 2);
    assert!(!result.with_result(Ok(3)));
    assert!(matches!(result.try_get(), Some(Err(Err(Cancelled)))));
    assert!(matches!(poll(&mut other, &counter), Poll::Ready(Err(Err(Cancelled)))));
}

#[test]
fn receiving_wakes_only_the_latest_reader_and_moves_the_value_once() {
    struct Item(u32);
    let mut receiver = ReceivingValue::default();
    let mut other = receiver.clone();
    let old = Arc::new(WakeCounter::default());
    let latest = Arc::new(WakeCounter::default());
    assert!(poll(&mut receiver, &old).is_pending());
    assert!(poll(&mut other, &latest).is_pending());
    assert!(receiver.with_value(Item(7)));
    assert!(!other.with_value(Item(9)));
    assert!(receiver.has_received());
    assert_eq!(old.0.load(Ordering::Relaxed), 0);
    assert_eq!(latest.0.load(Ordering::Relaxed), 1);
    assert!(matches!(poll(&mut other, &latest), Poll::Ready(Ok(Some(Item(7))))));
    assert!(receiver.has_received());
    assert!(!receiver.with_value(Item(11)));
    assert!(matches!(poll(&mut receiver, &old), Poll::Ready(Ok(None))));
}

#[tokio::test]
async fn receiving_result_consumes_success_or_error_once() {
    struct Failure;
    let success = ReceivingResult::<_, Failure>::default();
    assert!(success.with_async(async || Ok(42)).await);
    assert!(!success.with_async(async || panic!("already received")).await);
    assert!(matches!(success.clone().await, Ok(Some(42))));
    assert!(matches!(success.await, Ok(None)));

    let failure = ReceivingResult::<u32, _>::default();
    assert!(failure.with_result(Err(Failure)));
    assert!(matches!(failure.clone().await, Err(Ok(Failure))));
    assert!(matches!(failure.await, Ok(None)));
}

#[test]
fn cancellation_wakes_the_reader_and_survives_late_assignment() {
    let mut receiver = ReceivingResult::<u32, &str>::default();
    let counter = Arc::new(WakeCounter::default());
    assert!(poll(&mut receiver, &counter).is_pending());
    let mut guard = receiver.as_mut();
    *guard = Some(Ok(42));
    assert_eq!(counter.0.load(Ordering::Relaxed), 0);
    receiver.cancel();
    drop(guard);
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert!(!receiver.has_received());
    assert!(matches!(poll(&mut receiver, &counter), Poll::Ready(Err(Err(Cancelled)))));
    assert!(matches!(poll(&mut receiver, &counter), Poll::Ready(Err(Err(Cancelled)))));
}

#[tokio::test]
async fn a_late_factory_never_uses_the_receivers_read_slot() {
    let receiver = ReceivingValue::default();
    let (send, late) = tokio::sync::oneshot::channel();
    let mut producer = Box::pin(receiver.with_async(async move || late.await.unwrap()));
    assert!(poll(&mut producer, &Arc::default()).is_pending());
    assert!(receiver.with_value(17));
    send.send(18).unwrap();
    assert!(!producer.await);
    assert_eq!(receiver.clone().await.unwrap(), Some(17));
    assert_eq!(receiver.await.unwrap(), None);
}

#[tokio::test]
async fn cancelling_a_receiver_discards_an_unread_value() {
    let receiver = ReceivingValue::default();
    assert!(receiver.with_value(7));
    receiver.cancel();
    assert!(!receiver.has_received());
    assert!(matches!(receiver.await, Err(Cancelled)));
}

#[test]
fn dropping_an_unpolled_producer_cancels_pending_readers() {
    let shared = FutureValue::<u8>::default();
    let mut receiver = ReceivingValue::<u8>::default();
    drop(shared.with_async(pending));
    drop(receiver.with_async(pending));
    assert!(matches!(shared.try_get(), Some(Err(Cancelled))));
    assert!(matches!(poll(&mut receiver, &Arc::default()), Poll::Ready(Err(Cancelled))));
}
