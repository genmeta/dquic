use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use derive_more::{Deref, DerefMut};

use super::{Cancelled, flatten_result};

#[derive(Debug, Default)]
enum ReceivingInner<I> {
    #[default]
    Pending,
    Waiting(Waker),
    Rcvd(I),
    Read,
    Cancelled,
}

impl<I> ReceivingInner<I> {
    fn obtain(&mut self, item: I) -> bool {
        match self {
            Self::Pending => {
                *self = Self::Rcvd(item);
            }
            Self::Waiting(_) => {
                let Self::Waiting(waker) = std::mem::replace(self, Self::Rcvd(item)) else {
                    unreachable!()
                };
                waker.wake();
            }
            _ => return false,
        }
        true
    }

    fn has_received(&self) -> bool {
        matches!(self, Self::Rcvd(_) | Self::Read)
    }

    fn cancel(&mut self) {
        if let Self::Waiting(waker) = std::mem::replace(self, Self::Cancelled) {
            waker.wake();
        }
    }
}

impl<I: Unpin> Future for ReceivingInner<I> {
    type Output = Result<Option<I>, Cancelled>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let state = self.get_mut();
        match std::mem::replace(state, Self::Read) {
            Self::Pending => {
                *state = Self::Waiting(cx.waker().clone());
                Poll::Pending
            }
            Self::Waiting(mut waker) => {
                if !waker.will_wake(cx.waker()) {
                    waker = cx.waker().clone();
                }
                *state = Self::Waiting(waker);
                Poll::Pending
            }
            Self::Rcvd(item) => Poll::Ready(Ok(Some(item))),
            Self::Read => Poll::Ready(Ok(None)),
            Self::Cancelled => {
                *state = Self::Cancelled;
                Poll::Ready(Err(Cancelled))
            }
        }
    }
}

/// A single-reader receiver. Only the latest waiter is woken. The first read
/// moves out the value, and every later read across all clones returns `Ok(None)`.
#[derive(Debug)]
pub struct ReceivingValue<T>(Arc<Mutex<ReceivingInner<T>>>);

impl<T> Clone for ReceivingValue<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Default for ReceivingValue<T> {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(ReceivingInner::Pending)))
    }
}

impl<T> ReceivingValue<T> {
    /// Submit the first value and wake the waiter, if any.
    pub fn with_value(&self, value: T) -> bool {
        self.0.lock().unwrap().obtain(value)
    }

    /// Return a future that runs the receiving task without taking the reader's waker.
    /// It returns `false` if the receiver is already complete or rejects a late value.
    /// Dropping the future cancels the receiver if it is still waiting for a value.
    pub fn with_async<F, Fut>(&self, receiving: F) -> impl Future<Output = bool> + use<T, F, Fut>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        struct Producer<T>(Arc<Mutex<ReceivingInner<T>>>);
        impl<T> Drop for Producer<T> {
            fn drop(&mut self) {
                let mut state = self.0.lock().unwrap();
                if matches!(*state, ReceivingInner::Pending | ReceivingInner::Waiting(_)) {
                    state.cancel();
                }
            }
        }

        let producer = Producer(self.0.clone());
        async move {
            if !matches!(*producer.0.lock().unwrap(), ReceivingInner::Pending | ReceivingInner::Waiting(_)) {
                return false;
            }
            let value = receiving().await;
            producer.0.lock().unwrap().obtain(value)
        }
    }

    /// Return an empty slot that submits its value when dropped.
    pub fn as_mut(&self) -> ReceivingGuard<'_, T> {
        ReceivingGuard { receiving: self, item: None }
    }

    /// Whether a value has arrived, even if it has already been read.
    pub fn has_received(&self) -> bool {
        self.0.lock().unwrap().has_received()
    }

    /// Cancel the receiver, discarding any unread value.
    pub fn cancel(&self) {
        self.0.lock().unwrap().cancel();
    }
}

impl<T: Unpin> Future for ReceivingValue<T> {
    type Output = Result<Option<T>, Cancelled>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut *self.0.lock().unwrap()).poll(cx)
    }
}

/// A pending assignment. An empty slot leaves the receiver unchanged.
#[must_use = "assign a value to the guard to submit it on drop"]
#[derive(Deref, DerefMut)]
pub struct ReceivingGuard<'a, T> {
    receiving: &'a ReceivingValue<T>,
    #[deref]
    #[deref_mut]
    item: Option<T>,
}

impl<T> Drop for ReceivingGuard<'_, T> {
    fn drop(&mut self) {
        if let Some(item) = self.item.take() {
            self.receiving.with_value(item);
        }
    }
}

/// A single-reader result. Reading either a value or an error consumes it.
/// Cancellation remains observable on every read.
#[derive(Debug)]
pub struct ReceivingResult<T, E>(ReceivingValue<Result<T, E>>);

impl<T, E> Clone for ReceivingResult<T, E> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T, E> Default for ReceivingResult<T, E> {
    fn default() -> Self {
        Self(ReceivingValue::default())
    }
}

impl<T, E> ReceivingResult<T, E> {
    /// Submit the first result and wake the waiter, if any.
    pub fn with_result(&self, result: Result<T, E>) -> bool {
        self.0.with_value(result)
    }

    /// Run the receiving task when polled and report whether it submitted its result.
    pub fn with_async<F, Fut>(&self, receiving: F) -> impl Future<Output = bool> + use<T, E, F, Fut>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        self.0.with_async(receiving)
    }

    /// Return an empty slot that submits its result when dropped.
    pub fn as_mut(&self) -> ReceivingGuard<'_, Result<T, E>> {
        self.0.as_mut()
    }

    /// Whether a result has arrived, even if it has already been read.
    pub fn has_received(&self) -> bool {
        self.0.has_received()
    }

    /// Cancel the receiver, discarding any unread result.
    pub fn cancel(&self) {
        self.0.cancel();
    }
}

impl<T: Unpin, E: Unpin> Future for ReceivingResult<T, E> {
    type Output = Result<Option<T>, Result<E, Cancelled>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map(|result| flatten_result(result.map(Option::transpose)))
    }
}
