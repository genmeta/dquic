use std::{
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll, Waker},
};

use super::{Cancelled, flatten_result};

enum FutureValueInner<T> {
    Pending(Vec<Option<Waker>>),
    Ready(T),
    Cancelled,
}

/// A shared value. Each reader awaits its own clone and gets a copy of the value.
pub struct FutureValue<T> {
    inner: Arc<RwLock<FutureValueInner<T>>>,
    // Two clones may be polled by the same task and dropped independently.
    slot: Option<usize>,
}

impl<T> Clone for FutureValue<T> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone(), slot: None }
    }
}

impl<T> Default for FutureValue<T> {
    fn default() -> Self {
        Self { inner: Arc::new(RwLock::new(FutureValueInner::Pending(Vec::new()))), slot: None }
    }
}

impl<T> FutureValue<T> {
    /// Publish a value immediately. Only the first completion or cancellation wins.
    pub fn with_value(&self, value: T) -> bool {
        self.finish(FutureValueInner::Ready(value))
    }

    fn finish(&self, result: FutureValueInner<T>) -> bool {
        let wakers = {
            let mut state = self.inner.write().unwrap();
            let FutureValueInner::Pending(wakers) = &mut *state else {
                return false;
            };
            let wakers = std::mem::take(wakers);
            *state = result;
            wakers
        };
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
        true
    }

    /// Cancel a pending operation. A completed value remains available.
    pub fn cancel(&self) {
        self.finish(FutureValueInner::Cancelled);
    }
}

impl<T: Clone> FutureValue<T> {
    /// Get the current outcome without registering a waiter. Returns `None` while pending.
    pub fn try_get(&self) -> Option<Result<T, Cancelled>> {
        match &*self.inner.read().unwrap() {
            FutureValueInner::Pending(_) => None,
            FutureValueInner::Ready(value) => Some(Ok(value.clone())),
            FutureValueInner::Cancelled => Some(Err(Cancelled)),
        }
    }
}

impl<T: Clone> Future for FutureValue<T> {
    type Output = Result<T, Cancelled>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(result) = this.try_get() {
            this.slot = None;
            return Poll::Ready(result);
        }

        // Check again under the write lock before registering the waker.
        let mut state = this.inner.write().unwrap();
        let wakers = match &mut *state {
            FutureValueInner::Pending(wakers) => wakers,
            FutureValueInner::Ready(value) => return Poll::Ready(Ok(value.clone())),
            FutureValueInner::Cancelled => return Poll::Ready(Err(Cancelled)),
        };
        let slot = *this.slot.get_or_insert_with(|| {
            wakers.iter().position(Option::is_none).unwrap_or_else(|| {
                wakers.push(None);
                wakers.len() - 1
            })
        });
        let previous = wakers[slot].replace(cx.waker().clone());
        drop(state);
        drop(previous);
        Poll::Pending
    }
}

impl<T> Drop for FutureValue<T> {
    fn drop(&mut self) {
        let Some(slot) = self.slot else { return };
        let mut state = self.inner.write().unwrap();
        if let FutureValueInner::Pending(wakers) = &mut *state {
            let waker = wakers[slot].take();
            drop(state);
            drop(waker);
        }
    }
}

impl<T: Clone> FutureValue<T> {
    /// Return a future that runs the future expression and reports whether it published the value.
    /// A competing publication or cancellation stops the future expression and returns `false`.
    /// Dropping the future cancels the shared value if it is still pending.
    pub fn with_async<F, Fut>(&self, expression: F) -> impl Future<Output = bool> + use<T, F, Fut>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        // Own the guard before the first poll so dropping an unpolled future wakes readers.
        struct Producer<T>(FutureValue<T>);
        impl<T> Drop for Producer<T> {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }

        let mut producer = Producer(self.clone());
        async move {
            tokio::select! {
                biased;
                _ = &mut producer.0 => false,
                value = async { expression().await } => producer.0.with_value(value),
            }
        }
    }
}

/// A shared result. Each reader gets `Ok(value)`, `Err(Ok(error))` or `Err(Err(Cancelled))`.
pub struct FutureResult<T, E>(FutureValue<Result<T, E>>);

impl<T, E> Clone for FutureResult<T, E> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T, E> Default for FutureResult<T, E> {
    fn default() -> Self {
        Self(FutureValue::default())
    }
}

impl<T, E> FutureResult<T, E> {
    /// Publish a result immediately. Only the first completion or cancellation wins.
    pub fn with_result(&self, result: Result<T, E>) -> bool {
        self.0.with_value(result)
    }

    /// Cancel a pending operation. A published result remains available.
    pub fn cancel(&self) {
        self.0.cancel();
    }
}

impl<T: Clone, E: Clone> FutureResult<T, E> {
    /// Run the expression when polled and report whether it published its result.
    pub fn with_async<F, Fut>(&self, expression: F) -> impl Future<Output = bool> + use<T, E, F, Fut>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        self.0.with_async(expression)
    }

    /// Get the current result without registering a waiter. Returns `None` while pending.
    pub fn try_get(&self) -> Option<Result<T, Result<E, Cancelled>>> {
        self.0.try_get().map(flatten_result)
    }
}

impl<T: Clone, E: Clone> Future for FutureResult<T, E> {
    type Output = Result<T, Result<E, Cancelled>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map(flatten_result)
    }
}
