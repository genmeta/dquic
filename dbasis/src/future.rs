//! Shared asynchronous values and single-reader receivers.
//!
//! Publish a value with `with_value` or a result with `with_result`. For either kind,
//! await or spawn the future returned by `with_async` to publish asynchronously.
//! All three report whether publication succeeded. Dropping the producer before
//! completion cancels a pending operation, even before its first poll.
//!
//! ```
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() {
//! use dbasis::future::{buf::ReceivingResult, val::FutureValue};
//!
//! let shared = FutureValue::default();
//! assert!(shared.with_async(async || 7).await);
//! assert_eq!(shared.clone().await.unwrap(), 7);
//! assert_eq!(shared.await.unwrap(), 7);
//!
//! let once = ReceivingResult::<u32, &str>::default();
//! let producer = tokio::spawn(once.with_async(async || Err("unavailable")));
//! assert!(matches!(once.clone().await, Err(Ok("unavailable"))));
//! assert!(producer.await.unwrap());
//! assert!(matches!(once.await, Ok(None)));
//! # }
//! ```

pub mod buf;
pub mod val;

pub use buf::{ReceivingGuard, ReceivingResult, ReceivingValue};
pub use val::{FutureResult, FutureValue};

pub use crate::Cancelled;

fn flatten_result<T, E>(result: Result<Result<T, E>, Cancelled>) -> Result<T, Result<E, Cancelled>> {
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(Ok(error)),
        Err(cancelled) => Err(Err(cancelled)),
    }
}
