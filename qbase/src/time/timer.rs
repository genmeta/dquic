use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::time::{Instant, sleep};

use crate::{
    Cancelled,
    time::{IdleSince, Timeout},
};

pub struct IdleMetric {
    last_active: IdleSince,
}

impl IdleMetric {
    pub fn new() -> Self {
        Self { last_active: IdleSince::new() }
    }

    pub fn on_sent_at(&mut self, now: Instant) -> bool {
        self.last_active.on_sent_at(now)
    }

    pub fn on_rcvd_at(&mut self, now: Instant) -> bool {
        self.last_active.on_rcvd_at(now)
    }
}

/// Tracks connection idle expiry.
/// Activity timestamps must be reported in nondecreasing order.
/// No timeout is started until the first reported send or receive.
pub struct IdleTimer {
    metric: IdleMetric,
    max_idle_timeout: Duration,
    defer_idle_timeout: Duration,
}

impl IdleTimer {
    pub fn new() -> Self {
        Self { metric: IdleMetric::new(), max_idle_timeout: Duration::ZERO, defer_idle_timeout: Duration::ZERO }
    }

    pub fn set_local_timeout(&mut self, max_idle_timeout: Duration, defer_idle_timeout: Duration) {
        self.max_idle_timeout = max_idle_timeout;
        self.defer_idle_timeout = defer_idle_timeout;
    }

    pub fn set_peer_timeout(&mut self, negotiated_max_idle_timeout: Duration) {
        // Parameters use MAX for disabled expiry; IdleTimer uses ZERO.
        self.max_idle_timeout = match negotiated_max_idle_timeout {
            Duration::MAX => Duration::ZERO,
            timeout => timeout,
        };
    }

    /// Reports a successfully sent ack-eliciting packet.
    pub fn on_sent_at(&mut self, now: Instant) -> Result<bool, Timeout> {
        if !self.timeout_after(now) {
            Ok(self.metric.on_sent_at(now))
        } else {
            Err(Timeout)
        }
    }

    /// Reports a successfully received and processed packet, including ACK-only packets.
    pub fn on_rcvd_at(&mut self, now: Instant) -> Result<bool, Timeout> {
        if !self.timeout_after(now) {
            Ok(self.metric.on_rcvd_at(now))
        } else {
            Err(Timeout)
        }
    }

    fn timeout_after(&self, now: Instant) -> bool {
        self.max_idle_timeout != Duration::ZERO && self.metric.last_active.timeout_after(now, self.max_idle_timeout)
    }

    fn time_to_live(&self, now: Instant) -> Duration {
        self.metric.last_active.expires_in(now, self.max_idle_timeout)
    }
}

/// A cancellable idle timer shared by activity producers and one waiting task.
#[derive(Clone)]
pub struct ArcIdleTimer(Arc<Mutex<Result<IdleTimer, Cancelled>>>);

impl ArcIdleTimer {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(Ok(IdleTimer::new()))))
    }

    /// Apply the local endpoint's timeouts without resetting connection activity.
    pub fn set_local_timeout(&self, max_idle_timeout: Duration, defer_idle_timeout: Duration) {
        if let Ok(timer) = self.0.lock().unwrap().as_mut() {
            timer.set_local_timeout(max_idle_timeout, defer_idle_timeout);
        }
    }

    /// Apply the negotiated idle timeout while keeping the local keep-alive window.
    pub fn set_peer_timeout(&self, negotiated_max_idle_timeout: Duration) {
        if let Ok(timer) = self.0.lock().unwrap().as_mut() {
            timer.set_peer_timeout(negotiated_max_idle_timeout);
        }
    }

    /// Return the connection idle timeout and the local keep-alive window.
    pub fn heartbeat_config(&self) -> (Duration, Duration) {
        match self.0.lock().unwrap().as_ref() {
            Ok(timer) => (timer.max_idle_timeout, timer.defer_idle_timeout),
            Err(_) => (Duration::ZERO, Duration::ZERO),
        }
    }

    /// Returns cancellation, expiry, or whether the activity timestamp was updated.
    /// Only successfully sent ack-eliciting packets should be reported.
    pub fn on_sent_at(&self, now: Instant) -> Result<Result<bool, Timeout>, Cancelled> {
        let mut guard = self.0.lock().unwrap();
        match guard.as_mut() {
            Ok(timer) => Ok(timer.on_sent_at(now)),
            Err(_) => Err(Cancelled),
        }
    }

    /// Returns cancellation, expiry, or whether the activity timestamp was updated.
    pub fn on_rcvd_at(&self, now: Instant) -> Result<Result<bool, Timeout>, Cancelled> {
        let mut guard = self.0.lock().unwrap();
        match guard.as_mut() {
            Ok(timer) => Ok(timer.on_rcvd_at(now)),
            Err(_) => Err(Cancelled),
        }
    }

    /// Cancels the timer without interrupting an ongoing sleep.
    pub fn cancel(&self) {
        *self.0.lock().unwrap() = Err(Cancelled);
    }

    /// Waits for idle expiry, rechecking activity and cancellation after each sleep.
    /// Rechecks every 100ms before the first activity or while the timeout is zero.
    /// Requires Tokio's time driver when sleeping.
    pub async fn timeout(self) -> Result<Timeout, Cancelled> {
        loop {
            let ttl = {
                let guard = self.0.lock().unwrap();
                match guard.as_ref() {
                    Ok(timer) => timer.time_to_live(Instant::now()),
                    Err(_) => return Err(Cancelled),
                }
            };
            if ttl.is_zero() {
                return Ok(Timeout);
            }
            // A negotiated shorter timeout takes effect when this sleep completes.
            sleep(ttl).await;
        }
    }
}
