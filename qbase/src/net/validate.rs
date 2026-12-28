//! Per-path validation. One task sends frames and spends credit on each path.
//! Challenge matching, timeouts and retransmission belong to the owning task.
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use bytes::BufMut;

use crate::{
    Cancelled, ReceivingValue,
    error::Error,
    frame::{
        PathChallengeFrame, PathResponseFrame,
        io::{ReceiveFrame, SendFrame},
    },
    net::route::Pathway,
    packet::{Package, PacketBuffer, PacketContent, Type},
};

/// Minimum amplification credit required to resume sending.
const MIN_SEND_CREDIT: usize = 96;

/// Outgoing challenges and responses, with a single sending-task waiter.
/// Keeps the latest queued challenge and one response for every received challenge.
/// Shared access is synchronized by `ArcValidation`.
#[derive(Debug, Default)]
pub struct PathValidateFrames {
    challenge: Option<PathChallengeFrame>,
    responses: VecDeque<PathResponseFrame>,
    /// Queue prefix already encoded in the current batch, pending UDP submission.
    reserved: usize,
    waker: Option<Waker>,
}

impl PathValidateFrames {
    fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

impl<B: BufMut + ?Sized> Package<B> for PathValidateFrames {
    fn content(&self) -> PacketContent {
        PacketContent::PathValidate
    }

    fn belongs_to(&self, packet_type: Type) -> bool {
        matches!(packet_type, Type::Short(_))
    }

    fn poll_dump(&mut self, cx: &mut Context<'_>, buffer: &mut PacketBuffer<'_, B>) -> Poll<usize> {
        if self.reserved == self.responses.len() && self.challenge.is_none() {
            self.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let start = buffer.meta.nframes;
        while let Some(frame) = self.responses.get_mut(self.reserved) {
            let n = std::task::ready!(frame.poll_dump(cx, buffer));
            if n == 0 {
                return Poll::Ready(buffer.meta.nframes - start);
            }
            self.reserved += 1;
        }
        if self.challenge.is_some() {
            std::task::ready!(self.challenge.poll_dump(cx, buffer));
        }
        Poll::Ready(buffer.meta.nframes - start)
    }
}

/// Address validation, minimum-MTU validation and amplification allowance for one path.
/// Each state retains the same attempt's response receiver.
pub enum Validation {
    Validating {
        min_mtu_validated: bool,
        rcvd_bytes: usize,
        sent_bytes: usize,
        block_cb: Arc<dyn Fn() + Send + Sync>,
        charge_cb: Arc<dyn Fn() + Send + Sync>,
        credit_waker: Option<Waker>,
        frames: PathValidateFrames,
        response: ReceivingValue<PathResponseFrame>,
    },
    Validated {
        min_mtu_validated: bool,
        frames: PathValidateFrames,
        response: ReceivingValue<PathResponseFrame>,
    },
    Cancelled {
        response: ReceivingValue<PathResponseFrame>,
    },
}

impl std::fmt::Debug for Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = match self {
            Self::Validating { .. } => "Validating",
            Self::Validated { .. } => "Validated",
            Self::Cancelled { .. } => "Cancelled",
        };
        f.debug_struct(state).field("credit", &self.credit()).finish_non_exhaustive()
    }
}

impl Default for Validation {
    fn default() -> Self {
        Self::Validating {
            min_mtu_validated: false,
            rcvd_bytes: 0,
            sent_bytes: 0,
            block_cb: Arc::new(|| {}),
            charge_cb: Arc::new(|| {}),
            credit_waker: None,
            frames: PathValidateFrames::default(),
            response: ReceivingValue::default(),
        }
    }
}

impl Validation {
    pub fn new() -> Self {
        Self::default()
    }

    fn frames_mut(&mut self) -> Option<&mut PathValidateFrames> {
        match self {
            Self::Validating { frames, .. } | Self::Validated { frames, .. } => Some(frames),
            Self::Cancelled { .. } => None,
        }
    }

    /// Replace the callback for credit below the sending threshold on this attempt.
    pub fn on_blocked(&mut self, callback: impl Fn() + Send + Sync + 'static) {
        if let Self::Validating { block_cb, .. } = self {
            *block_cb = Arc::new(callback);
        }
    }

    /// Replace the callback for restored credit on the current validation attempt.
    pub fn on_charged(&mut self, callback: impl Fn() + Send + Sync + 'static) {
        if let Self::Validating { charge_cb, .. } = self {
            *charge_cb = Arc::new(callback);
        }
    }

    /// Whether the peer address is validated; minimum-MTU validation is independent.
    pub fn is_validated(&self) -> bool {
        matches!(self, Self::Validated { .. })
    }

    pub fn is_min_mtu_validated(&self) -> bool {
        matches!(self, Self::Validating { min_mtu_validated: true, .. } | Self::Validated { min_mtu_validated: true, .. })
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled { .. })
    }

    /// Whether amplification credit currently prevents sending, including cancellation.
    pub fn is_blocking(&self) -> bool {
        self.credit().unwrap_or(Some(0)).is_some_and(|credit| credit < MIN_SEND_CREDIT)
    }

    /// Snapshot the allowance without registering a credit waiter.
    pub fn credit(&self) -> Result<Option<usize>, Cancelled> {
        match self {
            Self::Validating { rcvd_bytes, sent_bytes, .. } => Ok(Some(rcvd_bytes.saturating_mul(3).saturating_sub(*sent_bytes))),
            Self::Validated { .. } => Ok(None),
            Self::Cancelled { .. } => Err(Cancelled),
        }
    }

    /// `None` grants unlimited credit. Credit below the sending threshold waits for input.
    pub fn poll_credit(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<usize>, Cancelled>> {
        match self {
            Self::Validating { rcvd_bytes, sent_bytes, credit_waker, .. } => {
                let credit = rcvd_bytes.saturating_mul(3).saturating_sub(*sent_bytes);
                if credit < MIN_SEND_CREDIT {
                    *credit_waker = Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(Some(credit)))
                }
            }
            Self::Validated { .. } => Poll::Ready(Ok(None)),
            Self::Cancelled { .. } => Poll::Ready(Err(Cancelled)),
        }
    }

    /// Account for each received UDP datagram once.
    pub fn on_received(&mut self, bytes: usize) {
        if let Self::Validating { rcvd_bytes, sent_bytes, credit_waker, .. } = self {
            *rcvd_bytes = rcvd_bytes.saturating_add(bytes);
            if rcvd_bytes.saturating_mul(3).saturating_sub(*sent_bytes) >= MIN_SEND_CREDIT {
                if let Some(waker) = credit_waker.take() {
                    waker.wake();
                }
            }
        }
    }

    /// Debit only successfully sent datagrams, after checking their full size against credit.
    pub fn on_sent(&mut self, bytes: usize) {
        if let Self::Validating { sent_bytes, .. } = self {
            *sent_bytes = sent_bytes.saturating_add(bytes);
        }
    }

    /// Retire the submitted prefix of the responses reserved by `poll_dump`.
    pub fn on_response_sent(&mut self, count: usize) {
        if let Some(frames) = self.frames_mut() {
            frames.responses.drain(..count);
            frames.reserved -= count;
        }
    }

    /// Make the unsubmitted suffix of the current batch available again.
    pub fn refresh(&mut self) {
        if let Some(frames) = self.frames_mut() {
            frames.reserved = 0;
        }
    }

    /// Grant credit without running a local challenge, for example on the client.
    pub fn exempt(&mut self) -> Result<(), Cancelled> {
        self.trust()
    }

    /// Enter the address-validated state after the caller has accepted the response or other proof.
    /// Pending responses to the peer's challenges remain queued.
    pub fn trust(&mut self) -> Result<(), Cancelled> {
        let response = self.respond();
        match std::mem::replace(self, Self::Cancelled { response }) {
            Self::Validating { min_mtu_validated, response, mut frames, credit_waker, .. } => {
                frames.challenge = None;
                *self = Self::Validated { min_mtu_validated, frames, response };
                if let Some(waker) = credit_waker {
                    waker.wake();
                }
                Ok(())
            }
            state @ Self::Validated { .. } => {
                *self = state;
                Ok(())
            }
            Self::Cancelled { .. } => Err(Cancelled),
        }
    }

    /// Record a successful minimum-MTU probe without changing address validation.
    pub fn on_min_mtu_validated(&mut self) -> Result<(), Cancelled> {
        match self {
            Self::Validating { min_mtu_validated, .. } | Self::Validated { min_mtu_validated, .. } => {
                *min_mtu_validated = true;
                Ok(())
            }
            Self::Cancelled { .. } => Err(Cancelled),
        }
    }

    /// Revoke a validated path's trust and start a new attempt with zero credit.
    /// Preserve replies owed to the peer and replace this attempt's callbacks.
    pub fn revalidate(
        &mut self,
        block_cb: impl Fn() + Send + Sync + 'static,
        charge_cb: impl Fn() + Send + Sync + 'static,
    ) -> Result<(), Cancelled> {
        match self {
            Self::Validated { frames, .. } => {
                *self = Self::Validating {
                    min_mtu_validated: false,
                    rcvd_bytes: 0,
                    sent_bytes: 0,
                    block_cb: Arc::new(block_cb),
                    charge_cb: Arc::new(charge_cb),
                    credit_waker: None,
                    frames: std::mem::take(frames),
                    response: ReceivingValue::default(),
                };
                Ok(())
            }
            Self::Validating { block_cb: blocked, charge_cb: charged, .. } => {
                *blocked = Arc::new(block_cb);
                *charged = Arc::new(charge_cb);
                Ok(())
            }
            Self::Cancelled { .. } => Err(Cancelled),
        }
    }

    /// Queue a local challenge while unvalidated. Revalidate first to challenge a trusted path.
    /// Retransmissions keep the current response receiver and credit.
    pub fn challenge(&mut self, frame: PathChallengeFrame) -> Result<(), Cancelled> {
        match self {
            Self::Validating { frames, .. } => {
                frames.challenge = Some(frame);
                frames.wake();
                Ok(())
            }
            Self::Validated { .. } => Ok(()),
            Self::Cancelled { .. } => Err(Cancelled),
        }
    }

    /// Clone the response receiver without matching or changing validation state.
    /// The caller owns challenge matching, retries and the validated transition.
    pub fn respond(&self) -> ReceivingValue<PathResponseFrame> {
        match self {
            Self::Validating { response, .. } | Self::Validated { response, .. } | Self::Cancelled { response } => response.clone(),
        }
    }

    pub fn recv_path_challenge_frame(&mut self, frame: PathChallengeFrame) {
        match self {
            Self::Validating { frames, .. } | Self::Validated { frames, .. } => {
                frames.responses.push_back(frame.into());
                frames.wake();
            }
            Self::Cancelled { .. } => (),
        }
    }

    pub fn recv_path_response_frame(&self, frame: PathResponseFrame) {
        if let Self::Validating { response, .. } = self {
            response.with_value(frame);
        }
    }

    /// Permanently stop this instance and wake its response, credit and frame waiters.
    pub fn cancel(&mut self) {
        let response = self.respond();
        match std::mem::replace(self, Self::Cancelled { response }) {
            Self::Validating { response, mut frames, credit_waker, .. } => {
                response.cancel();
                if let Some(waker) = credit_waker {
                    waker.wake();
                }
                frames.wake();
            }
            Self::Validated { response, mut frames, .. } => {
                response.cancel();
                frames.wake();
            }
            Self::Cancelled { .. } => (),
        }
    }
}

impl<B: BufMut + ?Sized> Package<B> for Validation {
    fn content(&self) -> PacketContent {
        PacketContent::PathValidate
    }

    fn belongs_to(&self, packet_type: Type) -> bool {
        matches!(packet_type, Type::Short(_))
    }

    fn poll_dump(&mut self, cx: &mut Context<'_>, buffer: &mut PacketBuffer<'_, B>) -> Poll<usize> {
        match self {
            Self::Validating { frames, .. } | Self::Validated { frames, .. } => frames.poll_dump(cx, buffer),
            Self::Cancelled { .. } => Poll::Ready(0),
        }
    }
}

/// Shared validation state. At most one sender and one response waiter per path.
/// All frame sends, receives and packet assembly use this instance's mutex.
///
/// The validation task retains the challenge and explicitly grants credit on success:
///
/// ```no_run
/// # use qbase::{Cancelled, frame::{PathChallengeFrame, PathResponseFrame}, net::validate::ArcValidation};
/// # async fn attempt(validation: ArcValidation) -> Result<(), Cancelled> {
/// let challenge = PathChallengeFrame::random();
/// validation.challenge(challenge)?;
/// let response = validation.respond().await?;
/// if response == Some(PathResponseFrame::from(challenge)) {
///     validation.grant()?;
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default)]
pub struct ArcValidation(Arc<Mutex<Validation>>);

impl ArcValidation {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the callback for credit below the sending threshold on this attempt.
    pub fn on_blocked(&self, callback: impl Fn() + Send + Sync + 'static) {
        self.0.lock().unwrap().on_blocked(callback);
    }

    /// Replace the callback for restored credit on the current validation attempt.
    pub fn on_charged(&self, callback: impl Fn() + Send + Sync + 'static) {
        self.0.lock().unwrap().on_charged(callback);
    }

    /// Whether the peer address is validated; minimum-MTU validation is independent.
    pub fn is_validated(&self) -> bool {
        self.0.lock().unwrap().is_validated()
    }

    pub fn is_min_mtu_validated(&self) -> bool {
        self.0.lock().unwrap().is_min_mtu_validated()
    }

    pub fn is_blocking(&self) -> bool {
        self.0.lock().unwrap().is_blocking()
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.lock().unwrap().is_cancelled()
    }

    /// Snapshot credit without replacing the sending task's waker.
    pub fn credit(&self) -> Result<Option<usize>, Cancelled> {
        self.0.lock().unwrap().credit()
    }

    /// Wait for enough credit to send, return `None` for unlimited credit, or report cancellation.
    pub fn poll_credit(&self, cx: &mut Context<'_>) -> Poll<Result<Option<usize>, Cancelled>> {
        self.0.lock().unwrap().poll_credit(cx)
    }

    pub fn on_received(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }

        let mut state = self.0.lock().unwrap();
        let Ok(Some(credit)) = state.credit() else {
            return;
        };
        state.on_received(bytes);
        if let Validation::Validating { rcvd_bytes, sent_bytes, charge_cb, .. } = &*state
            && credit < MIN_SEND_CREDIT
            && rcvd_bytes.saturating_mul(3).saturating_sub(*sent_bytes) >= MIN_SEND_CREDIT
        {
            let charge_cb = charge_cb.clone();
            drop(state);
            charge_cb();
        }
    }

    pub fn on_sent(&self, bytes: usize) {
        let mut state = self.0.lock().unwrap();
        state.on_sent(bytes);
        let Ok(Some(credit)) = state.credit() else {
            return;
        };
        if let Validation::Validating { block_cb, .. } = &*state
            && bytes > 0
            && credit < MIN_SEND_CREDIT
        {
            let block_cb = block_cb.clone();
            drop(state);
            block_cb();
        }
    }

    /// Retire only the PATH_RESPONSE frames in a successfully submitted packet.
    pub fn on_response_sent(&self, count: usize) {
        self.0.lock().unwrap().on_response_sent(count);
    }

    /// Make the unsubmitted suffix of the current batch available again.
    pub fn refresh(&self) {
        self.0.lock().unwrap().refresh();
    }

    pub fn exempt(&self) -> Result<(), Cancelled> {
        self.grant()
    }

    pub fn grant(&self) -> Result<(), Cancelled> {
        let mut state = self.0.lock().unwrap();
        match &*state {
            Validation::Validating { charge_cb, .. } => {
                let credit = state.credit()?;
                if credit.is_some_and(|credit| credit < MIN_SEND_CREDIT) {
                    let charge_cb = charge_cb.clone();
                    state.trust()?;
                    drop(state);
                    charge_cb();
                    Ok(())
                } else {
                    state.trust()
                }
            }
            Validation::Validated { .. } => Ok(()),
            Validation::Cancelled { .. } => Err(Cancelled),
        }
    }

    pub fn revalidate(
        &self,
        block_cb: impl Fn() + Send + Sync + 'static,
        charge_cb: impl Fn() + Send + Sync + 'static,
    ) -> Result<(), Cancelled> {
        let mut state = self.0.lock().unwrap();
        let new_attempt = state.is_validated();
        state.revalidate(block_cb, charge_cb)?;
        if let Validation::Validating { block_cb, .. } = &*state
            && new_attempt
        {
            let block_cb = block_cb.clone();
            drop(state);
            block_cb();
        }
        Ok(())
    }

    /// Record a successful minimum-MTU probe without changing address validation.
    pub fn on_min_mtu_validated(&self) -> Result<(), Cancelled> {
        self.0.lock().unwrap().on_min_mtu_validated()
    }

    pub fn challenge(&self, frame: PathChallengeFrame) -> Result<(), Cancelled> {
        self.0.lock().unwrap().challenge(frame)
    }

    /// Snapshot this attempt's receiver; only the caller matches and accepts the result.
    pub fn respond(&self) -> ReceivingValue<PathResponseFrame> {
        self.0.lock().unwrap().respond()
    }

    pub fn cancel(&self) {
        self.0.lock().unwrap().cancel();
    }
}

impl SendFrame<PathChallengeFrame> for ArcValidation {
    fn send_frame<I: IntoIterator<Item = PathChallengeFrame>>(&self, iter: I) {
        if let Some(frame) = iter.into_iter().last() {
            let _ = self.0.lock().unwrap().challenge(frame);
        }
    }
}

impl SendFrame<PathResponseFrame> for ArcValidation {
    fn send_frame<I: IntoIterator<Item = PathResponseFrame>>(&self, iter: I) {
        let mut validation = self.0.lock().unwrap();
        let Some(frames) = validation.frames_mut() else {
            return;
        };
        let start = frames.responses.len();
        frames.responses.extend(iter);
        if frames.responses.len() > start {
            frames.wake();
        }
    }
}

impl ReceiveFrame<PathChallengeFrame> for ArcValidation {
    type Output = ();

    fn recv_frame(&self, frame: PathChallengeFrame) -> Result<(), Error> {
        self.0.lock().unwrap().recv_path_challenge_frame(frame);
        Ok(())
    }
}

impl ReceiveFrame<PathResponseFrame> for ArcValidation {
    type Output = ();

    fn recv_frame(&self, frame: PathResponseFrame) -> Result<(), Error> {
        self.0.lock().unwrap().recv_path_response_frame(frame);
        Ok(())
    }
}

impl<B: BufMut + ?Sized> Package<B> for ArcValidation {
    fn content(&self) -> PacketContent {
        PacketContent::PathValidate
    }

    fn belongs_to(&self, packet_type: Type) -> bool {
        matches!(packet_type, Type::Short(_))
    }

    fn poll_dump(&mut self, cx: &mut Context<'_>, buffer: &mut PacketBuffer<'_, B>) -> Poll<usize> {
        self.0.lock().unwrap().poll_dump(cx, buffer)
    }
}

/// Dispatches validation frames to their owning paths.
#[derive(Debug, Clone, Default)]
pub struct ArcValidations(Arc<Mutex<HashMap<Pathway, ArcValidation>>>);

impl ArcValidations {
    pub fn insert(&self, pathway: Pathway, validation: ArcValidation) -> Option<ArcValidation> {
        let old = self.0.lock().unwrap().insert(pathway, validation.clone());
        if let Some(old) = &old {
            if !Arc::ptr_eq(&old.0, &validation.0) {
                old.cancel();
            }
        }
        old
    }

    pub fn get(&self, pathway: &Pathway) -> Option<ArcValidation> {
        self.0.lock().unwrap().get(pathway).cloned()
    }

    pub fn remove(&self, pathway: &Pathway) -> Option<ArcValidation> {
        let old = self.0.lock().unwrap().remove(pathway);
        if let Some(old) = &old {
            old.cancel();
        }
        old
    }
}

impl ReceiveFrame<(Pathway, PathChallengeFrame)> for ArcValidations {
    type Output = ();

    fn recv_frame(&self, (pathway, frame): (Pathway, PathChallengeFrame)) -> Result<(), Error> {
        if let Some(validation) = self.get(&pathway) {
            validation.recv_frame(frame)?;
        }
        Ok(())
    }
}

impl ReceiveFrame<(Pathway, PathResponseFrame)> for ArcValidations {
    type Output = ();

    fn recv_frame(&self, (pathway, frame): (Pathway, PathResponseFrame)) -> Result<(), Error> {
        if let Some(validation) = self.get(&pathway) {
            validation.recv_frame(frame)?;
        }
        Ok(())
    }
}
