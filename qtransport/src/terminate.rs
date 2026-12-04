//! Closing and Draining state for a connection.
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use qbase::{
    Close,
    error::{AppError, ErrorKind, QuicError},
    frame::ConnectionCloseFrame,
    net::waker::UnregisterWaker,
    packet::{
        Package, PacketBuffer, PacketContent, Type,
        r#type::long::{Type::V1, Ver1},
    },
    util::{WakerGroup, Wakers},
};
use tokio::time::Instant;

use crate::Error;

/// The source of a connection's first close request. qconnection drives its lifecycle.
#[derive(Debug, Clone)]
pub enum CloseReason {
    App(AppError),
    Peer(ConnectionCloseFrame),
    Internal(QuicError),
}

impl From<Error> for CloseReason {
    fn from(error: Error) -> Self {
        match error {
            Error::App(error) => Self::App(error),
            Error::Quic(error) => Self::Internal(error),
        }
    }
}

/// Owns the monotonic Normal -> Closing/Draining -> Terminated state machine.
enum Terminator {
    NoError {
        waiters: Arc<Wakers>,
        tx_wakers: WakerGroup,
        components: Vec<Arc<dyn qbase::Close>>,
    },
    Closing {
        waiters: Arc<Wakers>,
        tx_wakers: WakerGroup,
        error: Error,
        sync_ccf: bool,
        sent_ccf: bool,
        rcvd_packets: u8,
        last_sent: Instant,
        interval: Duration,
    },
    Draining {
        waiters: Arc<Wakers>,
        error: Error,
        sent_ccf: bool,
    },
    Terminated(Error),
}

impl Terminator {
    fn no_error() -> Self {
        Self::NoError { waiters: Arc::new(Wakers::new()), tx_wakers: WakerGroup::new(), components: Vec::new() }
    }

    fn close(&mut self, reason: &CloseReason, pto: Duration) -> Option<Duration> {
        let now = Instant::now();
        match self {
            Self::NoError { tx_wakers, components, waiters } => {
                let error: Error = match reason {
                    CloseReason::App(error) => error.clone().into(),
                    CloseReason::Peer(frame) => frame.clone().into(),
                    CloseReason::Internal(error) => error.clone().into(),
                };
                for component in components.iter() {
                    component.close_with_error(error.clone());
                }
                tx_wakers.wake_all();
                match reason {
                    CloseReason::Peer(_) => *self = Self::Draining { waiters: waiters.clone(), error, sent_ccf: false },
                    CloseReason::App(_) | CloseReason::Internal(_) => {
                        *self = Self::Closing {
                            waiters: waiters.clone(),
                            tx_wakers: std::mem::take(tx_wakers),
                            error,
                            sync_ccf: true,
                            sent_ccf: false,
                            rcvd_packets: 0,
                            last_sent: now,
                            interval: pto,
                        }
                    }
                };
                Some(pto)
            }
            _ => None,
        }
    }

    fn poll_dump<B: bytes::BufMut + ?Sized>(&mut self, cx: &mut Context<'_>, buffer: &mut PacketBuffer<'_, B>) -> Poll<usize> {
        if let Self::NoError { tx_wakers, .. } | Self::Closing { tx_wakers, .. } = self {
            tx_wakers.remove(cx.waker());
        }
        let mut dump_ccf = |error: &Error, buffer: &mut PacketBuffer<'_, B>| {
            let mut frame = match (buffer.meta.pktype, error) {
                (Type::Long(V1(Ver1::INITIAL | Ver1::HANDSHAKE)), Error::App(_)) => {
                    // RFC 9000 §10.2.3: conceal application details at these levels.
                    ConnectionCloseFrame::from(Error::from(QuicError::with_default_fty(ErrorKind::Application, "")))
                }
                (_, error) => ConnectionCloseFrame::from(error.clone()),
            };
            frame.poll_dump(cx, buffer)
        };
        match self {
            Self::NoError { tx_wakers, .. } => {
                tx_wakers.add(cx.waker());
                Poll::Pending
            }
            Self::Closing { tx_wakers: send_wakers, sync_ccf, sent_ccf, error, .. } => {
                if *sync_ccf {
                    let result = dump_ccf(error, buffer);
                    if matches!(result, Poll::Ready(n) if n > 0) {
                        *sync_ccf = false;
                        *sent_ccf = true;
                    } else {
                        buffer.finish();
                    }
                    result
                } else {
                    buffer.finish();
                    send_wakers.add(cx.waker());
                    Poll::Pending
                }
            }
            Self::Draining { error, sent_ccf, .. } => {
                if !*sent_ccf {
                    let result = dump_ccf(error, buffer);
                    if matches!(result, Poll::Ready(n) if n > 0) {
                        *sent_ccf = true;
                    } else {
                        buffer.finish();
                    }
                    result
                } else {
                    buffer.finish();
                    Poll::Ready(0)
                }
            }
            Self::Terminated(_) => {
                buffer.finish();
                Poll::Ready(0)
            }
        }
    }

    fn on_rcvd_packet(&mut self, now: Instant) {
        if let Self::Closing { tx_wakers, sync_ccf, rcvd_packets, last_sent, interval, .. } = self {
            *rcvd_packets = rcvd_packets.saturating_add(1);
            let time_due = now.saturating_duration_since(*last_sent) >= *interval;
            if !*sync_ccf && (*rcvd_packets >= 5 || time_due) {
                *sync_ccf = true;
                *rcvd_packets = 0;
                *last_sent = now;
                tx_wakers.wake_all();
            }
        }
    }

    fn recv_conn_close_frame(&mut self, frame: ConnectionCloseFrame) {
        if let Self::Closing { waiters, tx_wakers: send_wakers, sent_ccf, .. } = self {
            if !*sent_ccf {
                send_wakers.wake_all();
            } else {
                send_wakers.clear();
            }
            *self = Self::Draining { waiters: waiters.clone(), error: frame.into(), sent_ccf: *sent_ccf }
        }
    }

    fn terminate(&mut self) {
        match self {
            Self::NoError { tx_wakers, .. } => {
                tx_wakers.wake_all();
                *self = Self::Terminated(QuicError::with_default_fty(ErrorKind::None, "connection terminated").into());
            }
            Self::Closing { tx_wakers, error, .. } => {
                tx_wakers.wake_all();
                *self = Self::Terminated(error.clone());
            }
            Self::Draining { error, .. } => {
                *self = Self::Terminated(error.clone());
            }
            _ => (),
        }
    }

    fn poll_terminate(&mut self, cx: &mut Context<'_>) -> Poll<Error> {
        match self {
            Self::Terminated(error) => Poll::Ready(error.clone()),
            Self::NoError { waiters, .. } | Self::Closing { waiters, .. } | Self::Draining { waiters, .. } => {
                waiters.add(cx.waker());
                Poll::Pending
            }
        }
    }
}

#[derive(Clone)]
pub struct ArcTerminator(Arc<Mutex<Terminator>>);

impl Default for ArcTerminator {
    fn default() -> Self {
        Self::no_error()
    }
}

impl ArcTerminator {
    pub fn no_error() -> Self {
        Self(Arc::new(Mutex::new(Terminator::no_error())))
    }

    /// Register before publishing a component. Late registrations use the current state error.
    /// Close callbacks must not synchronously reenter this terminator.
    pub fn register(&self, component: Arc<dyn Close>) {
        let error = {
            let mut state = self.0.lock().unwrap();
            match &mut *state {
                Terminator::NoError { components, .. } => {
                    components.push(component);
                    return;
                }
                Terminator::Closing { error, .. } | Terminator::Draining { error, .. } | Terminator::Terminated(error) => error.clone(),
            }
        };
        component.close_with_error(error);
    }

    /// Request closing immediately and terminate after three PTOs on the Tokio runtime.
    /// Await the returned handle for the terminal error; dropping it does not cancel closing.
    pub fn close(&self, reason: CloseReason, pto: Duration) -> Self {
        if let Some(pto) = self.0.lock().unwrap().close(&reason, pto) {
            let deadline = Instant::now() + 3 * pto;
            let terminator = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                terminator.terminate();
            });
        }
        self.clone()
    }

    /// Count one authenticated packet. Only Closing schedules another CLOSE response.
    pub fn on_rcvd_packet(&self, now: Instant) {
        self.0.lock().unwrap().on_rcvd_packet(now);
    }

    /// A peer CLOSE enters Draining without extending an existing closing deadline.
    pub fn recv_conn_close_frame(&self, frame: ConnectionCloseFrame, pto: Duration) {
        self.close(CloseReason::Peer(frame.clone()), pto);
        self.0.lock().unwrap().recv_conn_close_frame(frame);
    }

    pub fn terminate(&self) {
        let (error, components, waiters) = {
            let mut state = self.0.lock().unwrap();
            let (components, waiters) = match &mut *state {
                Terminator::NoError { components, waiters, .. } => (std::mem::take(components), waiters.clone()),
                Terminator::Closing { waiters, .. } | Terminator::Draining { waiters, .. } => (Vec::new(), waiters.clone()),
                Terminator::Terminated(_) => return,
            };
            state.terminate();
            let Terminator::Terminated(error) = &*state else {
                unreachable!()
            };
            (error.clone(), components, waiters)
        };
        waiters.wake_all();
        for component in components {
            component.close_with_error(error.clone());
        }
    }

    /// Stop immediately when continued packet protection would exceed an AEAD limit.
    /// Preserve the first connection error if closing has already started.
    pub fn abort(&self, error: Error) {
        let (error, components, waiters) = {
            let mut state = self.0.lock().unwrap();
            let (error, components, waiters) = match &mut *state {
                Terminator::NoError { components, waiters, tx_wakers } => {
                    tx_wakers.wake_all();
                    (error, std::mem::take(components), waiters.clone())
                }
                Terminator::Closing { error, waiters, tx_wakers, .. } => {
                    tx_wakers.wake_all();
                    (error.clone(), Vec::new(), waiters.clone())
                }
                Terminator::Draining { error, waiters, .. } => (error.clone(), Vec::new(), waiters.clone()),
                Terminator::Terminated(_) => return,
            };
            *state = Terminator::Terminated(error.clone());
            (error, components, waiters)
        };
        waiters.wake_all();
        for component in components {
            component.close_with_error(error.clone());
        }
    }

    /// Wait for the terminal error without consuming it.
    pub async fn wait(&self) -> Error {
        self.clone().await
    }
}

impl Future for ArcTerminator {
    type Output = Error;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.lock().unwrap().poll_terminate(cx)
    }
}

impl UnregisterWaker for ArcTerminator {
    fn unregister(&self, waker: &std::task::Waker) {
        match &mut *self.0.lock().unwrap() {
            Terminator::NoError { tx_wakers, .. } | Terminator::Closing { tx_wakers, .. } => tx_wakers.remove(waker),
            _ => (),
        }
    }
}

impl<B: bytes::BufMut + ?Sized> Package<B> for &ArcTerminator {
    fn content(&self) -> PacketContent {
        PacketContent::NonAckEliciting
    }

    fn priority(&self) -> u32 {
        u32::MAX
    }

    fn poll_dump(&mut self, cx: &mut Context<'_>, buffer: &mut PacketBuffer<'_, B>) -> Poll<usize> {
        self.0.lock().unwrap().poll_dump(cx, buffer)
    }
}
