//! Path validation and per-path congestion control. One sending owner per path.
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering},
    },
    task::Waker,
    time::Duration,
};

use qbase::{
    Epoch,
    handshake::HandshakeFacts,
    net::{route::Pathway, validate::ArcValidation, waker::SendWaker},
    packet::assemble::Metadata,
    time::heartbeat::ArcHeartbeat,
};
use qcongestion::{Algorithm, ArcCC, CongestionController, MSS};
use qprotocol::QuicProtocol;
use qrecovery::mphs::ArcMultiBufMap;
use tokio::time::Instant;

use crate::{ArcDcid, ArcProgress, ArcResend, space::ArcSpaces, terminate::ArcTerminator};

mod schedule;
mod send;
mod set;

pub use send::Datagram;
pub use set::Paths;

pub struct Path {
    pub pathway: Pathway,
    pub dcid: ArcDcid,
    pub cc: ArcCC,
    pub mpbuf_states: ArcMultiBufMap,
    pub send_waker: Arc<SendWaker>,
    /// Only path shutdown/disable interrupts a pending socket submission.
    io_waker: Mutex<Option<Waker>>,
    pub validation: ArcValidation,
    pub heartbeat: ArcHeartbeat,
    /// Connection-wide packet sources shared by every path.
    spaces: ArcSpaces,
    /// Connection-wide termination and CLOSE source.
    terminator: ArcTerminator,
    /// Connection-wide handshake transitions shared by every path.
    pub(crate) progress: ArcProgress,
    /// Payload eligibility. Control frames remain available on standby paths.
    is_active: AtomicBool,
    /// Client-side amplification exemption alone does not prove delivery.
    proven: AtomicBool,
    /// Last Data PTO handed off since this path made delivery progress.
    last_handoff_pto: AtomicU32,
}

impl Path {
    /// Construct a path using the connection's shared handshake lifecycle.
    /// Only paths racing for the handshake start with payload enabled.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dcid: ArcDcid,
        pathway: Pathway,
        hs_facts: Arc<HandshakeFacts>,
        mpbuf_states: ArcMultiBufMap,
        spaces: ArcSpaces,
        resenders: ArcResend,
        heartbeat: ArcHeartbeat,
        terminator: ArcTerminator,
        progress: ArcProgress,
    ) -> Self {
        let is_active = !hs_facts.has_selected_path() && !hs_facts.is_handshake_done();
        if hs_facts.is_mp_replaying() {
            let mut maps = mpbuf_states.lock_guard();
            if hs_facts.is_mp_replaying() {
                maps.add(pathway);
            }
        }
        let validation = ArcValidation::new();
        let cc = ArcCC::new(
            Algorithm::NewReno,
            Duration::from_millis(25),
            resenders,
            hs_facts,
            validation.clone(),
            Arc::new(AtomicU16::new(MSS as u16)),
        );
        Self {
            pathway,
            dcid,
            cc,
            mpbuf_states,
            send_waker: Arc::default(),
            io_waker: Mutex::new(None),
            validation,
            heartbeat,
            spaces,
            terminator,
            progress,
            is_active: AtomicBool::new(is_active),
            proven: AtomicBool::new(false),
            last_handoff_pto: AtomicU32::new(0),
        }
    }

    /// Notify the collector, scheduling its task only when collection is pending.
    pub fn wake_sender(&self) {
        self.send_waker.as_ref().wake();
    }

    fn wake_io(&self) {
        let waker = self.io_waker.lock().unwrap().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Allow payload collection and wake this path's sender.
    pub fn enable(&self) {
        if !self.is_active.swap(true, Ordering::AcqRel) {
            // A scheduling snapshot can outlive a concurrent close.
            if self.validation.is_cancelled() {
                self.is_active.store(false, Ordering::Release);
                return;
            }
            self.wake_sender();
        }
    }

    /// Keep ACKs, validation and heartbeats running without collecting payload.
    pub fn disable(&self) {
        if self.is_active.swap(false, Ordering::AcqRel) {
            self.wake_sender();
            self.wake_io();
        }
    }

    pub fn is_active(&self) -> bool {
        self.is_active.load(Ordering::Acquire)
    }

    /// The handshake or a matching PATH_RESPONSE proved this path usable.
    pub(crate) fn grant(&self) {
        if self.validation.grant().is_ok() {
            self.proven.store(true, Ordering::Release);
            self.wake_sender();
        }
    }

    /// Account one successfully submitted datagram under the submission's CC lock.
    pub fn on_sent(&self, cc: &mut CongestionController, packets: [Option<Metadata>; 3]) {
        let overhead = QuicProtocol::datagram_overhead(self.pathway);
        let charged =
            packets.iter().position(|p| p.as_ref().is_some_and(|meta| meta.in_flight)).or_else(|| packets.iter().position(Option::is_some));
        let now = Instant::now();
        for (epoch, packet) in Epoch::EPOCHS.into_iter().zip(packets) {
            let Some(meta) = packet else { continue };
            let sent_bytes = meta.pktlen
                + if charged == Some(epoch as usize) {
                    overhead
                } else {
                    0
                };
            cc.on_pkt_sent(epoch, meta.pn, meta.content.is_ack_eliciting(), sent_bytes, meta.in_flight, meta.ack);
            if meta.path_responses > 0 {
                self.validation.on_response_sent(meta.path_responses);
            }
            let _ = self.heartbeat.on_sent_at(meta.content, now);
        }
    }

    /// Permanently close this path and wake its sender, including CID and socket waits.
    pub fn close(&self) {
        self.validation.cancel();
        self.is_active.store(false, Ordering::Release);
        self.dcid.retire();
        self.heartbeat.stop();
        self.wake_sender();
        self.wake_io();
    }
}
