//! Select which confirmed paths may take work from the connection's shared sources.
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use qbase::{
    Epoch,
    net::{addr::Kind, route::Scope},
    role::Role,
};
use qcongestion::Transport as _;
use qprotocol::QuicProtocol;
use smallvec::SmallVec;
use tokio::time::Instant;

use super::{Path, Paths};
use crate::space::{DataSpace, Recover};

const BACKLOG_THRESHOLD: usize = 1 << 20;

impl Paths {
    pub(crate) fn schedule(&self, backlog_since: &mut Option<Instant>) {
        if !self.progress.facts().is_handshake_done() {
            return;
        }
        let Some(data) = self.spaces.get_as::<DataSpace>(Epoch::Data) else {
            return;
        };
        let paths: SmallVec<[_; 4]> = self.entries.lock().unwrap().values().cloned().collect();
        let mut ready = SmallVec::<[_; 4]>::new();
        for path in &paths {
            // A standby sender may never poll the socket again after it is withdrawn.
            if QuicProtocol::global().find_socket(path.pathway.local()).is_none() || path.cc.do_tick().is_err() {
                path.close();
                continue;
            }
            if path.validation.is_validated()
                && path.dcid.is_ready()
                && (self.role() == Role::Server || path.proven.load(Ordering::Acquire))
            {
                ready.push((path, path.cc.lock().path_stats(), path.is_active()));
            }
        }
        // A PTO suspends shared payload only while a healthy alternative exists.
        let healthy = ready.iter().any(|(_, stats, _)| stats.data_pto_count == 0);
        let mut handoffs = SmallVec::<[_; 4]>::new();
        if healthy {
            ready.retain(|(path, stats, _)| {
                let pto = stats.data_pto_count;
                if pto > 0 && path.last_handoff_pto.load(Ordering::Relaxed) != pto {
                    handoffs.push((*path, pto));
                }
                pto == 0
            });
        } else if ready.iter().any(|(_, _, active)| *active) {
            ready.retain(|(_, _, active)| *active);
        }
        ready.sort_unstable_by_key(|(path, stats, active)| {
            (path.priority(), !active, stats.smoothed_rtt.unwrap_or(Duration::MAX), path.pathway)
        });

        // Count sustained application backlog even while a standby is still validating.
        let pending = self.metrics.pending_bytes();
        if !healthy || pending <= BACKLOG_THRESHOLD {
            *backlog_since = None;
        } else {
            backlog_since.get_or_insert_with(Instant::now);
        }

        let mut count = ready.len();
        if count > 1 {
            count = ready.iter().filter(|(_, _, active)| *active).count().max(1);
            let expand = count < ready.len() && backlog_since.is_some_and(|since| since.elapsed() >= ready[0].0.cc.pto_base(Epoch::Data));
            if healthy && (count > 1 || expand) {
                let capacity = ready[..count - 1]
                    .iter()
                    .fold(0usize, |sum, (_, stats, _)| sum.saturating_add(stats.congestion_window.saturating_sub(stats.bytes_in_flight)));
                let sendable = data.streams.sendable_bytes_up_to(pending.min(capacity.saturating_add(1)));
                if sendable == 0 {
                    count = 1;
                } else if sendable <= capacity {
                    count -= 1;
                } else if expand {
                    count += 1;
                    *backlog_since = Some(Instant::now());
                }
            }
        }

        // A backup may have room even when all normally selected paths are full.
        if !handoffs.is_empty() {
            match ready.iter().position(|(_, stats, _)| stats.congestion_window.saturating_sub(stats.bytes_in_flight) >= stats.mtu) {
                Some(index) if index >= count => {
                    ready.swap(count, index);
                    count += 1;
                }
                None => handoffs.clear(),
                _ => {}
            }
        }

        // Enable replacements first. Never wake a sender under the path table lock.
        let selected = &ready[..count];
        for &(path, _, active) in selected {
            if !active {
                if !self.entries.lock().unwrap().get(&path.pathway).is_some_and(|current| Arc::ptr_eq(current, path)) {
                    return;
                }
                path.enable();
            }
            if !path.is_active() {
                return;
            }
        }
        for path in &paths {
            if path.is_active() && !selected.iter().any(|(selected, _, _)| Arc::ptr_eq(path, selected)) {
                path.disable();
            }
        }
        for (path, pto) in handoffs {
            path.handoff(&data, pto, if pto == 1 { 2 } else { usize::MAX });
        }
    }
}

impl Path {
    fn handoff(&self, data: &DataSpace, expected_pto: u32, limit: usize) -> usize {
        let cc = self.cc.lock();
        if self.is_active()
            || self.validation.is_cancelled()
            || cc.path_stats().data_pto_count != expected_pto
            || self.last_handoff_pto.load(Ordering::Relaxed) == expected_pto
        {
            return 0;
        }
        // Only the journal requeues frames. CC keeps the originals in flight.
        self.last_handoff_pto.store(expected_pto, Ordering::Relaxed);
        let mut journal = data.sent_journal.lock_guard();
        let resend = |&pn: &u64| journal.resend(pn, |frame| data.recover(frame));
        cc.in_flight_packet().filter(resend).take(limit).count()
    }

    fn priority(&self) -> (u8, bool, bool) {
        let remote = self.pathway.remote();
        let relay = self.pathway.local().kind() == Kind::Mediate || remote.kind() == Kind::Mediate;
        let scope = if relay {
            Scope::External
        } else {
            remote.scope().unwrap_or(Scope::External)
        };
        // EndpointAddr dereferences to the agent for a mediated next hop.
        (scope as u8, relay, remote.ip().to_canonical().is_ipv4())
    }
}
