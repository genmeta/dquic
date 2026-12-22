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

use super::{Path, Paths};
use crate::space::DataSpace;

impl Paths {
    pub(crate) fn schedule(&self) {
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
        if healthy {
            ready.retain(|(_, stats, _)| stats.data_pto_count == 0);
        } else if ready.iter().any(|(_, _, active)| *active) {
            ready.retain(|(_, _, active)| *active);
        }
        ready.sort_unstable_by_key(|(path, stats, active)| {
            (path.priority(), !active, stats.smoothed_rtt.unwrap_or(Duration::MAX), path.pathway)
        });

        let mut count = ready.len();
        if count > 1 {
            count = ready.iter().filter(|(_, _, active)| *active).count().max(1);
            let pending = self.metrics.pending_bytes();
            let capacity = ready[..count - 1].iter().fold(0usize, |sum, (_, stats, _)| sum.saturating_add(stats.congestion_window));
            let expand = capacity.saturating_add(ready[count - 1].1.congestion_window).saturating_mul(2);
            // Only inspect streams when the amount of sendable data can change the decision.
            if healthy && (count > 1 || pending > expand) {
                let limit = if count < ready.len() {
                    expand
                } else {
                    capacity
                };
                let sendable = data.streams.sendable_bytes_up_to(pending.min(limit.saturating_add(1)));
                if sendable == 0 {
                    count = 1;
                } else if count < ready.len() && sendable > expand {
                    count += 1;
                } else if sendable <= capacity {
                    count -= 1;
                }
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
    }
}

impl Path {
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
