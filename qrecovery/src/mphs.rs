//! Per-path CRYPTO send progress with connection-wide acknowledgements.
use std::{
    collections::BTreeMap,
    ops::Range,
    sync::{Arc, Mutex, MutexGuard},
};

use qbase::{Epoch, net::route::Pathway};

use crate::{crypto::ArcSender, send::BufMap};

/// Initial and Handshake send states, with acknowledgements shared across paths.
#[derive(Debug, Default)]
pub struct MultiBufMap {
    paths: BTreeMap<Pathway, [BufMap; 2]>,
    acked: [BufMap; 2],
}

/// The burst lock; handshake phase decisions belong to its callers.
#[derive(Debug, Clone, Default)]
pub struct ArcMultiBufMap(Arc<Mutex<MultiBufMap>>);

impl ArcMultiBufMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lock_guard(&self) -> MutexGuard<'_, MultiBufMap> {
        self.0.lock().unwrap()
    }
}

impl MultiBufMap {
    pub fn add(&mut self, pathway: Pathway) {
        self.paths.insert(pathway, self.acked.clone());
    }

    /// Take one path's state, inheriting confirmed ranges when it is first used.
    /// Keep the guard until the state is returned with `set_state`.
    pub fn try_get_state(&mut self, pathway: &Pathway, epoch: Epoch) -> BufMap {
        let states = self.paths.entry(*pathway).or_insert_with(|| self.acked.clone());
        std::mem::take(&mut states[epoch as usize])
    }

    pub fn set_state(&mut self, pathway: Pathway, epoch: Epoch, state: BufMap) {
        self.paths.entry(pathway).or_insert_with(|| self.acked.clone())[epoch as usize] = state;
    }

    /// Confirm the same bytes in every copy, including copies not yet sent.
    pub fn on_data_acked(&mut self, epoch: Epoch, range: &Range<u64>) {
        if range.is_empty() {
            return;
        }
        let index = epoch as usize;
        for state in std::iter::once(&mut self.acked[index]).chain(self.paths.values_mut().map(|states| &mut states[index])) {
            state.extend_to(state.size().max(range.end));
            state.ack_rcvd(range, true);
            state.shift();
        }
    }

    /// Install the winner's states and release all racing state.
    /// The caller publishes the phase change before releasing the guard.
    pub fn upgrade(&mut self, pathway: &Pathway, senders: &[Option<ArcSender>; 2]) {
        let mut states = self.paths.remove(pathway).unwrap_or_else(|| self.acked.clone());
        for (state, sender) in states.iter_mut().zip(senders) {
            if let Some(sender) = sender {
                sender.swap_state(state);
            }
        }
        self.paths.clear();
        self.acked = Default::default();
    }
}
