use std::collections::HashMap;

use qbase::{
    error::{ErrorKind, QuicError},
    frame::{GetFrameType, NewCandidateFrame, RetireCandidateFrame},
    net::{NatType, addr::EndpointAddr, route::Link},
    util::IndexDeque,
    varint::VARINT_MAX,
};

/// One local address advertised to this peer. `link.src` selects the local UDP socket;
/// `frame` carries the address and NAT information visible to the peer.
#[derive(Clone)]
pub struct LocalAddress {
    pub link: Link,
    pub frame: NewCandidateFrame,
}

/// A peer candidate, indexed by its sequence number. Frames may arrive out of order.
#[derive(Clone, Default)]
enum RemoteCandidate {
    #[default]
    Unseen,
    Active(NewCandidateFrame),
    Retired,
}

impl RemoteCandidate {
    fn active(&self) -> Option<&NewCandidateFrame> {
        match self {
            Self::Active(frame) => Some(frame),
            _ => None,
        }
    }
}

/// Only the per-connection NEW_CANDIDATE state. Local endpoint publication belongs to qprotocol.
pub struct PunchAddresses {
    local: HashMap<u32, LocalAddress>,
    remote: IndexDeque<RemoteCandidate, VARINT_MAX>,
    next_local_seq: u32,
    /// The `active_candidate_limit` we advertised.
    local_limit: u64,
    /// The `active_candidate_limit` the peer advertised.
    remote_limit: u64,
}

impl Default for PunchAddresses {
    fn default() -> Self {
        // 2 is the value of an absent `active_candidate_limit`.
        Self { local: HashMap::new(), remote: IndexDeque::default(), next_local_seq: 0, local_limit: 2, remote_limit: 2 }
    }
}

impl PunchAddresses {
    /// Apply the `active_candidate_limit` of both endpoints.
    pub fn set_limits(&mut self, local_limit: u64, remote_limit: u64) {
        self.local_limit = local_limit;
        self.remote_limit = remote_limit;
    }

    /// Returns the frame to advertise, and the sequence numbers of the older local candidates
    /// that its `retire_prior_to` retires to stay within the peer's limit.
    pub fn add_local(&mut self, link: Link, tire: u32, nat: NatType) -> (NewCandidateFrame, Vec<u32>) {
        let seq = self.next_local_seq;
        self.next_local_seq += 1;
        // Keeping `seq - retire_prior_to` below the limit holds even if frames are reordered.
        let oldest = self.local.keys().min().copied().unwrap_or(seq);
        let window = (u64::from(seq) + 1).saturating_sub(self.remote_limit) as u32;
        let retire_prior_to = oldest.max(window);
        let retired = self.local.keys().copied().filter(|&seq| seq < retire_prior_to).collect::<Vec<_>>();
        self.local.retain(|&seq, _| seq >= retire_prior_to);
        let frame = NewCandidateFrame::new(seq, link.dst, tire, nat).with_retire_prior_to(retire_prior_to);
        self.local.insert(seq, LocalAddress { link, frame });
        (frame, retired)
    }

    pub fn remove_local_link(&mut self, link: Link) -> Vec<RetireCandidateFrame> {
        let seqs = self.local.iter().filter_map(|(&seq, local)| (local.link == link).then_some(seq)).collect::<Vec<_>>();
        for seq in &seqs {
            self.local.remove(seq);
        }
        seqs.into_iter().map(|seq| RetireCandidateFrame { seq_num: seq.into() }).collect()
    }

    /// Stores a peer candidate and retires those below its `retire_prior_to`. Returns whether
    /// the candidate is new, and the sequence numbers of the retired ones.
    ///
    /// The limit applies to the sequence numbers from the oldest one not yet retired, which
    /// also bounds the memory a peer can make us allocate.
    pub fn add_remote(&mut self, frame: NewCandidateFrame) -> Result<(bool, Vec<u32>), QuicError> {
        let violation = |reason| QuicError::new(ErrorKind::ProtocolViolation, frame.frame_type().into(), reason);
        // Punch transactions identify candidates by 32-bit sequence numbers.
        let seq = u64::from(u32::try_from(frame.sequence()).map_err(|_| violation("candidate sequence number too large"))?);
        if seq < self.remote.offset() {
            return Ok((false, Vec::new()));
        }
        let offset = frame.retire_prior_to().max(self.remote.offset());
        if seq - offset >= self.local_limit {
            return Err(violation("active_candidate_limit exceeded"));
        }
        let retired = self
            .remote
            .drain_to(offset.min(self.remote.largest()))
            .filter_map(|candidate| candidate.active().map(NewCandidateFrame::seq_num))
            .collect::<Vec<_>>();
        self.remote.reset_offset(offset);
        if !matches!(self.remote.get(seq), None | Some(RemoteCandidate::Unseen)) {
            return Ok((false, retired));
        }
        self.remote.insert(seq, RemoteCandidate::Active(frame)).expect("sequence is within the window");
        Ok((true, retired))
    }

    /// Handles RETIRE_CANDIDATE, which may overtake the NEW_CANDIDATE it retires.
    pub fn remove_remote(&mut self, seq: u32) -> Option<NewCandidateFrame> {
        let seq = u64::from(seq);
        let offset = self.remote.offset();
        if seq < offset || seq - offset >= self.local_limit {
            return None;
        }
        let previous = self.remote.insert(seq, RemoteCandidate::Retired).expect("sequence is within the window");
        previous.and_then(|candidate| candidate.active().copied())
    }

    pub fn local_for_seq(&self, seq: u32) -> Option<LocalAddress> {
        self.local.get(&seq).cloned()
    }

    pub fn remote_frames(&self) -> Vec<NewCandidateFrame> {
        self.remote.iter().filter_map(RemoteCandidate::active).copied().collect()
    }

    pub fn local_frames(&self) -> Vec<NewCandidateFrame> {
        self.local.values().map(|address| address.frame).collect()
    }

    pub fn pick_local(&self, remote: NewCandidateFrame) -> Option<LocalAddress> {
        const PRIORITY: [NatType; 5] =
            [NatType::FullCone, NatType::RestrictedCone, NatType::RestrictedPort, NatType::Dynamic, NatType::Symmetric];
        self.local
            .values()
            .filter(|local| {
                local.frame.tire() == remote.tire()
                    && *local.frame != *remote
                    && EndpointAddr::direct(*local.frame).can_connect_to(EndpointAddr::direct(*remote))
            })
            .min_by_key(|local| {
                (
                    PRIORITY.iter().position(|&nat| nat == local.frame.nat_type()).unwrap_or(usize::MAX),
                    std::cmp::Reverse(local.frame.seq_num()),
                )
            })
            .cloned()
    }

    pub fn len_local(&self) -> usize {
        self.local.len()
    }
}
