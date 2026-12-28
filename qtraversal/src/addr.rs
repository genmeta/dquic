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

/// Local sequences are issued as u32 and peer sequences are checked in `add_remote`.
pub(crate) fn punch_sequence(frame: &NewCandidateFrame) -> u32 {
    u32::try_from(frame.sequence().inner()).expect("stored candidate sequence fits a punch ID")
}

/// A gap can still receive a reordered announcement. A retirement is final.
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

/// Per-connection candidate state. Local endpoint publication belongs to qprotocol.
pub struct PunchAddresses {
    local: HashMap<u32, LocalAddress>,
    remote: IndexDeque<RemoteCandidate, VARINT_MAX>,
    next_local_seq: u32,
    /// The `active_candidate_limit` we advertised.
    local_limit: u64,
    /// Set only when both peers negotiated an active candidate limit.
    remote_limit: Option<u64>,
}

impl PunchAddresses {
    pub fn new(local_limit: u64) -> Self {
        Self { local: HashMap::new(), remote: IndexDeque::default(), next_local_seq: 0, local_limit, remote_limit: None }
    }

    /// Only NEW_CANDIDATE peers negotiate a bound on local announcements.
    pub fn set_remote_limit(&mut self, remote_limit: u64) {
        self.remote_limit = Some(remote_limit);
    }

    /// Returns the frame to advertise, and the sequence numbers of the older local candidates
    /// that its `retire_prior_to` retires to stay within the peer's limit.
    pub fn add_local(&mut self, link: Link, tire: u32, nat: NatType) -> (NewCandidateFrame, Vec<u32>) {
        let seq = self.next_local_seq;
        self.next_local_seq += 1;
        let (retire_prior_to, retired) = if let Some(limit) = self.remote_limit {
            // Keeping `seq - retire_prior_to` below the limit holds even if frames are reordered.
            let oldest = self.local.keys().min().copied().unwrap_or(seq);
            let window = (u64::from(seq) + 1).saturating_sub(limit) as u32;
            let retire_prior_to = oldest.max(window);
            let retired = self.local.keys().copied().filter(|&seq| seq < retire_prior_to).collect();
            self.local.retain(|&seq, _| seq >= retire_prior_to);
            (retire_prior_to, retired)
        } else {
            (0, Vec::new())
        };
        let frame = NewCandidateFrame::new(seq.into(), retire_prior_to.into(), link.dst, tire.into(), nat);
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
    /// Legacy peers never negotiated the window, so ignore out-of-window ADD_ADDRESS frames.
    pub fn add_remote(&mut self, frame: NewCandidateFrame) -> Result<(bool, Vec<u32>), QuicError> {
        let violation = |reason| QuicError::new(ErrorKind::ProtocolViolation, frame.frame_type().into(), reason);
        // Punch transactions identify candidates by 32-bit sequence numbers.
        let seq = frame.sequence().inner();
        if seq > u64::from(u32::MAX) {
            return Err(violation("candidate sequence number too large"));
        }
        if seq < self.remote.offset() {
            return Ok((false, Vec::new()));
        }
        let offset = frame.retire_prior_to().inner().max(self.remote.offset());
        if seq - offset >= self.local_limit {
            if self.remote_limit.is_none() {
                return Ok((false, Vec::new()));
            }
            return Err(violation("active_candidate_limit exceeded"));
        }
        let retired = self
            .remote
            .drain_to(offset.min(self.remote.largest()))
            .filter_map(|candidate| candidate.active().map(punch_sequence))
            .collect();
        self.remote.reset_offset(offset);
        let added = matches!(self.remote.get(seq), None | Some(RemoteCandidate::Unseen));
        if added {
            self.remote.insert(seq, RemoteCandidate::Active(frame)).expect("sequence is within the window");
        }
        self.advance_retired();
        Ok((added, retired))
    }

    /// Handles RETIRE_CANDIDATE, which may overtake the NEW_CANDIDATE it retires.
    pub fn remove_remote(&mut self, seq: u32) -> Option<NewCandidateFrame> {
        let seq = u64::from(seq);
        let offset = self.remote.offset();
        if seq < offset || seq - offset >= self.local_limit {
            return None;
        }
        let previous = self.remote.insert(seq, RemoteCandidate::Retired).expect("sequence is within the window");
        self.advance_retired();
        previous.and_then(|candidate| candidate.active().copied())
    }

    fn advance_retired(&mut self) {
        while matches!(self.remote.front(), Some((_, RemoteCandidate::Retired))) {
            self.remote.pop_front();
        }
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
                local.frame.tier() == remote.tier()
                    && *local.frame != *remote
                    && EndpointAddr::direct(*local.frame).can_connect_to(EndpointAddr::direct(*remote))
            })
            .min_by_key(|local| {
                (
                    PRIORITY.iter().position(|&nat| nat == local.frame.nat_type()).unwrap_or(usize::MAX),
                    std::cmp::Reverse(local.frame.sequence()),
                )
            })
            .cloned()
    }

    pub fn len_local(&self) -> usize {
        self.local.len()
    }
}
