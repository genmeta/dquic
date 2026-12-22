//! Space-wide packet numbers and recovery descriptors. Packet numbers are never returned.
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use qbase::{
    error::{Error, ErrorKind, QuicError},
    frame::{AckFrame, GuaranteedFrame},
    packet::{PacketContent, PacketNumber, assemble::Metadata},
    util::IndexDeque,
    varint::VARINT_MAX,
};
use tokio::time::Instant;

use crate::{MAX_SENT_FRAMES, MAX_SENT_RECORDS, MAX_SKIPPED_PNS};

pub struct SentPacket {
    pub size: usize,
    pub content: PacketContent,
    pub in_flight: bool,
    pub ack: Option<u64>,
    generation: Option<u64>,
    frame_range: Range<u64>,
    state: SentPacketState,
}

enum SentPacketState {
    Pending,
    /// No deadline can trigger recovery. Only CC or a path handoff may do so.
    Flighting {
        expire_after: Instant,
    },
    /// Only late ACKs still need this record.
    Retained {
        expire_after: Instant,
    },
    /// ACK arrived before the socket result.
    Acked,
}

#[derive(Default)]
pub struct SentJournal {
    packets: BTreeMap<u64, SentPacket>,
    frames: IndexDeque<Option<GuaranteedFrame>, { u64::MAX }>,
    retained: BTreeSet<(Instant, u64)>,
    next_pn: u64,
    largest_acked: u64,
    skipped_pns: BTreeSet<u64>,
}

impl SentJournal {
    /// Inspect the next encoded PN length without reserving a packet number.
    pub fn next_pn_len(&self) -> usize {
        PacketNumber::encode(self.next_pn.min(VARINT_MAX), self.largest_acked).size()
    }

    /// Reserve a unique packet number before constructing a packet.
    pub fn next_pn(&mut self) -> Result<(u64, PacketNumber), Error> {
        self.prune();
        let pn = self.next_pn;
        if pn > VARINT_MAX {
            return Err(QuicError::with_default_fty(ErrorKind::AeadLimitReached, "packet numbers exhausted").into());
        }
        self.next_pn += 1;
        let start = self.frames.largest();
        self.packets.insert(
            pn,
            SentPacket {
                size: 0,
                content: PacketContent::default(),
                in_flight: false,
                ack: None,
                generation: None,
                frame_range: start..start,
                state: SentPacketState::Pending,
            },
        );
        Ok((pn, PacketNumber::encode(pn, self.largest_acked)))
    }

    pub fn frames(&self, pn: u64) -> impl Iterator<Item = &GuaranteedFrame> {
        self.packets[&pn].frame_range.clone().map(|index| self.frames[index].as_ref().unwrap())
    }

    pub fn packet(&self, pn: u64) -> Option<&SentPacket> {
        self.packets.get(&pn)
    }

    /// Fix the retention deadline at successful submission; loss never restarts it.
    pub fn on_sent(&mut self, pn: u64, in_flight: bool, retention: Duration) {
        // An early ACK retains metadata until the socket result is processed.
        let Some(record) = self.packets.get_mut(&pn) else {
            return;
        };
        if matches!(record.state, SentPacketState::Acked) {
            self.packets.remove(&pn);
            return;
        }
        if !matches!(record.state, SentPacketState::Pending) {
            return;
        }
        if in_flight {
            let expire_after = Instant::now() + retention;
            if record.frame_range.is_empty() {
                record.state = SentPacketState::Retained { expire_after };
                self.retained.insert((expire_after, pn));
            } else {
                record.state = SentPacketState::Flighting { expire_after };
            }
        } else {
            let record = self.packets.remove(&pn).unwrap();
            self.take_frames(record.frame_range, drop);
        }
    }

    fn take_frames(&mut self, range: Range<u64>, mut on_frame: impl FnMut(GuaranteedFrame)) {
        if range.is_empty() {
            return;
        }
        for index in range {
            on_frame(self.frames[index].take().unwrap());
        }
        self.reclaim();
    }

    /// Return true only when this packet notified its frame owners for the first time.
    /// The callback must not re-enter this journal or the path's congestion controller.
    pub fn resend(&mut self, pn: u64, mut on_frame: impl FnMut(&GuaranteedFrame)) -> bool {
        let Some(record) = self.packets.get_mut(&pn) else {
            return false;
        };
        let SentPacketState::Flighting { expire_after } = record.state else {
            return false;
        };
        record.state = SentPacketState::Retained { expire_after };
        self.retained.insert((expire_after, pn));
        for index in record.frame_range.clone() {
            on_frame(self.frames[index].as_ref().unwrap());
        }
        true
    }

    fn remove_packet(&mut self, pn: u64) -> Option<SentPacket> {
        let record = self.packets.remove(&pn)?;
        if let SentPacketState::Retained { expire_after } = record.state {
            self.retained.remove(&(expire_after, pn));
        }
        Some(record)
    }

    /// Check the control slot while holding the same guard used to reserve the PN.
    pub fn has_control_capacity(&mut self) -> bool {
        if self.packets.len() > MAX_SENT_RECORDS {
            self.prune();
        }
        self.packets.len() <= MAX_SENT_RECORDS
    }

    fn has_capacity(&self) -> bool {
        self.packets.len() <= MAX_SENT_RECORDS && self.frames.len() < MAX_SENT_FRAMES
    }

    /// Under pressure only retained records may be released before their deadline.
    fn prune(&mut self) {
        if self.retained.is_empty() {
            return;
        }
        let now = Instant::now();
        while let Some(&(deadline, pn)) = self.retained.first() {
            if deadline > now && self.has_capacity() {
                break;
            }
            let record = self.remove_packet(pn).unwrap();
            self.take_frames(record.frame_range, drop);
        }
    }

    fn reclaim(&mut self) {
        while matches!(self.frames.front(), Some((_, None))) {
            self.frames.pop_front();
        }
        // An old in-flight packet can pin holes behind it even after most ACKs arrive.
        if self.frames.len() >= MAX_SENT_FRAMES && self.frames.iter().any(Option::is_none) {
            let mut old = std::mem::take(&mut self.frames);
            for record in self.packets.values_mut() {
                let start = self.frames.largest();
                for index in record.frame_range.clone() {
                    self.frames.push_back(old[index].take()).unwrap();
                }
                record.frame_range = start..self.frames.largest();
            }
        }
    }
}

/// Shared sending journal for one packet-number space, across all path senders.
/// PN allocation and batch recording hold the lock only for their own operation;
/// Assembly and encryption run without a journal guard. Space locks the journal
/// internally when recording the successfully submitted batch.
#[derive(Clone, Default)]
pub struct ArcSentJournal(Arc<Mutex<SentJournal>>);

impl ArcSentJournal {
    pub fn lock_guard(&self) -> MutexGuard<'_, SentJournal> {
        self.0.lock().unwrap()
    }

    /// Abandon a sealed but unsubmitted packet and return its reliable data.
    pub fn cancel(&self, pn: u64, on_frame: impl FnMut(GuaranteedFrame)) {
        let mut records = self.0.lock().unwrap();
        if records.packets.get(&pn).is_some_and(|packet| matches!(packet.state, SentPacketState::Acked)) {
            records.packets.remove(&pn);
            return;
        }
        if let Some(record) = records.remove_packet(pn) {
            records.skipped_pns.insert(pn);
            if records.skipped_pns.len() > MAX_SKIPPED_PNS {
                records.skipped_pns.pop_first();
            }
            records.take_frames(record.frame_range, on_frame);
        }
    }

    /// After reserving a PN, check whether the packet may carry recovery descriptors.
    pub fn has_capacity(&self) -> bool {
        let mut records = self.lock_guard();
        records.prune();
        records.has_capacity()
    }

    /// Reserve a unique packet number before constructing a packet.
    pub fn next_pn(&self) -> Result<(u64, PacketNumber), Error> {
        self.lock_guard().next_pn()
    }

    /// Retain recovery descriptors and the properties accumulated during encoding.
    pub fn on_sealed(
        &self,
        pn: u64,
        generation: Option<u64>,
        pktlen: usize,
        meta: Metadata,
        frames: impl IntoIterator<Item = GuaranteedFrame>,
    ) {
        let mut records = self.lock_guard();
        assert!(
            records.packets.get(&pn).is_some_and(|p| matches!(p.state, SentPacketState::Pending) && p.frame_range.is_empty()),
            "packet number must be reserved once"
        );
        let start = records.frames.largest();
        for frame in frames {
            records.frames.push_back(Some(frame)).unwrap();
        }
        let frame_range = start..records.frames.largest();
        let reached_limit = !frame_range.is_empty() && records.frames.len() >= MAX_SENT_FRAMES;
        records.packets.insert(
            pn,
            SentPacket {
                size: pktlen,
                content: meta.content,
                in_flight: meta.in_flight,
                ack: meta.ack,
                generation,
                frame_range,
                state: SentPacketState::Pending,
            },
        );
        if reached_limit {
            records.reclaim();
        }
    }

    /// Fix the retention deadline at successful submission; loss never restarts it.
    pub fn on_sent(&self, pn: u64, in_flight: bool, retention: Duration) {
        self.lock_guard().on_sent(pn, in_flight, retention);
    }

    /// Report loss directly to frame owners while retaining the original for late ACKs.
    /// Like acknowledge, callbacks must not call back into CC or this journal.
    pub fn resend(&self, pns: &mut dyn Iterator<Item = u64>, mut on_frame: impl FnMut(&GuaranteedFrame)) {
        let mut records = self.lock_guard();
        for pn in pns {
            records.resend(pn, &mut on_frame);
        }
    }

    /// The receive path locks its CC before entering the journal, matching send order.
    /// Remove acknowledged records, notify frame owners, then reclaim the queue prefix.
    /// Return the highest newly acknowledged key generation, if any.
    /// The callback must not call back into CC or this journal.
    pub fn on_acked(&self, ack: &AckFrame, mut on_frame: impl FnMut(&GuaranteedFrame)) -> Result<Option<u64>, Error> {
        let mut records = self.0.lock().unwrap();
        // qbase's decoder reads ACK fields; validate range arithmetic before its
        // iterators or CC can see an authenticated but malformed ACK.
        let invalid = || QuicError::with_default_fty(ErrorKind::FrameEncoding, "invalid ACK range");
        let mut start = ack.largest().checked_sub(ack.first_range()).ok_or_else(invalid)?;
        let mut ranges = Vec::with_capacity(ack.ranges().len() + 1);
        ranges.push(start..=ack.largest());
        for (gap, range) in ack.ranges() {
            let end = start.checked_sub(gap.into_u64()).and_then(|pn| pn.checked_sub(2)).ok_or_else(invalid)?;
            start = end.checked_sub(range.into_u64()).ok_or_else(invalid)?;
            ranges.push(start..=end);
        }
        if ack.largest() >= records.next_pn || ranges.iter().any(|range| records.skipped_pns.range(range.clone()).next().is_some()) {
            return Err(QuicError::with_default_fty(ErrorKind::ProtocolViolation, "ACK acknowledges an unsent packet").into());
        }
        records.largest_acked = records.largest_acked.max(ack.largest());
        let mut acknowledged = None;
        // ACK ranges arrive from high to low; keep notifications in ascending PN order.
        for range in ranges.into_iter().rev() {
            let mut start = *range.start();
            while start <= *range.end() {
                let Some((&pn, _)) = records.packets.range(start..=*range.end()).next() else {
                    break;
                };
                start = pn + 1;
                let pending = matches!(records.packets[&pn].state, SentPacketState::Pending | SentPacketState::Acked);
                let mut record = records.remove_packet(pn).unwrap();
                for index in record.frame_range.clone() {
                    on_frame(&records.frames[index].take().unwrap());
                }
                acknowledged = acknowledged.max(record.generation.take());
                if pending {
                    record.state = SentPacketState::Acked;
                    record.frame_range = 0..0;
                    records.packets.insert(pn, record);
                }
            }
        }
        records.reclaim();
        records.prune();
        Ok(acknowledged)
    }
}

#[cfg(test)]
mod tests {
    use super::{ArcSentJournal, ErrorKind, PacketNumber, VARINT_MAX};

    #[test]
    fn full_frame_storage_reuses_holes_behind_an_unacknowledged_packet() {
        use qbase::{
            frame::{AckFrame, CryptoFrame, GuaranteedFrame},
            packet::{GetType, OneRttHeader, assemble::Metadata},
        };

        let records = ArcSentJournal::default();
        let meta = Metadata::new(OneRttHeader::new(Default::default(), Default::default()).get_type());
        let frame = |offset: u32| GuaranteedFrame::Crypto(CryptoFrame::new(offset.into(), 1u32.into()));
        let record = |offset, count| {
            let pn = records.next_pn().unwrap().0;
            records.on_sealed(pn, None, 0, meta, std::iter::repeat_n(frame(offset), count));
            records.on_sent(pn, true, super::Duration::from_secs(3));
        };
        record(0, 1);
        record(1, super::MAX_SENT_FRAMES - 2);
        records.on_acked(&AckFrame::new(1u32.into(), 0u32.into(), 0u32.into(), vec![], None), |_| {}).unwrap();
        record(2, 1);
        assert!(records.has_capacity());
        let journal = records.lock_guard();
        assert_eq!(journal.frames(0).next(), Some(&frame(0)));
        assert_eq!(journal.frames(2).next(), Some(&frame(2)));
    }

    #[test]
    fn inspecting_pn_length_does_not_reserve_packet_numbers() {
        for (pn, largest_acked, expected_len) in [(0, 0, 2), (1 << 15, 0, 3), (1 << 23, 0, 4), (1 << 23, (1 << 23) - 1, 2)] {
            let records = ArcSentJournal::default();
            // Reach encoding-length boundaries without allocating millions of packets.
            let mut journal = records.lock_guard();
            journal.next_pn = pn;
            journal.largest_acked = largest_acked;
            for _ in 0..3 {
                assert_eq!(journal.next_pn_len(), expected_len);
            }
            let reserved = journal.next_pn().unwrap();
            assert_eq!(reserved.0, pn);
            assert_eq!(reserved.1.size(), expected_len);
        }
    }

    // The u62 boundary cannot be reached by a practical sequence of public allocations.
    #[test]
    fn packet_number_exhaustion_never_wraps() {
        let records = ArcSentJournal::default();
        {
            let mut journal = records.lock_guard();
            journal.next_pn = VARINT_MAX;
            journal.largest_acked = VARINT_MAX - 1;
        }
        assert_eq!(records.next_pn().unwrap(), (VARINT_MAX, PacketNumber::U16(VARINT_MAX as u16)));
        for _ in 0..2 {
            assert_eq!(records.next_pn().unwrap_err().kind(), ErrorKind::AeadLimitReached);
            assert_eq!(records.lock_guard().next_pn, VARINT_MAX + 1);
        }
    }
}
