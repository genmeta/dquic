use std::{cmp::Ordering, collections::VecDeque, time::Duration};

use qbase::{Epoch, frame::AckFrame};
use tokio::time::Instant;

use crate::algorithm::Control;

const PACKET_THRESHOLD: usize = 3;

/// Recovery state of one sent packet number.
///
/// `Retransmitted` means the packet's contents have been submitted to recovery for retransmission.
/// The original packet may still arrive later and be acknowledged.
#[derive(Default, PartialEq, Eq, Clone, Debug)]
pub(crate) enum State {
    #[default]
    Inflight,
    Acked,
    Retransmitted,
}

#[derive(Eq, Clone, Debug)]
pub struct SentPacket {
    pub(crate) packet_number: u64,
    pub(crate) time_sent: Instant,
    pub(crate) ack_eliciting: bool,
    pub(crate) sent_bytes: usize,
    pub(crate) state: State,
    pub(crate) count_for_cc: bool,
}

impl SentPacket {
    pub(crate) fn new(packet_number: u64, time_sent: Instant, ack_eliciting: bool, count_for_cc: bool, sent_bytes: usize) -> Self {
        SentPacket { packet_number, time_sent, ack_eliciting, count_for_cc, sent_bytes, state: State::Inflight }
    }
}

impl PartialOrd for SentPacket {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for SentPacket {
    fn eq(&self, other: &Self) -> bool {
        self.packet_number == other.packet_number
    }
}

impl Ord for SentPacket {
    fn cmp(&self, other: &Self) -> Ordering {
        self.packet_number.cmp(&other.packet_number)
    }
}

/// The [`RcvdRecords`] struct is used to maintain records of received packets for each epoch.
/// It tracks acknowledged packets and determines when an ACK frame should be sent.
/// It also retires packets that have been acknowledged by an ACK frame that has already sent and which has been confirmed by the peer.
#[derive(Debug)]
pub(crate) struct RcvdRecords {
    epoch: Epoch,
    ack_immedietly: bool,
    ack_eliciting_since_ack: usize,
    latest_rcvd_time: Option<Instant>,
    largest_rcvd_packet: Option<(u64, Instant)>,
    max_ack_delay: Duration,
}

impl RcvdRecords {
    pub(crate) fn set_max_ack_delay(&mut self, delay: Duration) {
        self.max_ack_delay = delay;
    }

    pub(crate) fn new(epoch: Epoch, max_ack_delay: Duration) -> Self {
        Self { epoch, ack_immedietly: false, ack_eliciting_since_ack: 0, latest_rcvd_time: None, largest_rcvd_packet: None, max_ack_delay }
    }

    pub(crate) fn on_pkt_rcvd_at(&mut self, pn: u64, rcvd_at: Instant) {
        self.ack_eliciting_since_ack = self.ack_eliciting_since_ack.saturating_add(1);
        self.ack_immedietly |= self.ack_eliciting_since_ack >= 2;
        // An endpoint MUST acknowledge all ack-eliciting Initial and Handshake packets immediately
        if self.epoch == Epoch::Initial || self.epoch == Epoch::Handshake {
            self.ack_immedietly = true;
        }
        self.latest_rcvd_time.get_or_insert(rcvd_at);
        // ACK reordering immediately (RFC 9000 §13.2.1). Forward gaps on this path
        // can be due to other paths, ACK-only packets, or skipped packet numbers.
        self.ack_immedietly |= self.largest_rcvd_packet.is_some_and(|(largest_pn, _)| pn < largest_pn);

        if self.largest_rcvd_packet.is_none_or(|(largest, _)| pn > largest) {
            self.largest_rcvd_packet = Some((pn, rcvd_at));
        }
    }

    /// Checks whether an ACK frame needs to be sent.
    /// Returns [`Some`] if it's time to send an ACK based on the maximum delay.
    pub(crate) fn need_ack(&self) -> Option<(u64, Instant)> {
        let now = Instant::now();
        if self.ack_immedietly {
            return self.largest_rcvd_packet;
        }

        if self.latest_rcvd_time.is_some_and(|t| t + self.max_ack_delay < now) {
            return self.largest_rcvd_packet;
        }
        None
    }

    /// Called when an ACK is sent.
    /// Updates the last ACK sent information and resets the `need_ack` flag.
    pub(crate) fn on_ack_sent(&mut self, _pn: u64, largest_acked: u64) {
        // ACK assembly uses the path-local trigger as Largest Acknowledged. If a newer packet was
        // received while the ACK packet was being assembled, leave it pending for the next cycle.
        if self.largest_rcvd_packet.is_some_and(|(largest_rcvd, _)| largest_rcvd == largest_acked) {
            // Retain the largest packet and its receive time for reordering detection and ACK delay.
            self.latest_rcvd_time = None;
            self.ack_immedietly = false;
            self.ack_eliciting_since_ack = 0;
        }
    }

    fn clear(&mut self) {
        self.ack_immedietly = false;
        self.ack_eliciting_since_ack = 0;
        self.latest_rcvd_time = None;
        self.largest_rcvd_packet = None;
    }
}

// bbr_packet: VecDeque<BbrPackets>
pub(crate) struct PacketSpace {
    pub(crate) largest_acked_packet: Option<u64>,
    pub(crate) time_of_last_ack_eliciting_packet: Option<Instant>,
    pub(crate) loss_time: Option<Instant>,
    pub(crate) sent_packets: VecDeque<SentPacket>,
    pub(crate) rcvd_packets: RcvdRecords,
}

pub(crate) struct NewlyAckedPackets {
    pub(crate) include_ack_eliciting: bool,
    pub(crate) largest: (u64, Instant),
}

impl PacketSpace {
    pub(crate) fn with_epoch(epoch: Epoch, max_ack_delay: Duration) -> Self {
        Self {
            largest_acked_packet: None,
            time_of_last_ack_eliciting_packet: None,
            loss_time: None,
            sent_packets: VecDeque::with_capacity(4),
            rcvd_packets: RcvdRecords::new(epoch, max_ack_delay),
        }
    }

    pub(crate) fn update_largest_acked_packet(&mut self, pn: u64) {
        self.largest_acked_packet = self.largest_acked_packet.map(|n| n.max(pn)).or(Some(pn));
    }

    pub(crate) fn on_ack_rcvd(&mut self, ack_frame: &AckFrame, algorithm: &mut Box<dyn Control>) -> Option<NewlyAckedPackets> {
        if self.sent_packets.is_empty() {
            return None;
        }
        let ack_ranges = ack_frame.iter_ranges().collect::<Vec<_>>();
        let mut include_ack_eliciting = false;
        let mut largest_acked = None;

        // The ACK frame may cover huge PN intervals while this path only owns a sparse subset of
        // those packets. Walk the bounded local records instead of expanding every PN in the ACK.
        for sent in self.sent_packets.iter_mut().rev() {
            if sent.state == State::Acked || !ack_ranges.iter().any(|range| range.contains(&sent.packet_number)) {
                continue;
            }

            algorithm.on_packet_acked(&*sent);
            sent.state = State::Acked;
            include_ack_eliciting |= sent.ack_eliciting;
            largest_acked = largest_acked
                .map(|(n, t)| {
                    if n < sent.packet_number {
                        (sent.packet_number, sent.time_sent)
                    } else {
                        (n, t)
                    }
                })
                .or(Some((sent.packet_number, sent.time_sent)));
        }

        // Keep a lost prefix until an ACK separates it from packets still awaiting loss detection.
        let mut retired = 0;
        for (idx, sent) in self.sent_packets.iter().enumerate() {
            match sent.state {
                State::Inflight => break,
                State::Acked => retired = idx + 1,
                State::Retransmitted => {}
            }
        }
        self.sent_packets.drain(..retired);

        Some(NewlyAckedPackets { include_ack_eliciting, largest: largest_acked? })
    }

    pub(crate) fn no_ack_eliciting_in_flight(&self) -> bool {
        self.sent_packets.iter().all(|sent| !sent.ack_eliciting || sent.state != State::Inflight)
    }

    pub(crate) fn detect_lost_packets(
        &mut self,
        loss_delay: Duration,
        persistent_period: Option<(Instant, Duration)>,
        algorithm: &mut Box<dyn Control>,
    ) -> impl Iterator<Item = u64> + use<> {
        self.loss_time = None;
        let Some(largest_acked) = self.largest_acked_packet else {
            return Vec::new().into_iter();
        };

        let now = Instant::now();
        let lost_sent_time = now - loss_delay;

        // Front removal shifts both indexes equally; no separate sequence is needed.
        let largest_acked_index = self.sent_packets.iter().rposition(|pkt| pkt.state == State::Acked);
        let mut lost = Vec::new();
        let mut first_lost = None;
        let mut persistent = false;
        for (idx, pkt) in self.sent_packets.iter_mut().enumerate() {
            if pkt.state == State::Acked {
                first_lost = None;
                continue;
            }
            let newly_lost = pkt.state == State::Inflight;
            if newly_lost {
                if pkt.packet_number > largest_acked {
                    continue;
                }
                if pkt.time_sent > lost_sent_time && largest_acked_index.is_none_or(|largest| largest < idx + PACKET_THRESHOLD) {
                    let deadline = pkt.time_sent + loss_delay;
                    self.loss_time = Some(self.loss_time.map_or(deadline, |time| time.min(deadline)));
                    continue;
                }
                pkt.state = State::Retransmitted;
                lost.push(&*pkt);
            }

            // RFC 9002 §7.6.2: only ack-eliciting losses sent after the first RTT sample
            // can bound a period. A previous loss can start it, but must not trigger it again.
            if let Some((sample, period)) = persistent_period
                && pkt.ack_eliciting
                && pkt.time_sent > sample
            {
                let start = *first_lost.get_or_insert(pkt.time_sent);
                persistent |= newly_lost && pkt.time_sent.duration_since(start) > period;
            }
        }
        if !lost.is_empty() {
            algorithm.on_packets_lost(&mut lost.iter().copied(), persistent);
        }
        let packet_numbers: Vec<_> = lost.into_iter().map(|pkt| pkt.packet_number).collect();
        packet_numbers.into_iter()
    }

    pub(crate) fn discard(&mut self, algorithm: &mut Box<dyn Control>) -> Vec<u64> {
        // Only packets that have not gone through loss feedback need to be handed to connection-
        // level recovery. Retransmitted packets have already submitted their frames for recovery.
        let in_flight_packet_numbers =
            self.sent_packets.iter().filter(|sent| sent.state == State::Inflight).map(|sent| sent.packet_number).collect();
        let mut remove_from_inflight = self.sent_packets.iter().filter(|sent| sent.state == State::Inflight);
        algorithm.remove_from_bytes_in_flight(&mut remove_from_inflight);
        self.sent_packets.clear();
        self.largest_acked_packet = None;
        self.time_of_last_ack_eliciting_packet = None;
        self.loss_time = None;
        self.rcvd_packets.clear();
        in_flight_packet_numbers
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, atomic::AtomicU16},
        vec,
    };

    use super::*;
    use crate::algorithm::new_reno::NewReno;

    fn new_reno() -> Box<dyn Control> {
        Box::new(NewReno::new(Arc::new(AtomicU16::new(1200))))
    }

    #[test]
    fn persistent_congestion_requires_two_eligible_losses_without_an_intervening_ack() {
        let now = Instant::now();
        let period = Duration::from_millis(100);
        for (first, middle, last_eliciting, expected) in [
            (now - 3 * period, State::Inflight, true, 2400),
            (now - 5 * period, State::Inflight, true, 6000),
            (now - 3 * period, State::Acked, true, 6000),
            (now - 3 * period, State::Inflight, false, 6000),
        ] {
            let mut space = PacketSpace::with_epoch(Epoch::Data, Duration::ZERO);
            space.sent_packets.push_back(SentPacket::new(1, first, true, true, 1200));
            let mut padding = SentPacket::new(2, now - 2 * period, false, true, 1200);
            padding.state = middle;
            space.sent_packets.push_back(padding);
            space.sent_packets.push_back(SentPacket::new(3, now - period, last_eliciting, true, 1200));
            space.update_largest_acked_packet(4);
            let mut reno = new_reno();
            let _ = space.detect_lost_packets(Duration::ZERO, Some((now - 4 * period, period)), &mut reno);
            assert_eq!(reno.congestion_window(), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_packet_space() {
        let mut packet_space = PacketSpace::with_epoch(Epoch::Initial, Duration::from_millis(100));
        // let now = Instant::now();

        for i in 0..10 {
            packet_space.sent_packets.push_back(SentPacket::new(i, Instant::now(), true, true, 1200));
        }

        // ack 9 ~ 4, 1 ~ 0 loss 2,3
        let ack_frame = AckFrame::new(9_u32.into(), 100_u32.into(), 5_u32.into(), vec![(1_u32.into(), 1_u32.into())], None);

        let mut reno = new_reno();
        packet_space.on_ack_rcvd(&ack_frame, &mut reno);
        // init 12000, ack 8 packet 12000 + 8 * MSS = 21600
        assert_eq!(reno.congestion_window(), 21600);
        packet_space.largest_acked_packet = Some(ack_frame.largest());
        let loss = packet_space.detect_lost_packets(Duration::from_millis(100), None, &mut reno);
        assert_eq!(loss.collect::<Vec<_>>(), vec![2, 3]);
        assert_eq!(reno.congestion_window(), 21600 / 2);

        tokio::time::advance(Duration::from_millis(1)).await;
        for i in 10..15 {
            packet_space.sent_packets.push_back(SentPacket::new(i, Instant::now(), true, true, 1200));
        }
        for i in 20..25 {
            packet_space.sent_packets.push_back(SentPacket::new(i, Instant::now(), false, true, 1200));
        }

        // ack 24 ~ 20 13
        // loss 10, 11,12,14
        let ack_frame = AckFrame::new(24_u32.into(), 100_u32.into(), 5_u32.into(), vec![(4_u32.into(), 0_u32.into())], None);

        packet_space.on_ack_rcvd(&ack_frame, &mut reno);
        packet_space.largest_acked_packet = Some(ack_frame.largest());
        assert_eq!(reno.congestion_window(), 11574);
        let loss = packet_space.detect_lost_packets(Duration::from_millis(100), None, &mut reno);
        assert_eq!(loss.collect::<Vec<_>>(), vec![10, 11, 12, 14]);
        assert_eq!(reno.congestion_window(), 11574 / 2);
    }
}
