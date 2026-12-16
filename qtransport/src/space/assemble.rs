//! Ordered packet-number spaces and recursive datagram assembly.
use std::{
    any::Any,
    io::Cursor,
    sync::{Arc, RwLock},
    task::{Context, Poll, Waker},
};

use qbase::{
    Epoch,
    cid::ConnectionId,
    frame::GuaranteedFrame,
    net::waker::UnregisterWaker,
    packet::{
        PacketContent,
        assemble::{Metadata, Package},
    },
    util::IndexDeque,
};
use qcongestion::{CongestionController, MSS};
use smallvec::SmallVec;
use tokio::time::Instant;

use super::Encapsulate;

struct Spaces(IndexDeque<Arc<dyn Encapsulate>, 2>);

/// Shared packet-number spaces. Queue membership is accessed through space operations.
#[derive(Clone)]
pub struct ArcSpaces(Arc<RwLock<Spaces>>);

impl Default for ArcSpaces {
    fn default() -> Self {
        Self(Arc::new(RwLock::new(Spaces(IndexDeque::with_capacity(Epoch::count())))))
    }
}

impl ArcSpaces {
    /// Add the next space in epoch order.
    pub fn add(&self, space: Arc<dyn Encapsulate>) {
        self.0.write().unwrap().0.push_back(space).expect("space epoch fits the queue");
    }

    /// Retire spaces through `epoch` and advance the next installation index.
    pub fn retire(&self, epoch: Epoch) {
        let mut spaces = self.0.write().unwrap();
        let end = (epoch as u64 + 1).max(spaces.0.offset());
        let drain_end = end.min(spaces.0.largest());
        spaces.0.drain_to(drain_end).for_each(|space| space.retire());
        spaces.0.reset_offset(end);
    }

    /// Obtain a space handle without retaining the collection lock.
    pub fn get(&self, epoch: Epoch) -> Option<Arc<dyn Encapsulate>> {
        self.0.read().unwrap().0.get(epoch as u64).cloned()
    }

    /// Obtain a concrete handle when starting a receiver or encoding a probe.
    pub fn get_as<T: Encapsulate>(&self, epoch: Epoch) -> Option<Arc<T>> {
        let space: Arc<dyn Any + Send + Sync> = self.get(epoch)?;
        space.downcast().ok()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = Arc<dyn Encapsulate>> + '_ {
        Epoch::EPOCHS.into_iter().filter_map(|epoch| self.get(epoch))
    }

    /// Drive Data recovery; early-space retransmission belongs to each path's CC.
    pub fn on_tick(&self, now: Instant) {
        if let Some(space) = self.get(Epoch::Data) {
            space.on_tick(now);
        }
    }

    /// `bytes` is limited by the path's amplification credit before congestion limits apply.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_dump(
        &self,
        cx: &mut Context<'_>,
        cc: &mut CongestionController,
        overhead: usize,
        dcid: ConnectionId,
        bytes: &mut [u8],
        packet_content: PacketContent,
        frames: &mut Vec<GuaranteedFrame>,
        sources: &mut [&mut dyn for<'b> Package<&'b mut [u8]>],
    ) -> (usize, SmallVec<[Metadata; 1]>) {
        let spaces = self.0.read().unwrap();
        let quota = cc.send_quota();
        // A sub-MTU remainder must not truncate a probe deferred from an earlier datagram.
        let length = if quota == 0 || (quota < MSS && cc.has_probe_quota()) {
            bytes.len()
        } else {
            // Only an Initial probe can exceed ordinary credit to fit its required padding.
            bytes.len().min(quota.saturating_sub(overhead).max(cc.probe_quota(Epoch::Initial)))
        };
        let mut datagram = Cursor::new(&mut bytes[..length]);
        let result = spaces.poll_dump_at(cx, cc, dcid, Epoch::Initial, &mut datagram, packet_content, None, frames, sources);
        let in_flight: usize = result.1.iter().filter(|meta| meta.in_flight).map(|meta| meta.pktlen).sum();
        if in_flight > 0 {
            cc.on_pkt_sealed(in_flight + overhead);
        }
        result
    }
}

impl UnregisterWaker for ArcSpaces {
    fn unregister(&self, waker: &Waker) {
        for space in self.iter() {
            space.unregister(waker);
        }
    }
}

impl Spaces {
    #[allow(clippy::too_many_arguments)]
    fn poll_dump_at(
        &self,
        cx: &mut Context<'_>,
        cc: &mut CongestionController,
        dcid: ConnectionId,
        epoch: Epoch,
        datagram: &mut Cursor<&mut [u8]>,
        packet_content: PacketContent,
        min_size: Option<usize>,
        frames: &mut Vec<GuaranteedFrame>,
        sources: &mut [&mut dyn for<'b> Package<&'b mut [u8]>],
    ) -> (usize, SmallVec<[Metadata; 1]>) {
        match self.0.get(epoch as u64) {
            None if epoch == Epoch::Data => (0, SmallVec::new()),
            None => self.poll_dump_at(cx, cc, dcid, epoch.next(), datagram, packet_content, min_size, frames, sources),
            Some(space) => {
                let start = frames.len();
                let offset = datagram.position() as usize;
                let (packet, mut pktlen) = match space.poll_dump(cx, cc, dcid, datagram, packet_content, frames, sources) {
                    Poll::Ready(result) => result,
                    Poll::Pending => (None, 0),
                };
                let min_size = Self::adjust_min_size(min_size, epoch, pktlen);
                match packet {
                    None if epoch == Epoch::Data => (0, SmallVec::new()),
                    None => self.poll_dump_at(cx, cc, dcid, epoch.next(), datagram, packet_content, min_size, frames, sources),
                    Some(mut packet) => {
                        let (n, mut packets) = if epoch == Epoch::Data {
                            (0, SmallVec::new())
                        } else {
                            self.poll_dump_at(cx, cc, dcid, epoch.next(), datagram, packet_content, min_size, frames, sources)
                        };
                        if n == 0 {
                            let padlen = min_size.unwrap_or(0);
                            pktlen += packet.padding(&mut datagram.get_mut()[offset..], padlen);
                            datagram.set_position((offset + pktlen) as u64);
                        }
                        let generation = packet.seal(&mut datagram.get_mut()[offset..offset + pktlen]);
                        if packet.meta.content.is_ack_eliciting() {
                            cc.on_probe_sealed(epoch);
                        }
                        space.on_sealed(packet.pn.0, generation, pktlen, packet.meta, &mut frames.drain(start..));
                        packets.insert(0, packet.meta);
                        (pktlen + n, packets)
                    }
                }
            }
        }
    }

    fn adjust_min_size(min_size: Option<usize>, epoch: Epoch, pktlen: usize) -> Option<usize> {
        (epoch == Epoch::Initial && pktlen > 0).then_some(1200).or(min_size).map(|size| size.saturating_sub(pktlen))
    }
}
