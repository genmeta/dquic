use std::{
    future::poll_fn,
    io::{self, IoSlice},
    sync::atomic::Ordering,
    task::{Context, Poll, Waker, ready},
};

use bytes::BytesMut;
use qbase::{
    Epoch,
    cid::ConnectionId,
    frame::{GuaranteedFrame, PingFrame},
    packet::{Package, PacketContent, assemble::Metadata},
    role::Role,
    time::timer::ArcIdleTimer,
};
use qcongestion::{MSS, Transport as _};
use qprotocol::QuicProtocol;
use smallvec::SmallVec;
use tokio::time::Instant;

use super::Path;

/// A UDP datagram and the QUIC packets awaiting submission within it.
#[derive(Default)]
pub struct Datagram {
    pub(crate) bytes: BytesMut,
    pub(crate) packets: SmallVec<[Metadata; 3]>,
    control_only: bool,
}

impl Path {
    fn poll_collect(
        &self,
        cx: &mut Context<'_>,
        dcid: ConnectionId,
        datagrams: &mut [Datagram],
        frames: &mut Vec<GuaranteedFrame>,
    ) -> Poll<io::Result<usize>> {
        let mut credit = match self.validation.poll_credit(cx) {
            Poll::Ready(credit) => credit.map_err(|error| io::Error::new(io::ErrorKind::BrokenPipe, error))?,
            Poll::Pending => {
                self.cc.cancel();
                return Poll::Pending;
            }
        };
        let facts = self.progress.facts();
        if !facts.can_send() {
            return Poll::Pending;
        }
        let overhead = QuicProtocol::datagram_overhead(self.pathway);
        let ack_triggers = Epoch::EPOCHS.map(|epoch| self.cc.need_ack(epoch));
        let mut cc = self.cc.lock();
        let mut maps = None;
        if facts.is_mp_replaying() {
            let guard = self.mpbuf_states.lock_guard();
            if facts.is_mp_replaying() {
                maps = Some(guard);
            }
        }
        let spaces = self.spaces.clone();
        let senders: [_; 2] = std::array::from_fn(|index| {
            spaces.iter().find(|space| space.epoch() as usize == index).map(|space| space.crypto().sender.clone())
        });
        let mut states: [_; 2] = std::array::from_fn(|index| {
            let sender = senders[index].as_ref()?;
            let maps = maps.as_deref_mut()?;
            let mut state = maps.try_get_state(&self.pathway, Epoch::EPOCHS[index]);
            sender.swap_state(&mut state);
            Some(state)
        });
        let prepared = cc.prepare_burst_budget(cx);
        let mut count = 0;
        if prepared.is_ok() {
            let control_only = !self.is_active();
            let packet_content = if control_only {
                PacketContent::JustPing
            } else {
                PacketContent::PathValidate
            };
            let mut acks: SmallVec<[_; 3]> = spaces
                .iter()
                .map(|space| (space.epoch(), space.rcvd_journal().ack_package(ack_triggers[space.epoch() as usize])))
                .collect();
            let mut terminator = &self.terminator;
            let mut heartbeat = self.heartbeat.clone();
            // An exempt client path needs one acknowledged packet before taking payload.
            let probe = control_only
                && facts.is_handshake_done()
                && facts.role() == Role::Client
                && !self.proven.load(Ordering::Acquire)
                && cc.path_stats().bytes_in_flight == 0
                && cc.probe_quota(Epoch::Data) == 0;
            let mut ping = (Epoch::Data, Some(PingFrame));
            let mut validation = self.validation.clone();
            let mut sources: SmallVec<[_; 7]> = acks.iter_mut().map(|ack| ack as &mut dyn for<'b> Package<&'b mut [u8]>).collect();
            sources.push(&mut terminator);
            if !control_only || facts.is_handshake_done() {
                sources.push(&mut validation);
            }
            sources.push(&mut heartbeat);
            if probe {
                sources.push(&mut ping);
            }
            for datagram in datagrams {
                datagram.control_only = control_only;
                let buffer = &mut datagram.bytes;
                let length = credit.map_or(MSS, |credit| MSS.min(credit.saturating_sub(overhead)));
                buffer.resize(length, 0);
                let (size, packets) = spaces.poll_dump(cx, &mut cc, overhead, dcid, buffer.as_mut(), packet_content, frames, &mut sources);
                datagram.packets.extend(packets);
                buffer.truncate(size);
                if size == 0 {
                    break;
                }
                if let Some(credit) = &mut credit {
                    *credit -= size + overhead;
                }
                count += 1;
                if cc.burst_budget() == 0 && !cc.has_probe_quota() {
                    break;
                }
            }
        }
        if let Some(maps) = maps.as_deref_mut() {
            for (index, state) in states.iter_mut().enumerate() {
                if let Some(state) = state {
                    senders[index].as_ref().unwrap().swap_state(state);
                    maps.set_state(self.pathway, Epoch::EPOCHS[index], std::mem::take(state));
                }
            }
        }
        drop(maps);
        prepared?;
        if count == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }

    /// Wait for at least one datagram. Call [`Self::refresh`] after submission or cancellation.
    pub async fn collect(&self, datagrams: &mut [Datagram], frames: &mut Vec<GuaranteedFrame>) -> io::Result<(usize, ConnectionId)> {
        poll_fn(|cx| {
            self.send_waker.register(cx.waker());
            let waker = Waker::from(self.send_waker.clone());
            let cx = &mut Context::from_waker(&waker);
            let result = (|| {
                if self.validation.is_cancelled() {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "path retired")));
                }
                let dcid = ready!(self.dcid.poll_borrow(cx))
                    .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "path CID binding retired"))?;
                let result = self.poll_collect(cx, dcid, datagrams, frames);
                if result.is_pending() {
                    self.dcid.refresh();
                }
                result.map(|result| result.map(|count| (count, dcid)))
            })();
            if result.is_ready() {
                self.cc.cancel();
            }
            self.send_waker.refresh(result.is_ready());
            result
        })
        .await
    }

    /// Register submitted packets under the CC lock, then debit validation credit.
    pub(crate) async fn send(&self, datagrams: &mut [Datagram], idle_timer: &ArcIdleTimer) -> io::Result<()> {
        let overhead = QuicProtocol::datagram_overhead(self.pathway);
        let retention = Epoch::EPOCHS.map(|epoch| self.cc.pto_base(epoch) * 3);
        let mut first = 0;
        while first < datagrams.len() {
            let mut sent_handshake = false;
            let sent = poll_fn(|cx| -> Poll<io::Result<Option<usize>>> {
                let mut waiter = self.io_waker.lock().unwrap();
                *waiter = None;
                // ACK handling takes the same lock as submission and completion.
                let mut cc = self.cc.lock();
                self.validation.credit().map_err(|error| io::Error::new(io::ErrorKind::BrokenPipe, error))?;
                if !self.is_active() && !datagrams[first].control_only {
                    return Poll::Ready(Ok(None));
                }
                let sent = {
                    let buffers: SmallVec<[_; QuicProtocol::MAX_DATAGRAMS]> =
                        datagrams[first..].iter().map(|datagram| IoSlice::new(&datagram.bytes)).collect();
                    match QuicProtocol::global().poll_send(cx, self.pathway, &buffers) {
                        Poll::Ready(sent) => sent?,
                        Poll::Pending => {
                            *waiter = Some(cx.waker().clone());
                            return Poll::Pending;
                        }
                    }
                };
                for datagram in &mut datagrams[first..first + sent] {
                    let mut packets = [None; 3];
                    let mut ack_eliciting = false;
                    for meta in datagram.packets.drain(..) {
                        let epoch = meta.epoch();
                        if let Some(space) = self.spaces.get(epoch) {
                            space.on_sent(meta.pn, meta.in_flight, retention[epoch]);
                        }
                        sent_handshake |= epoch == Epoch::Handshake;
                        ack_eliciting |= meta.content.is_ack_eliciting();
                        packets[epoch] = Some(meta);
                    }
                    if ack_eliciting {
                        let _ = idle_timer.on_sent_at(Instant::now());
                    }
                    self.on_sent(&mut cc, packets);
                }
                Poll::Ready(Ok(Some(sent)))
            })
            .await?;
            let Some(sent) = sent else { return Ok(()) };
            // Validation callbacks can acquire CC now that submission has released it.
            self.validation.on_sent(datagrams[first..first + sent].iter().map(|datagram| datagram.bytes.len() + overhead).sum());
            if sent_handshake {
                self.progress.on_handshake_sent();
            }
            if sent == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "UDP submitted zero datagrams"));
            }
            first += sent;
        }
        Ok(())
    }

    /// Recover unsubmitted packets in live spaces, then reuse buffers and release the CID.
    pub fn refresh(&self, datagrams: &mut [Datagram], frames: &mut Vec<GuaranteedFrame>) {
        let facts = self.progress.facts();
        let mut maps = None;
        if facts.is_mp_replaying() {
            let guard = self.mpbuf_states.lock_guard();
            if facts.is_mp_replaying() {
                maps = Some(guard);
            }
        }
        let discard_early = facts.has_selected_path() && !facts.is_handshake_done() && !self.is_active();
        let spaces = self.spaces.clone();
        let senders: [_; 2] = std::array::from_fn(|index| {
            spaces.iter().find(|space| space.epoch() as usize == index).map(|space| space.crypto().sender.clone())
        });
        let mut states: [_; 2] = std::array::from_fn(|index| {
            let sender = senders[index].as_ref()?;
            let maps = maps.as_deref_mut()?;
            let mut state = maps.try_get_state(&self.pathway, Epoch::EPOCHS[index]);
            sender.swap_state(&mut state);
            Some(state)
        });
        for datagram in datagrams {
            for meta in datagram.packets.drain(..) {
                if meta.path_responses > 0 {
                    self.validation.refresh();
                }
                if let Some(space) = self.spaces.get(meta.epoch()) {
                    if discard_early && meta.epoch() != Epoch::Data {
                        space.sent_journal().cancel(meta.pn, drop);
                    } else {
                        space.cancel(meta.pn, &mut std::iter::empty());
                    }
                }
            }
            datagram.bytes.clear();
        }
        if let Some(maps) = maps.as_deref_mut() {
            for (index, state) in states.iter_mut().enumerate() {
                if let Some(state) = state {
                    senders[index].as_ref().unwrap().swap_state(state);
                    maps.set_state(self.pathway, Epoch::EPOCHS[index], std::mem::take(state));
                }
            }
        }
        drop(maps);
        frames.clear();
        self.cc.refresh_budget();
        self.dcid.refresh();
    }
}
