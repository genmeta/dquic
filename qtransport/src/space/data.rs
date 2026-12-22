//! Application-data space and its CRYPTO, reliable-frame and stream sources.
use std::{
    io::Cursor,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use derive_more::Deref;
use qbase::{
    Epoch,
    cid::ConnectionId,
    frame::{
        AckFrame, PingFrame, ReliableFrame, StreamCtlFrame,
        io::{ReceiveFrame, SendFrame},
    },
    handshake::HandshakeFacts,
    net::waker::UnregisterWaker,
    packet::{DataHeader, OneRttHeader, PacketContent, PacketNumber, assemble::Package},
};
use qcongestion::CongestionController;
use qevent::quic::recovery::PacketLostTrigger;
use qrecovery::{
    crypto::CryptoStream,
    journal::{ArcRcvdJournal, ArcSentJournal},
    mphs::ArcMultiBufMap,
    streams::ArcDataStreams,
};
use smallvec::SmallVec;

use super::{Allocate, Encapsulate, Keys, Recover, Space, Transmit};
use crate::{ArcReliableFrames, Error, GuaranteedFrame, keys::ArcOneRttKeys, packet::encrypt::Packet};

/// Application-data space and all of its retransmittable frame sources.
#[derive(Deref)]
pub struct DataSpace {
    #[deref]
    pub space: Space<ArcOneRttKeys>,
    pub streams: ArcDataStreams<ArcReliableFrames>,
    pub reliable_frames: ArcReliableFrames,
}

impl DataSpace {
    pub fn new(
        initial_scid: ConnectionId,
        keys: ArcOneRttKeys,
        streams: ArcDataStreams<ArcReliableFrames>,
        reliable_frames: ArcReliableFrames,
        local_ack_delay_exponent: u32,
        facts: Arc<HandshakeFacts>,
        mpbuf_states: ArcMultiBufMap,
    ) -> Self {
        let mut space = Space::new(Epoch::Data, initial_scid, keys, facts, mpbuf_states);
        space.rcvd_journal = space.rcvd_journal.with_ack_delay_exponent(local_ack_delay_exponent);
        Self { space, streams, reliable_frames }
    }

    // Return one packet's frames to their owners while CC keeps the original in flight.
    fn requeue_stream_for_probe(&self, cc: &CongestionController) -> bool {
        let mut journal = self.sent_journal.lock_guard();
        cc.in_flight_packet().any(|pn| {
            let has_stream = journal.packet(pn).is_some() && journal.frames(pn).any(|frame| matches!(frame, GuaranteedFrame::Stream(_)));
            has_stream && journal.resend(pn, |frame| self.recover(frame))
        })
    }
}

impl ReceiveFrame<AckFrame> for DataSpace {
    /// Return the ACK for congestion feedback.
    type Output = AckFrame;

    /// The caller holds the receiving path's CC lock before entering the journal.
    fn recv_frame(&self, frame: AckFrame) -> Result<Self::Output, Error> {
        let acknowledged = self.sent_journal.on_acked(&frame, |frame| match frame {
            GuaranteedFrame::Crypto(frame) => self.crypto.outgoing().on_data_acked(frame),
            GuaranteedFrame::Stream(frame) => self.streams.on_data_acked(*frame),
            GuaranteedFrame::Reliable(ReliableFrame::StreamCtl(StreamCtlFrame::ResetStream(frame))) => self.streams.on_reset_acked(*frame),
            _ => {}
        })?;
        if let Some(generation) = acknowledged {
            self.keys.on_ack(generation);
        }
        Ok(frame)
    }
}

impl Allocate for DataSpace {
    fn pn_and_keys(&self) -> Option<((u64, PacketNumber), Keys)> {
        // Serialize generation selection and PN allocation across every sending path.
        let mut journal = self.sent_journal.lock_guard();
        if !journal.has_control_capacity() {
            return None;
        }
        let keys = self.keys.sealing_keys().expect("data packet keys would be updated automatically");
        let pn = journal.next_pn().expect("packet number space is hard to be exhausted");
        Some((pn, Keys::Short(keys)))
    }
}

impl Transmit for DataSpace {
    fn epoch(&self) -> Epoch {
        self.epoch
    }

    fn crypto(&self) -> &CryptoStream {
        &self.crypto
    }

    fn sent_journal(&self) -> &ArcSentJournal {
        &self.sent_journal
    }

    fn rcvd_journal(&self) -> &ArcRcvdJournal {
        &self.rcvd_journal
    }
}

impl qcongestion::Resend for DataSpace {
    fn resend(&self, _: PacketLostTrigger, pns: &mut dyn Iterator<Item = u64>) {
        self.sent_journal.resend(pns, |frame| self.recover(frame));
    }
}

impl Recover for DataSpace {
    fn recover(&self, frame: &GuaranteedFrame) {
        match frame {
            GuaranteedFrame::Crypto(frame) => self.crypto.outgoing().may_loss_data(frame),
            GuaranteedFrame::Stream(frame) => self.streams.may_loss_data(frame),
            GuaranteedFrame::Reliable(frame) => self.reliable_frames.send_frame([frame.clone()]),
        }
    }

    // Data keys remain usable until their last handle is dropped.
    fn retire(&self) {}

    fn cancel(&self, pn: u64, frames: &mut dyn Iterator<Item = GuaranteedFrame>) {
        for frame in frames {
            self.recover(&frame);
        }
        self.sent_journal.cancel(pn, |frame| self.recover(&frame));
    }
}

impl UnregisterWaker for DataSpace {
    fn unregister(&self, waker: &Waker) {
        self.space.unregister(waker);
        self.reliable_frames.unregister(waker);
        self.streams.unregister(waker);
    }
}

impl Encapsulate for DataSpace {
    fn packet(&self, dcid: ConnectionId) -> Option<Packet> {
        let header = OneRttHeader::new(Default::default(), dcid);
        let (pn, keys) = self.pn_and_keys()?;
        Some(Packet::new(DataHeader::Short(header), pn, keys))
    }

    #[allow(clippy::too_many_arguments)]
    fn poll_dump(
        &self,
        cx: &mut Context<'_>,
        cc: &mut CongestionController,
        dcid: ConnectionId,
        datagram: &mut Cursor<&mut [u8]>,
        packet_content: PacketContent,
        frames: &mut Vec<GuaranteedFrame>,
        sources: &mut [&mut dyn for<'b> Package<&'b mut [u8]>],
    ) -> Poll<(Option<Packet>, usize)> {
        let Some(mut packet) = self.packet(dcid) else {
            return Poll::Ready((None, 0));
        };
        let start = frames.len();
        let offset = datagram.position() as usize;
        let probe_quota = cc.probe_quota(self.epoch());
        let mut probe = (probe_quota > 0).then_some(PingFrame);
        let quota = cc.send_quota().max(probe_quota);
        let mut crypto = self.crypto().outgoing();
        let mut reliable = self.reliable_frames.clone();
        let mut streams = self.streams.clone();
        let mut sources: SmallVec<[&mut dyn Package<&mut [u8]>; 12]> =
            sources.iter_mut().map(|source| &mut **source as &mut dyn Package<&mut [u8]>).collect();
        sources.push(&mut probe);
        // Standby and reserved packets only service validation, ACK and PING sources.
        let control_only = packet_content == PacketContent::JustPing || !self.sent_journal().has_capacity();
        let packet_content = if control_only {
            PacketContent::PathValidate
        } else {
            sources.push(&mut crypto);
            sources.push(&mut reliable);
            sources.push(&mut streams);
            packet_content
        };
        let result = packet.assemble(cx, datagram, quota, packet_content, frames, &mut sources);
        drop(sources);
        match result {
            Poll::Ready((size, _)) if size > 0 => {
                // Append to the same probe only when normal assembly left it with just PING and possibly ACK.
                if probe_quota > 0 && !control_only && packet.meta.content == PacketContent::JustPing && self.requeue_stream_for_probe(cc) {
                    let _ = packet.assemble(cx, datagram, quota, packet_content, frames, &mut [&mut streams]);
                }
                let size = packet.len();
                datagram.set_position((offset + size) as u64);
                Poll::Ready((Some(packet), size))
            }
            result => {
                self.cancel(packet.pn.0, &mut frames.drain(start..));
                result.map(|_| (None, 0))
            }
        }
    }
}
