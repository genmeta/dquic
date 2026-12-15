//! Packet receive wiring for transport component tests.
use std::sync::Arc;

use bytes::Bytes;
use qbase::{
    Epoch,
    frame::{Frame, FrameReader},
    net::route::{Link, Pathway},
    packet::{GetType, PacketContent},
};
use qcongestion::Transport as _;
use qrecovery::journal::ArcRcvdJournal;

use crate::{
    Error,
    packet::{CipherPacket, PlainPacket, channel::PacketReceiver},
    path::Path,
};

#[allow(clippy::too_many_arguments)]
pub(super) async fn receive_packets<H, M>(
    mut packets: PacketReceiver<H>,
    epoch: Epoch,
    ack_delay_exponent: u32,
    mut keys: impl FnMut() -> Option<M>,
    journal: ArcRcvdJournal,
    mut admit_path: impl FnMut(Pathway, Link) -> Option<Arc<Path>>,
    mut open: impl FnMut(&M, CipherPacket<H>, Pathway) -> Result<Option<PlainPacket<H>>, Error>,
    mut inspect: impl FnMut(Epoch, &Arc<Path>) -> Result<(), Error>,
    mut dispatch: impl FnMut(&M, Epoch, Frame<Bytes>, &Arc<Path>, Link) -> Result<(), Error>,
    mut on_error: impl FnMut(Error),
) where
    H: GetType,
{
    let mut parsed_frames = Vec::with_capacity(8);
    while let Some((packet, pathway, link)) = packets.recv().await {
        let rcvd_at = tokio::time::Instant::now();
        parsed_frames.clear();
        let received_bytes = packet.payload_len();
        let Some(keys) = keys() else {
            break;
        };
        let result = open(&keys, packet, pathway).and_then(|opened| {
            if let Some(packet) = opened {
                let pn = packet.pn();
                let frames = FrameReader::new(packet.body(), packet.get_type(), ack_delay_exponent);
                let mut content = PacketContent::default();
                for frame in frames {
                    let (frame, fty) = frame?;
                    content += PacketContent::from(fty);
                    if matches!(frame, Frame::Padding(_)) {
                        continue;
                    }
                    parsed_frames.push(frame);
                }
                let Some(path) = admit_path(pathway, link) else {
                    return Ok(());
                };
                path.validation.on_received(received_bytes);
                path.wake_sender();
                inspect(epoch, &path)?;
                // CLOSE reaches the control owner even when ordinary component pipes are full.
                if let Some(frame) = parsed_frames.iter().find(|frame| matches!(frame, Frame::Close(_))) {
                    dispatch(&keys, epoch, frame.clone(), &path, link)?;
                    return Ok(());
                }
                for frame in parsed_frames.drain(..) {
                    dispatch(&keys, epoch, frame, &path, link)?;
                }
                let pto = path.cc.get_pto(epoch);
                journal.on_rcvd_pn(pn, content.is_ack_eliciting(), pto);
                path.cc.on_pkt_rcvd_at(epoch, pn, content.is_ack_eliciting(), rcvd_at);
                path.wake_sender();
            }
            Ok(())
        });
        if let Err(error) = result {
            on_error(error);
        }
    }
}
