//! One-datagram fixture for receive and recovery tests, using production assembly.
use std::io;

use qbase::packet::assemble::Metadata;
use qprotocol::protocol::quic::QuicProtocol;
use qtransport::space::{ArcSpaces, Recover, Transmit};

use super::*;

pub(crate) struct Sender {
    transport: Arc<Transport>,
    path: Arc<Path>,
    bytes: BytesMut,
    pending: Option<Metadata>,
    heartbeat: bool,
}

impl Sender {
    pub(crate) fn new(transport: Arc<Transport>, path: Arc<Path>) -> Self {
        Self { transport, path, bytes: BytesMut::zeroed(1200), pending: None, heartbeat: false }
    }

    pub(crate) fn heartbeat(&mut self) {
        self.heartbeat = true;
    }

    pub(crate) fn prepare(&mut self) -> io::Result<bool> {
        if self.pending.is_some() {
            return Ok(true);
        }
        let credit = self.path.validation.credit().map_err(|error| io::Error::new(io::ErrorKind::BrokenPipe, error))?;
        let spaces = ArcSpaces::default();
        spaces.retire(Epoch::Handshake);
        spaces.add(self.transport.data.clone());
        self.path.cc.prepare_burst_budget(&mut Context::from_waker(std::task::Waker::noop()))?;
        let overhead = QuicProtocol::datagram_overhead(self.path.pathway);
        let length = credit.map_or(1200, |credit| 1200.min(credit.saturating_sub(overhead)));
        let mut ack = self.transport.data.rcvd_journal.ack_package(self.path.cc.need_ack(Epoch::Data));
        let mut validation = self.path.validation.clone();
        let mut ping = self.heartbeat.then_some(PingFrame);
        self.bytes.resize(length, 0);
        let (size, packets) = spaces.poll_dump(
            &mut Context::from_waker(std::task::Waker::noop()),
            &mut self.path.cc.lock(),
            overhead,
            ConnectionId::from_slice(b"original"),
            self.bytes.as_mut(),
            PacketContent::PathValidate,
            &mut Vec::new(),
            &mut [&mut ack, &mut validation, &mut ping],
        );
        self.bytes.truncate(size);
        self.pending = packets.into_iter().next();
        if size > 0 {
            self.heartbeat = false;
        }
        Ok(size > 0)
    }

    pub(crate) fn poll_send_with(
        &mut self,
        cx: &mut Context<'_>,
        mut submit: impl FnMut(&mut Context<'_>, Pathway, &[u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<bool>> {
        let Some(meta) = self.pending else {
            return Poll::Ready(Ok(false));
        };
        let retention = self.path.cc.pto_base(Epoch::Data) * 3;
        let mut cc = self.path.cc.lock();
        std::task::ready!(submit(cx, self.path.pathway, &self.bytes))?;
        Transmit::on_sent(self.transport.data.as_ref(), meta.pn, meta.in_flight, retention);
        self.path.on_sent(&mut cc, [None, None, self.pending.take()]);
        drop(cc);
        self.path.validation.on_sent(self.bytes.len() + QuicProtocol::datagram_overhead(self.path.pathway));
        Poll::Ready(Ok(true))
    }

    pub(crate) fn poll_send(&mut self, cx: &mut Context<'_>, protocol: &QuicProtocol) -> Poll<io::Result<bool>> {
        self.poll_send_with(cx, |cx, path, bytes| {
            protocol.poll_send(cx, path, &[std::io::IoSlice::new(bytes)]).map(|result| result.map(|_| bytes.len()))
        })
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        self.path.cc.refresh_budget();
        if let Some(meta) = self.pending.take() {
            Recover::cancel(self.transport.data.as_ref(), meta.pn, &mut std::iter::empty());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn ack_of_the_single_control_probe_recovers_the_stream_tail() {
    use qbase::frame::{HandshakeDoneFrame, io::SendFrame};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let [(client, ct, cp), (server, st, sp)] = pair(1);
    let mut sender = Sender::new(st.clone(), sp.clone());
    let (_, mut writer) = server.open_uni_stream().await.unwrap().unwrap();
    writer.write_all(b"tail").await.unwrap();
    let mut shutdown = Box::pin(writer.shutdown());
    assert!(futures::poll!(&mut shutdown).is_pending());
    emit(&mut sender);
    st.data.reliable_frames.send_frame([HandshakeDoneFrame]);
    emit(&mut sender);

    // Lose the first probe too. HANDSHAKE_DONE is now ahead of the stream in the recovery queue.
    tokio::time::advance(sp.cc.get_pto(Epoch::Data)).await;
    emit(&mut sender);
    assert!(!sender.prepare().unwrap());
    tokio::time::advance(sp.cc.get_pto(Epoch::Data)).await;
    let control = emit(&mut sender);
    let (pn, mut frames) = keys(&ct).open_data(parse(&control), |pn| ct.data.rcvd_journal.decode_pn(pn), Duration::ZERO).unwrap().unwrap();
    assert!(frames.any(|frame| matches!(frame.unwrap().0, Frame::HandshakeDone(_))));
    assert!(!sender.prepare().unwrap(), "a repeated Data PTO still sends only one probe");
    acknowledge(&st, ack(pn), &sp).unwrap();
    let pn = receive(&ct, &cp, &emit(&mut sender)).unwrap();
    let (_, mut reader) = client.accept_uni_stream().now_or_never().unwrap().unwrap();
    let mut body = Vec::new();
    reader.read_to_end(&mut body).now_or_never().unwrap().unwrap();
    assert_eq!(body, b"tail");
    acknowledge(&st, ack(pn), &sp).unwrap();
    shutdown.now_or_never().unwrap().unwrap();
}
