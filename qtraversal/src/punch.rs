mod predictor;
mod puncher;
mod scheduler;
mod tx;

use std::future::Future;

pub use puncher::{ArcPuncher, PunchPacketEncoder};
use qbase::{
    frame::{ReliableFrame, io::SendFrame},
    net::{addr::EndpointAddr, route::Scopes},
};
use qprotocol::{ArcAddrBook, addr_book::Candidate};
use tokio::{sync::mpsc, task::JoinHandle};

impl<TX, PE> ArcPuncher<TX, PE>
where
    TX: SendFrame<ReliableFrame> + Clone + Send + Sync + 'static,
    PE: PunchPacketEncoder,
{
    /// After handshake confirmation, observe the global address book until the connection closes.
    /// A plain QUIC peer may never negotiate a candidate version.
    pub async fn observe_addr_book<F: Future>(&self, scopes: Scopes, closed: F) -> F::Output {
        tokio::pin!(closed);
        tokio::select! {
            biased;
            reason = &mut closed => return reason,
            // Disabled connections only wait for closure.
            true = self.wait_for_candidates() => {}
        }

        let (sender, mut subscription) = mpsc::unbounded_channel();
        ArcAddrBook::global().attach_puncher(sender);
        loop {
            tokio::select! {
                biased;
                reason = &mut closed => return reason,
                Some(event) = subscription.recv() => self.apply_candidate(event, scopes),
            }
        }
    }

    /// Consume AddrBook's queued candidates before returning, then observe ordered changes.
    /// Scope filtering belongs to this connection; endpoints and candidates are independent.
    /// The task drops the subscription when closed resolves or the book drops.
    pub fn observe_candidates(
        &self,
        mut subscription: mpsc::UnboundedReceiver<Candidate>,
        scopes: Scopes,
        closed: impl Future + Send + 'static,
    ) -> JoinHandle<()> {
        while let Ok(event) = subscription.try_recv() {
            self.apply_candidate(event, scopes);
        }
        let puncher = self.clone();
        tokio::spawn(async move {
            tokio::pin!(closed);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut closed => break,
                    change = subscription.recv() => match change {
                        Some(change) => puncher.apply_candidate(change, scopes),
                        None => break,
                    },
                }
            }
        })
    }

    fn apply_candidate(&self, event: Candidate, scopes: Scopes) {
        let link = match event {
            Candidate::New { link, .. } | Candidate::Invalid { link } => link,
        };
        let outer = EndpointAddr::direct(link.dst);
        if !outer.is_valid() || !outer.scope().is_some_and(|scope| scopes.contains(scope)) {
            return;
        }
        self.on_local_removed(link);
        if let Candidate::New { nat, .. } = event {
            self.on_local_added(link, 0, nat);
        }
    }
}
