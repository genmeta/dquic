use std::{future::poll_fn, task::Poll};

use crate::*;

async fn wait_for_initial_probe(cc: &ArcCC) -> std::io::Result<usize> {
    let mut polls = 0;
    poll_fn(|cx| {
        polls += 1;
        cc.prepare_burst_budget(cx)?;
        if cc.need_probe(Epoch::Initial) == 0 {
            Poll::Pending
        } else {
            cc.cancel();
            Poll::Ready(Ok(polls))
        }
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn pending_pto_wakes_the_sender_only_when_due() {
    let handshake = Arc::new(HandshakeFacts::with_role(Role::Server));
    let cc = controller_with(handshake, trackers(Arc::new(NoopFeedback)));
    let started = Instant::now();
    cc.on_pkt_sent(Epoch::Initial, 0, PacketContent::EffectivePayload, MSS, true, None);
    let pto = cc.get_pto(Epoch::Initial);
    let polls = tokio::time::timeout(2 * pto, wait_for_initial_probe(&cc)).await.unwrap().unwrap();
    assert_eq!(polls, 2, "only registration and PTO expiry should poll the sender");
    assert!((pto..=pto + Duration::from_millis(10)).contains(&started.elapsed()));
}

#[tokio::test(start_paused = true)]
async fn recovery_timeout_wakes_the_sender_before_the_next_pto() {
    let handshake = Arc::new(HandshakeFacts::with_role(Role::Client));
    let cc = controller_with(handshake, trackers(Arc::new(NoopFeedback)));
    let started = Instant::now();
    // Initial ACKs keep the window open without resetting the client's PTO backoff.
    for pn in 0.. {
        cc.on_pkt_sent(Epoch::Initial, pn, PacketContent::EffectivePayload, MSS, true, None);
        tokio::time::advance(Duration::from_millis(9)).await;
        cc.on_ack_rcvd(Epoch::Initial, &ack(pn));
        let result = tokio::time::timeout_at(started + Duration::from_secs(60), wait_for_initial_probe(&cc)).await.unwrap();
        if let Err(error) = result {
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
            break;
        }
    }
    let elapsed = started.elapsed();
    assert!((Duration::from_secs(30)..=Duration::from_millis(30_010)).contains(&elapsed), "recovery timed out at {elapsed:?}");
}

#[tokio::test(start_paused = true)]
async fn initial_acks_do_not_extend_the_minimum_pto_timeout() {
    for acknowledge in [false, true] {
        let handshake = Arc::new(HandshakeFacts::with_role(Role::Client));
        let cc = controller_with(handshake.clone(), trackers(Arc::new(NoopFeedback)));
        let started = Instant::now();
        cc.on_pkt_sent(Epoch::Initial, 0, PacketContent::EffectivePayload, MSS, true, None);
        // Seed a short RTT so ten backed-off PTOs fit inside the minimum window.
        tokio::time::advance(Duration::from_millis(9)).await;
        cc.on_ack_rcvd(Epoch::Initial, &ack(0));
        for pn in 1..=10 {
            tokio::time::advance(cc.get_pto(Epoch::Initial)).await;
            cc.do_tick().expect("ten PTOs alone must not end recovery before 30 seconds");
            cc.on_pkt_sent(Epoch::Initial, pn, PacketContent::EffectivePayload, MSS, true, None);
            if acknowledge {
                tokio::time::advance(Duration::from_millis(9)).await;
                cc.on_ack_rcvd(Epoch::Initial, &ack(pn));
            }
        }
        assert!(!handshake.has_handshake_key());
        assert!(started.elapsed() < Duration::from_secs(30));
        assert!(cc.get_pto(Epoch::Initial) > cc.pto_base(Epoch::Initial));

        let deadline = started + Duration::from_secs(30);
        tokio::time::advance(deadline - Instant::now() - Duration::from_nanos(1)).await;
        cc.do_tick().unwrap();
        if acknowledge {
            // Even a fresh Initial ACK immediately before expiry cannot restart the window.
            cc.on_pkt_sent(Epoch::Initial, 11, PacketContent::EffectivePayload, MSS, true, None);
            cc.on_ack_rcvd(Epoch::Initial, &ack(11));
        }
        tokio::time::advance(Duration::from_nanos(1)).await;
        assert_eq!(cc.do_tick().unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }
}

#[tokio::test(start_paused = true)]
async fn slow_handshake_still_requires_ten_ptos() {
    let handshake = Arc::new(HandshakeFacts::with_role(Role::Client));
    let cc = controller_with(handshake, trackers(Arc::new(NoopFeedback)));
    cc.on_pkt_sent(Epoch::Initial, 0, PacketContent::EffectivePayload, MSS, true, None);
    tokio::time::advance(Duration::from_secs(1)).await;
    cc.on_ack_rcvd(Epoch::Initial, &ack(0));
    for pn in 1..=10 {
        tokio::time::advance(cc.get_pto(Epoch::Initial)).await;
        let result = cc.do_tick();
        if pn < 10 {
            result.unwrap();
            cc.on_pkt_sent(Epoch::Initial, pn, PacketContent::EffectivePayload, MSS, true, None);
        } else {
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn validated_ack_starts_a_new_recovery_window_for_the_next_flight() {
    let cc = controller();
    cc.do_tick().unwrap();
    cc.on_pkt_sent(Epoch::Data, 0, PacketContent::EffectivePayload, MSS, true, None);
    tokio::time::advance(cc.get_pto(Epoch::Data)).await;
    cc.do_tick().unwrap();
    cc.on_pkt_sent(Epoch::Data, 1, PacketContent::EffectivePayload, MSS, true, None);
    tokio::time::advance(Duration::from_millis(1)).await;
    cc.on_ack_rcvd(Epoch::Data, &AckFrame::new(1u32.into(), 0u32.into(), 1u32.into(), vec![], None));
    assert_eq!(cc.get_pto(Epoch::Data), cc.pto_base(Epoch::Data));

    // Time spent idle after a successful ACK cannot consume the next flight's grace period.
    tokio::time::advance(Duration::from_secs(40)).await;
    cc.do_tick().unwrap();
    let started = Instant::now();
    cc.on_pkt_sent(Epoch::Data, 2, PacketContent::EffectivePayload, MSS, true, None);
    for pn in 3..=12 {
        tokio::time::advance(cc.get_pto(Epoch::Data)).await;
        cc.do_tick().expect("a new flight must receive its own 30-second recovery window");
        cc.on_pkt_sent(Epoch::Data, pn, PacketContent::EffectivePayload, MSS, true, None);
    }
    assert!(started.elapsed() < Duration::from_secs(30));
    tokio::time::advance(started + Duration::from_secs(30) - Instant::now()).await;
    assert_eq!(cc.do_tick().unwrap_err().kind(), std::io::ErrorKind::TimedOut);
}
