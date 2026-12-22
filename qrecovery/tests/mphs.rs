use std::{
    sync::Arc,
    task::{Context, Waker},
};

use bytes::BytesMut;
use qbase::{
    Epoch,
    frame::{CryptoFrame, GuaranteedFrame},
    handshake::HandshakeFacts,
    net::{addr::EndpointAddr, route::Pathway},
    packet::{GetType, LongHeaderBuilder, Package, PacketBuffer, assemble::Metadata},
    role::Role,
};
use qrecovery::{crypto::CryptoStream, mphs::ArcMultiBufMap};
use tokio::io::AsyncWriteExt;

fn path(port: u16) -> Pathway {
    Pathway::new("127.0.0.1:4100".parse::<EndpointAddr>().unwrap(), format!("127.0.0.1:{port}").parse().unwrap())
}

fn packet(stream: &CryptoStream) -> Option<CryptoFrame> {
    let mut bytes = BytesMut::new();
    let mut bytes = bytes::BufMut::limit(&mut bytes, 64);
    let mut frames = Vec::new();
    let ty = LongHeaderBuilder::with_cid(Default::default(), Default::default()).initial(vec![]).get_type();
    let mut buffer = PacketBuffer::new(&mut bytes, false, 64, &mut frames, Metadata::new(ty), 0);
    let _ = stream.outgoing().poll_dump(&mut Context::from_waker(Waker::noop()), &mut buffer);
    frames.into_iter().find_map(|frame| match frame {
        GuaranteedFrame::Crypto(frame) => Some(frame),
        _ => None,
    })
}

fn collect(stream: &CryptoStream, maps: &ArcMultiBufMap, pathway: Pathway, epoch: Epoch) -> Option<CryptoFrame> {
    let mut maps = maps.lock_guard();
    let mut state = maps.try_get_state(&pathway, epoch);
    stream.sender.swap_state(&mut state);
    let frame = packet(stream);
    stream.sender.swap_state(&mut state);
    maps.set_state(pathway, epoch, state);
    frame
}

#[tokio::test]
async fn paths_advance_independently_and_acknowledgements_apply_to_new_paths() {
    let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
    let maps = ArcMultiBufMap::new();
    let stream = CryptoStream::new(Epoch::Initial, facts.clone(), maps.clone());

    stream.writer().write_all(&[42; 100]).await.unwrap();
    let first = collect(&stream, &maps, path(4200), Epoch::Initial).unwrap();
    assert_eq!(first.offset(), 0);
    assert_eq!(collect(&stream, &maps, path(4300), Epoch::Initial).unwrap(), first);
    let tail = collect(&stream, &maps, path(4200), Epoch::Initial).unwrap();
    assert_eq!(tail.offset(), first.range().end);
    assert!(collect(&stream, &maps, path(4200), Epoch::Initial).is_none());

    stream.outgoing().on_data_acked(&first);
    assert!(facts.is_mp_replaying());
    assert_eq!(collect(&stream, &maps, path(4400), Epoch::Initial).unwrap(), tail);
    stream.outgoing().on_data_acked(&tail);
    assert!(collect(&stream, &maps, path(4300), Epoch::Initial).is_none());
    stream.writer().flush().await.unwrap();
}

#[tokio::test]
async fn upgrade_keeps_the_winners_progress_and_clears_other_states() {
    let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
    let maps = ArcMultiBufMap::new();
    let stream = CryptoStream::new(Epoch::Initial, facts.clone(), maps.clone());

    stream.writer().write_all(&[42; 100]).await.unwrap();
    let first = collect(&stream, &maps, path(4200), Epoch::Initial).unwrap();
    collect(&stream, &maps, path(4300), Epoch::Initial).unwrap();
    {
        let mut maps = maps.lock_guard();
        maps.upgrade(&path(4300), &[Some(stream.sender.clone()), None]);
        facts.quit_mp_replaying();
    }
    assert_eq!(packet(&stream).unwrap().offset(), first.range().end);
    assert!(packet(&stream).is_none());
}

#[tokio::test]
async fn sparse_acknowledgements_are_inherited_without_resending_the_hole() {
    let maps = ArcMultiBufMap::new();
    let stream = CryptoStream::new(Epoch::Initial, Arc::new(HandshakeFacts::with_role(Role::Client)), maps.clone());

    stream.writer().write_all(&[42; 200]).await.unwrap();
    let first = collect(&stream, &maps, path(4200), Epoch::Initial).unwrap();
    let middle = collect(&stream, &maps, path(4200), Epoch::Initial).unwrap();
    stream.outgoing().on_data_acked(&middle);
    assert_eq!(collect(&stream, &maps, path(4300), Epoch::Initial).unwrap(), first);
    let next = collect(&stream, &maps, path(4300), Epoch::Initial).unwrap();
    assert_eq!(next.offset(), middle.range().end);
    stream.outgoing().on_data_acked(&first);
    assert_eq!(collect(&stream, &maps, path(4400), Epoch::Initial).unwrap().offset(), middle.range().end);
}

#[tokio::test]
async fn acknowledgement_waits_for_the_burst_then_updates_the_restored_state() {
    let maps = ArcMultiBufMap::new();
    let stream = CryptoStream::new(Epoch::Initial, Arc::new(HandshakeFacts::with_role(Role::Client)), maps.clone());

    stream.writer().write_all(b"ClientHello").await.unwrap();
    {
        let mut guard = maps.lock_guard();
        let mut state = guard.try_get_state(&path(4200), Epoch::Initial);
        stream.sender.swap_state(&mut state);
        let frame = packet(&stream).unwrap();
        let (started, start) = std::sync::mpsc::channel();
        let (done, completed) = std::sync::mpsc::channel();
        let outgoing = stream.outgoing();
        let thread = std::thread::spawn(move || {
            started.send(()).unwrap();
            outgoing.on_data_acked(&frame);
            done.send(()).unwrap();
        });
        start.recv().unwrap();
        assert!(completed.try_recv().is_err());
        // The waiting ACK must not keep the sender mutex locked.
        assert!(packet(&stream).is_none());
        stream.sender.swap_state(&mut state);
        guard.set_state(path(4200), Epoch::Initial, state);
        drop(guard);
        completed.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        thread.join().unwrap();
    }
    stream.writer().flush().await.unwrap();
    assert!(collect(&stream, &maps, path(4300), Epoch::Initial).is_none());
}

#[tokio::test]
async fn acknowledgement_racing_upgrade_does_not_repopulate_the_empty_map() {
    let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
    let maps = ArcMultiBufMap::new();
    let stream = CryptoStream::new(Epoch::Initial, facts.clone(), maps.clone());

    stream.writer().write_all(b"ClientHello").await.unwrap();
    let frame = collect(&stream, &maps, path(4200), Epoch::Initial).unwrap();
    {
        let mut guard = maps.lock_guard();
        guard.add(path(4300));
        let (started, start) = std::sync::mpsc::channel();
        let outgoing = stream.outgoing();
        let thread = std::thread::spawn(move || {
            started.send(()).unwrap();
            outgoing.on_data_acked(&frame);
        });
        start.recv().unwrap();
        guard.upgrade(&path(4300), &[Some(stream.sender.clone()), None]);
        facts.quit_mp_replaying();
        drop(guard);
        thread.join().unwrap();
    }
    stream.writer().flush().await.unwrap();
    // The selected path had not sent this range; the old path's ACK still confirms it.
    assert!(packet(&stream).is_none());
}

#[tokio::test]
async fn acknowledgement_updates_only_its_epoch_and_data_bypasses_multibufmap() {
    let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
    let maps = ArcMultiBufMap::new();
    let streams = Epoch::EPOCHS.map(|epoch| CryptoStream::new(epoch, facts.clone(), maps.clone()));
    for stream in &streams {
        stream.writer().write_all(b"hello").await.unwrap();
    }
    let frame = collect(&streams[0], &maps, path(4200), Epoch::Initial).unwrap();
    streams[0].outgoing().on_data_acked(&frame);
    assert!(collect(&streams[0], &maps, path(4300), Epoch::Initial).is_none());
    assert!(collect(&streams[1], &maps, path(4300), Epoch::Handshake).is_some());
    let frame = packet(&streams[2]).unwrap();
    streams[2].outgoing().on_data_acked(&frame);
    streams[2].writer().flush().await.unwrap();
    assert!(facts.is_mp_replaying());
}
