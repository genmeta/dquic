mod tests {
    use std::{
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
    };

    use qbase::{
        error::{Error, ErrorKind, QuicError},
        frame::{CryptoFrame, io::ReceiveFrame},
        handshake::HandshakeFacts,
        packet::{Package, assemble::Metadata},
        role::Role,
        varint::VarInt,
    };
    use qrecovery::crypto::CryptoStream;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    fn single_path_stream() -> CryptoStream {
        let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
        facts.quit_mp_replaying();
        CryptoStream::new(qbase::Epoch::Initial, facts, Default::default())
    }

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct TestPacket(bytes::BytesMut);

    // Safety: delegate storage and initialized-length updates to BytesMut.
    unsafe impl bytes::BufMut for TestPacket {
        fn remaining_mut(&self) -> usize {
            64 - self.0.len()
        }

        unsafe fn advance_mut(&mut self, count: usize) {
            unsafe { self.0.advance_mut(count) }
        }

        fn chunk_mut(&mut self) -> &mut bytes::buf::UninitSlice {
            self.0.chunk_mut()
        }
    }

    impl TestPacket {
        fn load(&mut self, source: &mut impl Package<Self>) -> Result<usize, ()> {
            use qbase::packet::{
                PacketBuffer, Type,
                r#type::long::{Type as Long, Ver1},
            };
            let limits_quota = 64;
            let meta = Metadata { pktlen: self.0.len(), ..Metadata::new(Type::Long(Long::V1(Ver1::INITIAL))) };
            let mut frames = Vec::new();
            let mut buffer = PacketBuffer::new(self, false, limits_quota, &mut frames, meta, 0);
            match source.poll_dump(&mut Context::from_waker(Waker::noop()), &mut buffer) {
                std::task::Poll::Ready(n) if n > 0 => Ok(n),
                _ => Err(()),
            }
        }
    }

    #[tokio::test]
    async fn disjoint_lost_crypto_ranges_share_one_packet() {
        use qbase::{
            frame::{Frame, FrameReader},
            packet::{
                Type,
                r#type::long::{Type as Long, Ver1},
            },
        };

        let stream = single_path_stream();
        stream.writer().write_all(&[42; 20]).await.unwrap();
        let mut first = TestPacket(bytes::BytesMut::with_capacity(64));
        first.load(&mut stream.outgoing()).unwrap();
        for offset in [5u32, 15] {
            stream.outgoing().on_data_acked(&CryptoFrame::new(offset.into(), 5u32.into()));
        }
        stream.outgoing().may_loss_data(&CryptoFrame::new(0u32.into(), 20u32.into()));

        let mut packet = TestPacket(bytes::BytesMut::with_capacity(64));
        packet.load(&mut stream.outgoing()).unwrap();
        let ranges = FrameReader::new(packet.0.freeze(), Type::Long(Long::V1(Ver1::INITIAL)), 3)
            .map(|frame| {
                let Frame::Crypto(frame, bytes) = frame.unwrap().0 else {
                    panic!("expected CRYPTO")
                };
                assert_eq!(bytes.as_ref(), &[42; 5]);
                frame.range()
            })
            .collect::<Vec<_>>();
        assert_eq!(ranges, [0..5, 10..15]);
    }

    #[tokio::test]
    async fn crypto_acknowledgement_does_not_end_path_racing() {
        let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
        let stream = CryptoStream::new(qbase::Epoch::Initial, facts.clone(), Default::default());
        stream.writer().write_all(b"hello world").await.unwrap();
        let mut packet = TestPacket(bytes::BytesMut::with_capacity(64));
        packet.load(&mut stream.outgoing()).unwrap();
        stream.outgoing().on_data_acked(&CryptoFrame::new(0u32.into(), 11u32.into()));
        assert!(facts.is_mp_replaying());
        stream.writer().flush().await.unwrap();
        let mut empty = TestPacket(bytes::BytesMut::with_capacity(64));
        assert!(empty.load(&mut stream.outgoing()).is_err());
    }

    #[tokio::test]
    async fn concurrent_paths_each_replay_the_complete_initial_flight_once() {
        use qbase::frame::io::WriteDataFrame;

        let maps = qrecovery::mphs::ArcMultiBufMap::new();
        let stream = CryptoStream::new(qbase::Epoch::Initial, Arc::new(HandshakeFacts::with_role(Role::Client)), maps.clone());
        stream.writer().write_all(b"ClientHello").await.unwrap();
        let mut expected = bytes::BytesMut::new();
        expected.put_data_frame(&CryptoFrame::new(0u32.into(), 11u32.into()), &b"ClientHello".as_slice());
        let barrier = std::sync::Barrier::new(8);

        std::thread::scope(|scope| {
            let workers = (0..8)
                .map(|index| {
                    let stream = &stream;
                    let barrier = &barrier;
                    let maps = &maps;
                    let pathway = qbase::net::route::Pathway::new(
                        "127.0.0.1:4000".parse::<qbase::net::addr::EndpointAddr>().unwrap(),
                        format!("127.0.0.1:{}", 4100 + index).parse().unwrap(),
                    );
                    scope.spawn(move || {
                        let mut packets = Vec::new();
                        for _ in 0..32 {
                            barrier.wait();
                            let mut packet = TestPacket(bytes::BytesMut::with_capacity(64));
                            let mut maps = maps.lock_guard();
                            let mut state = maps.try_get_state(&pathway, qbase::Epoch::Initial);
                            stream.sender.swap_state(&mut state);
                            let result = packet.load(&mut stream.outgoing());
                            stream.sender.swap_state(&mut state);
                            maps.set_state(pathway, qbase::Epoch::Initial, state);
                            packets.push((result, packet.0));
                        }
                        packets
                    })
                })
                .collect::<Vec<_>>();
            for worker in workers {
                for (pass, (result, packet)) in worker.join().unwrap().into_iter().enumerate() {
                    if pass == 0 {
                        assert_eq!(result, Ok(1));
                        assert_eq!(packet, expected);
                    } else {
                        assert!(result.is_err());
                        assert!(packet.is_empty());
                    }
                }
            }
        });
    }

    #[tokio::test]
    async fn selecting_a_path_does_not_rearm_in_flight_crypto() {
        let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
        let stream = CryptoStream::new(qbase::Epoch::Initial, facts.clone(), Default::default());
        stream.writer().write_all(b"ClientHello").await.unwrap();
        let mut outgoing = stream.outgoing();
        let mut first = TestPacket(bytes::BytesMut::with_capacity(64));
        first.load(&mut outgoing).unwrap();

        let mut second = TestPacket(bytes::BytesMut::with_capacity(64));
        assert!(second.load(&mut stream.outgoing()).is_err());

        facts.quit_mp_replaying();
        let mut selected = TestPacket(bytes::BytesMut::with_capacity(64));
        assert!(selected.load(&mut stream.outgoing()).is_err());
        let mut blocked = TestPacket(bytes::BytesMut::with_capacity(64));
        assert!(blocked.load(&mut stream.outgoing()).is_err());

        stream.outgoing().on_data_acked(&CryptoFrame::new(0u32.into(), 11u32.into()));
        assert!(blocked.load(&mut outgoing).is_err());
        stream.writer().flush().await.unwrap();
    }

    #[tokio::test]
    async fn quitting_multipath_handshaking_preserves_acknowledgment_of_all_sent_ranges() {
        use qbase::{
            frame::{Frame, FrameReader},
            packet::{
                Type,
                r#type::long::{Type as Long, Ver1},
            },
        };

        let crypto_frame = |packet: &TestPacket| {
            let mut frames = FrameReader::new(packet.0.clone().freeze(), Type::Long(Long::V1(Ver1::INITIAL)), 3);
            let Frame::Crypto(frame, _) = frames.next().unwrap().unwrap().0 else {
                panic!("expected CRYPTO")
            };
            frame
        };

        let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
        let stream = CryptoStream::new(qbase::Epoch::Initial, facts.clone(), Default::default());
        stream.writer().write_all(&[42; 100]).await.unwrap();
        let mut first = TestPacket(bytes::BytesMut::with_capacity(64));
        first.load(&mut stream.outgoing()).unwrap();
        let prefix = crypto_frame(&first);
        facts.quit_mp_replaying();
        let mut second = TestPacket(bytes::BytesMut::with_capacity(64));
        second.load(&mut stream.outgoing()).unwrap();
        let suffix = crypto_frame(&second);
        assert_eq!(suffix.offset(), prefix.range().end);
        assert_eq!(suffix.range().end, 100);

        // Both the previously flighting prefix and the newly loaded suffix remain ACKable.
        stream.outgoing().on_data_acked(&prefix);
        stream.outgoing().on_data_acked(&suffix);
        let mut empty = TestPacket(bytes::BytesMut::with_capacity(64));
        assert!(empty.load(&mut stream.outgoing()).is_err());
        stream.writer().flush().await.unwrap();
    }

    #[tokio::test]
    async fn receiver_retirement_wakes_reader_and_preserves_crypto_retransmission() {
        let stream = single_path_stream();
        let mut reader = stream.reader();
        let mut writer = stream.writer();
        writer.write_all(b"ServerHello").await.unwrap();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut bytes = [0; 8];
        assert!(Pin::new(&mut reader).poll_read(&mut cx, &mut ReadBuf::new(&mut bytes)).is_pending());
        assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
        let mut packet = TestPacket(bytes::BytesMut::with_capacity(64));
        packet.load(&mut stream.outgoing()).unwrap();

        stream.recver.retire();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(reader.read(&mut bytes).await.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
        let frame = CryptoFrame::new(0u32.into(), 11u32.into());
        stream.outgoing().may_loss_data(&frame);
        let mut retransmission = TestPacket(bytes::BytesMut::with_capacity(64));
        retransmission.load(&mut stream.outgoing()).unwrap();
        assert_eq!(retransmission.0, packet.0);
        stream.outgoing().on_data_acked(&frame);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
        writer.flush().await.unwrap();
        stream.incoming().recv_frame((CryptoFrame::new(0u32.into(), 4u32.into()), bytes::Bytes::from_static(b"late"))).unwrap();
        assert!(reader.read(&mut bytes).await.is_err());
    }

    #[tokio::test]
    async fn sender_retirement_wakes_flush_and_leaves_receiver_running() {
        let stream = single_path_stream();
        let mut writer = stream.writer();
        writer.write_all(b"pending").await.unwrap();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
        stream.sender.retire();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(writer.flush().await.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(stream.writer().write(b"late").await.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        let mut packet = TestPacket(bytes::BytesMut::with_capacity(64));
        assert!(packet.load(&mut stream.outgoing()).is_err());
        stream.outgoing().on_data_acked(&CryptoFrame::new(0u32.into(), 7u32.into()));
        stream.outgoing().may_loss_data(&CryptoFrame::new(0u32.into(), 7u32.into()));
        assert!(packet.0.is_empty());
        stream.incoming().recv_frame((CryptoFrame::new(0u32.into(), 4u32.into()), bytes::Bytes::from_static(b"peer"))).unwrap();
        let mut bytes = [0; 4];
        stream.reader().read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"peer");
    }

    #[tokio::test]
    async fn connection_error_wakes_both_sides_and_preserves_the_cause() {
        let stream = single_path_stream();
        let mut reader = stream.reader();
        let mut writer = stream.writer();
        writer.write_all(b"pending").await.unwrap();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut bytes = [0; 8];
        assert!(Pin::new(&mut reader).poll_read(&mut cx, &mut ReadBuf::new(&mut bytes)).is_pending());
        assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());

        let error = Error::from(QuicError::with_default_fty(ErrorKind::Crypto(40), "handshake failed"));
        stream.on_error(&error);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
        stream.on_error(&QuicError::with_default_fty(ErrorKind::Internal, "late error").into());
        stream.sender.retire();
        stream.recver.retire();
        for failure in [
            reader.read(&mut bytes).await.unwrap_err(),
            stream.writer().write(b"late").await.unwrap_err(),
            writer.flush().await.unwrap_err(),
            writer.shutdown().await.unwrap_err(),
        ] {
            let cause = failure.get_ref().unwrap().downcast_ref::<Error>().unwrap();
            assert_eq!(cause, &error);
        }
        let mut packet = TestPacket(bytes::BytesMut::with_capacity(64));
        assert!(packet.load(&mut stream.outgoing()).is_err());
        assert!(packet.0.is_empty());
    }

    #[tokio::test]
    async fn shutdown_is_unsupported_and_keeps_unacknowledged_data() {
        let stream = single_path_stream();
        stream.writer().write_all(b"outgoing").await.unwrap();
        assert_eq!(stream.writer().shutdown().await.unwrap_err().kind(), std::io::ErrorKind::Unsupported,);
        let mut packet = TestPacket(bytes::BytesMut::with_capacity(64));
        packet.load(&mut stream.outgoing()).unwrap();
        assert!(packet.0.ends_with(b"outgoing"));
        stream.writer().write_all(b"still open").await.unwrap();
    }

    #[tokio::test]
    async fn acknowledging_crypto_wakes_flush() {
        let stream = single_path_stream();
        let mut writer = stream.writer();
        writer.write_all(b"hello").await.unwrap();
        let mut packet = TestPacket(bytes::BytesMut::with_capacity(64));
        packet.load(&mut stream.outgoing()).unwrap();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
        stream.outgoing().on_data_acked(&CryptoFrame::new(0u32.into(), 5u32.into()));
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        writer.flush().await.unwrap();
    }

    #[test]
    fn contiguous_crypto_acks_reopen_the_send_window() {
        use qbase::{
            frame::GuaranteedFrame,
            packet::{
                PacketBuffer, Type,
                r#type::long::{Type as Long, Ver1},
            },
        };
        use qrecovery::crypto::CryptoOutgoing;

        let window = if cfg!(target_os = "espidf") {
            16 * 1024
        } else {
            32 * 1024
        };
        let data = vec![42; window * 2];
        let stream = single_path_stream();
        let mut writer = stream.writer();
        let mut outgoing = stream.outgoing();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);

        assert!(matches!(Pin::new(&mut writer).poll_write(&mut cx, &data), Poll::Ready(Ok(n)) if n == window));
        let next_frame = |outgoing: &mut CryptoOutgoing| {
            let mut bytes = [0; 64];
            let mut payload = bytes.as_mut_slice();
            let mut frames = Vec::new();
            let mut buffer = PacketBuffer::new(&mut payload, false, 64, &mut frames, Metadata::new(Type::Long(Long::V1(Ver1::INITIAL))), 0);
            assert_eq!(outgoing.poll_dump(&mut Context::from_waker(Waker::noop()), &mut buffer), Poll::Ready(1));
            let [GuaranteedFrame::Crypto(frame)] = frames.as_slice() else {
                panic!("expected one CRYPTO frame")
            };
            *frame
        };
        let prefix = next_frame(&mut outgoing);
        let tail = next_frame(&mut outgoing);
        assert_eq!(prefix.offset(), 0);
        assert_eq!(tail.offset(), prefix.range().end);

        let pending = &data[window..];
        assert!(Pin::new(&mut writer).poll_write(&mut Context::from_waker(Waker::noop()), pending).is_pending());
        assert!(Pin::new(&mut writer).poll_write(&mut cx, pending).is_pending());
        outgoing.on_data_acked(&tail);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        assert!(Pin::new(&mut writer).poll_write(&mut cx, pending).is_pending());

        outgoing.on_data_acked(&prefix);
        let released = tail.range().end as usize;
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(matches!(Pin::new(&mut writer).poll_write(&mut cx, pending), Poll::Ready(Ok(n)) if n == released));
        let pending = &pending[released..];
        assert!(Pin::new(&mut writer).poll_write(&mut cx, pending).is_pending());
        outgoing.on_data_acked(&tail);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(Pin::new(&mut writer).poll_write(&mut cx, pending).is_pending());
        assert_eq!(next_frame(&mut outgoing).offset(), released as u64);
    }

    #[test]
    fn sparse_crypto_cannot_allocate_an_unbounded_handshake_buffer() {
        let stream = single_path_stream();
        let result = stream
            .incoming()
            .recv_frame((CryptoFrame::new(VarInt::from_u32(256 * 1024), VarInt::from_u32(1)), bytes::Bytes::from_static(b"x")));
        assert!(matches!(result, Err(error) if error.kind() == qbase::error::ErrorKind::CryptoBufferExceeded));
    }

    #[tokio::test]
    async fn test_read() {
        let crypto_stream: CryptoStream = single_path_stream();
        crypto_stream.writer().write_all(b"hello world").await.unwrap();

        crypto_stream
            .incoming()
            .recv_frame((CryptoFrame::new(VarInt::from_u32(0), VarInt::from_u32(11)), bytes::Bytes::copy_from_slice(b"hello world")))
            .unwrap();
        let mut buf = [0u8; 11];
        crypto_stream.reader().read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf[..], b"hello world");
    }
}

mod poll_tests {
    use std::{
        sync::Arc,
        task::{Context, Poll, Waker},
    };

    use bytes::{BufMut, Bytes, BytesMut};
    use qbase::{
        Epoch,
        frame::{AckFrame, CryptoFrame, Frame, FrameReader, PingFrame},
        handshake::HandshakeFacts,
        packet::{Assemble, GetType, LongHeaderBuilder, Package, PacketBuffer, PacketContent, Type, assemble::Metadata},
        role::Role,
    };
    use qrecovery::crypto::*;
    use tokio::io::AsyncWriteExt;

    fn crypto_frames(
        stream: &CryptoStream,
        ty: Type,
        mut prefix: impl Package<bytes::buf::Limit<BytesMut>>,
        credit: usize,
    ) -> Vec<(u64, Bytes)> {
        let mut bytes = BytesMut::new().limit(64);
        let mut frames = Vec::new();
        let mut buffer = PacketBuffer::new(&mut bytes, false, credit, &mut frames, Metadata::new(ty), 0);
        let mut cx = Context::from_waker(Waker::noop());
        let _ = buffer.assemble(&mut cx, PacketContent::EffectivePayload, &mut [&mut prefix, &mut stream.outgoing()]);
        FrameReader::new(bytes.into_inner().freeze(), ty, 3)
            .filter_map(|frame| match frame.unwrap().0 {
                Frame::Crypto(frame, data) => Some((frame.offset(), data)),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn only_nonempty_initial_and_handshake_packets_repeat_flighting_crypto() {
        let header = || LongHeaderBuilder::with_cid(Default::default(), Default::default());
        for (epoch, ty) in [
            (Epoch::Initial, header().initial(vec![]).get_type()),
            (Epoch::Handshake, header().handshake().get_type()),
            (Epoch::Data, Type::Short(0.into())),
        ] {
            let facts = Arc::new(HandshakeFacts::with_role(Role::Server));
            facts.quit_mp_replaying();
            let stream = CryptoStream::new(epoch, facts, Default::default());
            let hello = [(0, Bytes::from_static(b"ServerHello"))];
            stream.writer().write_all(b"ServerHello").await.unwrap();
            assert_eq!(crypto_frames(&stream, ty, None::<PingFrame>, 64), hello);
            assert!(crypto_frames(&stream, ty, None::<PingFrame>, 64).is_empty());
            let ack = AckFrame::new(1u32.into(), 0u32.into(), 0u32.into(), vec![], None);
            let expected = if epoch == Epoch::Data {
                &[][..]
            } else {
                &hello[..]
            };
            assert_eq!(crypto_frames(&stream, ty, ack, 64), expected, "{epoch:?}");
            assert_eq!(crypto_frames(&stream, ty, PingFrame, 64), expected, "{epoch:?}");
            stream.outgoing().on_data_acked(&CryptoFrame::new(0u32.into(), 11u32.into()));
            assert!(crypto_frames(&stream, ty, PingFrame, 64).is_empty());
        }
    }

    #[tokio::test]
    async fn piggyback_respects_credit_acknowledged_gaps_and_regular_crypto() {
        let stream = CryptoStream::new(Epoch::Initial, Arc::new(HandshakeFacts::with_role(Role::Client)), Default::default());
        let ty = LongHeaderBuilder::with_cid(Default::default(), Default::default()).initial(vec![]).get_type();
        let send = |credit| crypto_frames(&stream, ty, PingFrame, credit);
        stream.writer().write_all(b"abc").await.unwrap();
        stream.writer().write_all(b"defgh").await.unwrap();
        assert_eq!(send(64), [(0, Bytes::from_static(b"abcdefgh"))]);
        stream.outgoing().on_data_acked(&CryptoFrame::new(0u32.into(), 1u32.into()));
        stream.outgoing().on_data_acked(&CryptoFrame::new(5u32.into(), 1u32.into()));
        // PING and the CRYPTO frame header take four bytes.
        assert!(send(4).is_empty());
        assert_eq!(send(6), [(1, Bytes::from_static(b"bc"))]);
        assert_eq!(send(64), [(1, Bytes::from_static(b"bcde"))]);
        stream.outgoing().may_loss_data(&CryptoFrame::new(6u32.into(), 2u32.into()));
        stream.writer().write_all(b"ij").await.unwrap();
        assert_eq!(send(64), [(6, Bytes::from_static(b"gh")), (8, Bytes::from_static(b"ij"))]);
    }

    #[tokio::test]
    async fn multipath_handshaking_keeps_flighting_between_polls() {
        let facts = Arc::new(HandshakeFacts::with_role(Role::Client));
        let stream = CryptoStream::new(qbase::Epoch::Initial, facts.clone(), Default::default());
        stream.writer().write_all(b"client hello").await.unwrap();
        let ty = LongHeaderBuilder::with_cid(Default::default(), Default::default()).initial(vec![]).get_type();
        let mut cx = Context::from_waker(Waker::noop());
        for pass in 0..4 {
            let mut bytes = BytesMut::new();
            let mut frames = Vec::new();
            let limits_quota = 100;
            let limits_length = 100;
            let mut writer_0 = bytes::BufMut::limit(&mut bytes, limits_length);
            let mut buffer = PacketBuffer::new(&mut writer_0, false, limits_quota, &mut frames, Metadata::new(ty), 0);
            if pass == 2 {
                facts.quit_mp_replaying();
            }
            let result = stream.outgoing().poll_dump(&mut cx, &mut buffer);
            if pass != 0 {
                assert!(result.is_pending());
                assert!(frames.is_empty());
            } else {
                assert!(matches!(result, Poll::Ready(1)));
                assert!(matches!(frames.as_slice(), [qbase::frame::GuaranteedFrame::Crypto(_)]));
            }
        }
    }
}
