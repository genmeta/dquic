use endpoint::http09;

static QUIC_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[allow(dead_code)]
mod endpoint {
    include!("main.rs");

    pub(super) async fn download(endpoint: &QuicEndpoint, authority: String, directory: &Path) -> Result<(), Error> {
        download_files(endpoint, vec![Request::parse(&format!("https://{authority}/late.bin"))?], directory, "transfer").await
    }

    #[tokio::test]
    async fn keyupdate_and_http3_transfer_binary_files_over_quic() {
        use std::time::Duration;

        use dquic::{Scope, qtls::PemObject};

        let _guard = super::QUIC_TEST_LOCK.lock().await;
        let root = std::env::temp_dir().join(format!("dquic-new-interop-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let payload: Vec<_> = (0..3 * 1024 * 1024).map(|n| (n % 251) as u8).collect();
        for (name, length) in [
            ("keyupdate.bin", payload.len()),
            ("small.bin", 5 * 1024),
            ("medium.bin", 10 * 1024),
            ("large.bin", 500 * 1024),
            ("empty.bin", 0),
        ] {
            std::fs::write(root.join(name), &payload[..length]).unwrap();
        }
        RootCerts::set([CertificateDer::from_pem_slice(include_bytes!("../../qtls/tests/keychain/localhost/ca.cert")).unwrap()]).unwrap();
        NameService::add(Arc::new(SystemDNS));
        let server_socket = Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let client_socket = Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let client_address = client_socket.socket().address();
        ArcAddrBook::global().add_sock_addr(client_address);
        let authority = format!("localhost:{}", server_socket.socket().address().port());
        for testcase in ["keyupdate", "http3"] {
            let identity = Endpoint::new(
                "localhost",
                vec![CertificateDer::from_pem_slice(include_bytes!("../../qtls/tests/keychain/localhost/server.cert")).unwrap()],
                PrivateKeyDer::from_pem_slice(include_bytes!("../../qtls/tests/keychain/localhost/server.key")).unwrap(),
                if cfg!(feature = "ocsp-must-staple") {
                    include_bytes!("../../qtls/tests/keychain/localhost/server.ocsp").to_vec()
                } else {
                    Vec::new()
                },
            )
            .unwrap();
            let mut server: QuicEndpoint = identity.into();
            configure(&mut server, Role::Server, false, testcase).unwrap();
            if testcase == "http3" {
                server.set_parameters(Role::Server, ParameterId::InitialMaxStreamDataBidiRemote, 64_u32).unwrap();
            }
            let (accepted, mut incoming) = tokio::sync::mpsc::unbounded_channel();
            server
                .listen(Scope::Loopback, move |connection| {
                    accepted.send(connection).unwrap();
                })
                .unwrap();
            let mut client = QuicEndpoint::anonymous();
            configure(&mut client, Role::Client, false, testcase).unwrap();
            client.set_parameters(Role::Client, ParameterId::InitialMaxData, 64 * 1024_u32).unwrap();
            client.set_parameters(Role::Client, ParameterId::InitialMaxStreamDataBidiLocal, 16 * 1024_u32).unwrap();
            let directory = root.join(testcase);
            std::fs::create_dir_all(&directory).unwrap();
            let names = if testcase == "keyupdate" {
                vec!["keyupdate.bin"]
            } else {
                vec!["small.bin", "medium.bin", "large.bin", "empty.bin"]
            };
            let requests = names.iter().map(|name| Request::parse(&format!("https://{authority}/{name}")).unwrap()).collect();
            tokio::time::timeout(Duration::from_secs(30), async {
                let serve = async {
                    let (_, _, native) = incoming.recv().await.unwrap();
                    assert_eq!(
                        native.alpn(),
                        if testcase == "http3" {
                            h3x::ALPN
                        } else {
                            http09::ALPN
                        }
                    );
                    if testcase == "http3" {
                        http3::serve(native, Arc::new(root.clone())).await.unwrap();
                    } else {
                        serve_connection(native, Arc::new(root.clone())).await;
                    }
                };
                let download = download_files(&client, requests, &directory, testcase);
                let ((), result) = tokio::join!(serve, download);
                result.unwrap();
            })
            .await
            .expect("new interop scenarios must complete with small receive windows");
            for name in names {
                assert_eq!(std::fs::read(directory.join(name)).unwrap(), std::fs::read(root.join(name)).unwrap());
                assert!(!directory.join(format!("{name}.part")).exists());
            }
            assert!(incoming.try_recv().is_err(), "all requests must share one connection");
            if testcase == "http3" {
                tokio::time::timeout(Duration::from_secs(10), async {
                    let serve = async {
                        let (_, _, native) = incoming.recv().await.unwrap();
                        http3::serve(native, Arc::new(root.clone())).await.unwrap();
                    };
                    let requests = vec![Request::parse(&format!("https://{authority}/missing.bin")).unwrap()];
                    let ((), result) = tokio::join!(serve, download_files(&client, requests, &directory, testcase));
                    assert!(result.unwrap_err().to_string().contains("404"));
                })
                .await
                .expect("HTTP/3 failures must finish");
                assert!(!directory.join("missing.bin").exists());

                // Keep the request larger than the receive window so STOP_SENDING precedes its FIN.
                for (name, reset_response) in [("early.bin", false), ("truncated.bin", true)] {
                    let request = Request::parse(&format!("https://{authority}/{}/{name}", "x".repeat(128))).unwrap();
                    let serve = async {
                        use tokio::io::AsyncWriteExt;

                        let (_, _, native) = incoming.recv().await.unwrap();
                        let _h3 = http3::connection(native.clone(), h3x::Role::Server).unwrap();
                        let (_, (mut reader, mut writer)) = native.accept_bi_stream().await.unwrap();
                        let code = dquic::VarInt::try_from(h3x::ErrorCode::NoError.as_u64()).unwrap();
                        dquic::StopSending::stop(&mut reader, code);
                        writer.write_all(b"\x01\x03\x00\x00\xd9\x00\x03abc").await.unwrap();
                        if reset_response {
                            writer.flush().await.unwrap();
                            dquic::CancelStream::cancel(&mut writer, code);
                        } else {
                            let _ = writer.shutdown().await;
                        }
                        let _ = native.accept_bi_stream().await;
                    };
                    let download = download_files(&client, vec![request], &directory, testcase);
                    let ((), result) =
                        tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(serve, download) }).await.unwrap();
                    if reset_response {
                        assert!(result.is_err());
                        assert!(!directory.join(name).exists());
                    } else {
                        result.unwrap();
                        assert_eq!(std::fs::read(directory.join(name)).unwrap(), b"abc");
                    }
                }

                tokio::time::timeout(Duration::from_secs(10), async {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};

                    let serve = async {
                        let (_, _, native) = incoming.recv().await.unwrap();
                        let h3 = http3::connection(native.clone(), h3x::Role::Server).unwrap();
                        let (_, (mut reader, mut writer)) = native.accept_bi_stream().await.unwrap();
                        reader.read_to_end(&mut Vec::new()).await.unwrap();
                        // A 200 HEADERS frame and DATA, followed by RESET instead of FIN.
                        writer.write_all(b"\x01\x03\x00\x00\xd9\x00\x03abc").await.unwrap();
                        writer.flush().await.unwrap();
                        let code = dquic::VarInt::try_from(h3x::ErrorCode::RequestCancelled.as_u64()).unwrap();
                        dquic::CancelStream::cancel(&mut writer, code);
                        let _ = native.accept_bi_stream().await;
                        drop(h3);
                    };
                    let requests = vec![Request::parse(&format!("https://{authority}/reset.bin")).unwrap()];
                    let ((), result) = tokio::join!(serve, download_files(&client, requests, &directory, testcase));
                    assert!(result.is_err(), "a reset response must fail the download");
                })
                .await
                .expect("a reset HTTP/3 response must terminate the client");
                assert!(!directory.join("reset.bin").exists());
                assert!(directory.join("reset.bin.part").exists());
            }
            ServerRegistry::global().remove("localhost");
        }
        ArcAddrBook::global().del_sock_addr(client_address);
        drop((server_socket, client_socket));
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn requests_reject_invalid_urls_and_paths() {
    for url in [
        "http://server/file",
        "https:///file",
        "https://server/../secret",
        "https://server/a/../../secret",
        "https://server/",
        "https://server/file\r\nGET /other",
        "https://server/file?query",
        "https://user@server/file",
    ] {
        assert!(http09::Request::parse(url).is_err(), "accepted {url:?}");
    }
    let request = http09::Request::parse("https://server4:443/files/test.bin").unwrap();
    assert_eq!(request.authority, "server4:443");
    assert_eq!(request.path, "/files/test.bin");
    assert_eq!(request.filename, "test.bin");
}

#[test]
fn normal_close_excludes_resets_transport_errors_and_other_io_failures() {
    use dquic::{
        StreamError,
        qbase::{
            error::{AppError, Error, ErrorKind, QuicError},
            frame::ResetStreamError,
        },
    };

    for (reason, normal) in [
        (Error::App(AppError::new(0u32.into(), "complete")), true),
        (Error::App(AppError::new(1u32.into(), "failed")), false),
        (Error::Quic(QuicError::with_default_fty(ErrorKind::None, "")), true),
        (Error::Quic(QuicError::with_default_fty(ErrorKind::ProtocolViolation, "")), false),
    ] {
        let error = std::io::Error::from(StreamError::Connection(reason));
        assert_eq!(http09::is_normal_close(&error), normal, "{error}");
    }
    let reset = std::io::Error::from(StreamError::Reset(ResetStreamError::new(0u32.into(), 0u32.into())));
    assert!(!http09::is_normal_close(&reset));
    assert!(!http09::is_normal_close(&std::io::Error::new(std::io::ErrorKind::BrokenPipe, "socket failed")));
}

// Use the real QUIC writer, with no peer to acknowledge writes or FIN.
async fn unacked_stream() -> (dquic::qtransport::DataStreams, dquic::StreamWriter) {
    use dquic::{
        Role,
        qbase::sid::handy::DemandConcurrency,
        qtransport::{ArcParameters, ArcReliableFrames, DataStreams},
    };

    let params = ArcParameters::new(Role::Client, Default::default(), Default::default());
    let streams = DataStreams::new(params, Box::new(DemandConcurrency), ArcReliableFrames::with_capacity(0), Default::default());
    let (_, writer) = streams.open_uni().await.unwrap().unwrap();
    (streams, writer)
}

#[tokio::test]
async fn http09_small_response_sends_fin_with_body_before_ack() {
    use std::{future::poll_fn, time::Duration};

    use dquic::qbase::{
        frame::GuaranteedFrame,
        packet::{GetType, OneRttHeader, Package, PacketBuffer, assemble::Metadata},
    };

    let (mut streams, writer) = unacked_stream().await;
    let root = std::env::temp_dir().join(format!("dquic-http09-fin-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("tiny.bin"), [0; 1024]).unwrap();
    let serve = http09::serve(b"GET /tiny.bin\r\n".as_slice(), writer, &root);
    let receive = async {
        let ty = OneRttHeader::new(Default::default(), Default::default()).get_type();
        let mut frames = Vec::new();
        poll_fn(|cx| {
            let mut bytes = [0; 1200];
            streams.poll_dump(cx, &mut PacketBuffer::new(&mut bytes.as_mut_slice(), false, 1200, &mut frames, Metadata::new(ty), 0))
        })
        .await;
        let [GuaranteedFrame::Stream(frame)] = frames.as_slice() else {
            panic!("expected one STREAM frame, got {frames:?}");
        };
        assert!(frame.is_fin() && frame.len() == 1024, "{frame:?}");
        streams.on_data_acked(*frame);
    };
    let (sent, ()) = tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(serve, receive) })
        .await
        .expect("FIN must be sent even if all body ACKs are lost");
    assert_eq!(sent.unwrap(), 1024);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn http09_download_waits_for_response_fin_but_not_request_ack() {
    use futures::FutureExt;
    use tokio::io::AsyncWriteExt;

    let (_streams, mut writer) = unacked_stream().await;
    let (reader, mut peer) = tokio::io::duplex(16);
    let mut output = Vec::new();
    peer.write_all(b"body").await.unwrap();
    let mut download = Box::pin(http09::download(reader, &mut writer, "/file", &mut output, None));
    assert!(futures::poll!(&mut download).is_pending());
    peer.shutdown().await.unwrap();
    assert_eq!(download.now_or_never().expect("response FIN completes the download").unwrap(), 4);
    assert_eq!(output, b"body");
    assert!(matches!(writer.write(bytes::Bytes::from_static(b"late")), Err(dquic::StreamError::Finished)));
}

#[tokio::test]
async fn files_are_transferred_concurrently_with_fin_and_binary_contents() {
    let root = std::env::temp_dir().join(format!("dquic-http09-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let payload: Vec<_> = (0..256 * 1024).map(|n| (n % 251) as u8).collect();
    std::fs::write(root.join("payload.bin"), &payload).unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let root = root.clone();
        let expected = payload.clone();
        tasks.spawn(async move {
            let (client, server) = tokio::io::duplex(1024);
            let (client_read, client_write) = tokio::io::split(client);
            let (server_read, server_write) = tokio::io::split(server);
            let mut output = Vec::new();
            let (sent, received) = tokio::join!(
                http09::serve(server_read, server_write, &root),
                http09::download(client_read, client_write, "/payload.bin", &mut output, None),
            );
            assert_eq!(sent.unwrap(), expected.len() as u64);
            assert_eq!(received.unwrap(), expected.len() as u64);
            assert_eq!(output, expected);
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn invalid_or_oversized_requests_are_rejected() {
    for request in [b"POST /file\r\n".to_vec(), b"GET /../secret\r\n".to_vec(), b"GET /file\r\nextra".to_vec(), vec![b'a'; 8193]] {
        assert!(http09::serve(request.as_slice(), tokio::io::sink(), std::path::Path::new(".")).await.is_err());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn symlinks_cannot_escape_the_file_root() {
    let root = std::env::temp_dir().join(format!("dquic-http09-links-{}", std::process::id()));
    std::fs::create_dir_all(root.join("www")).unwrap();
    std::fs::write(root.join("secret"), b"private").unwrap();
    std::os::unix::fs::symlink(root.join("secret"), root.join("www/link")).unwrap();
    assert!(http09::serve(b"GET /link\r\n".as_slice(), tokio::io::sink(), &root.join("www")).await.is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn quic_http09_transfers_with_small_windows() {
    let _guard = QUIC_TEST_LOCK.lock().await;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use dquic::{
        ArcAddrBook, CertificateDer, Dock, Endpoint, NameService, ParameterId, PrivateKeyDer, QuicEndpoint, Role, RootCerts, Scope,
        ServerRegistry, SystemDNS, qtls::PemObject,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let root = std::env::temp_dir().join(format!("dquic-quic-http09-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let payload: Vec<_> = (0..64 * 1024 + 17).map(|n| (n % 251) as u8).collect();
    std::fs::write(root.join("payload.bin"), &payload).unwrap();
    RootCerts::set([CertificateDer::from_pem_slice(include_bytes!("../../qtls/tests/keychain/localhost/ca.cert")).unwrap()]).unwrap();
    let identity = Endpoint::new(
        "localhost",
        vec![CertificateDer::from_pem_slice(include_bytes!("../../qtls/tests/keychain/localhost/server.cert")).unwrap()],
        PrivateKeyDer::from_pem_slice(include_bytes!("../../qtls/tests/keychain/localhost/server.key")).unwrap(),
        if cfg!(feature = "ocsp-must-staple") {
            include_bytes!("../../qtls/tests/keychain/localhost/server.ocsp").to_vec()
        } else {
            Vec::new()
        },
    )
    .unwrap();
    let server_socket = Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let client_socket = Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let client_address = client_socket.socket().address();
    ArcAddrBook::global().add_sock_addr(client_address);
    NameService::add(Arc::new(SystemDNS));
    let mut server: QuicEndpoint = identity.into();
    server.set_alpn(vec![http09::ALPN.to_vec()]);
    let (accepted, mut incoming) = tokio::sync::mpsc::unbounded_channel();
    server
        .listen(Scope::Loopback, move |connection| {
            accepted.send(connection).unwrap();
        })
        .unwrap();
    let mut client = QuicEndpoint::anonymous();
    client.set_alpn(vec![http09::ALPN.to_vec()]);
    client.set_parameters(Role::Client, ParameterId::InitialMaxData, 64 * 1024_u32).unwrap();
    client.set_parameters(Role::Client, ParameterId::InitialMaxStreamDataBidiLocal, 32 * 1024_u32).unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        let (_, authority, client) = client.connect(format!("localhost:{}", server_socket.socket().address().port())).await.unwrap();
        let (peer, _, server) = incoming.recv().await.unwrap();
        assert_eq!(authority.name(), "localhost");
        assert!(peer.is_none());
        assert_eq!(client.alpn(), http09::ALPN);
        assert_eq!(server.alpn(), http09::ALPN);
        let serve = async {
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..128 {
                let (_, (reader, writer)) = server.accept_bi_stream().await.unwrap();
                let root = root.clone();
                tasks.spawn(async move { http09::serve(reader, writer, &root).await.unwrap() });
            }
            while let Some(result) = tasks.join_next().await {
                assert_eq!(result.unwrap(), payload.len() as u64);
            }
        };
        let download = async {
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..128 {
                let (_, (reader, writer)) = client.open_bi_stream().await.unwrap().unwrap();
                let expected = payload.clone();
                tasks.spawn(async move {
                    let mut output = Vec::new();
                    let bytes = http09::download(reader, writer, "/payload.bin", &mut output, None).await.unwrap();
                    assert_eq!(bytes, expected.len() as u64);
                    assert_eq!(output, expected);
                });
            }
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        };
        tokio::join!(serve, download);
        client.close(0u32.into(), "interop test complete");
        server.close(0u32.into(), "interop test complete");
    })
    .await
    .expect("HTTP/0.9 must progress past both stream and connection flow control limits");

    // Rebind during the response and validate the new path before EOF.
    // Then verify that the client sends CLOSE and awaits termination before returning.
    let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rebound = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let authority = format!("localhost:{}", front.local_addr().unwrap().port());
    let rebound_address = rebound.local_addr().unwrap();
    let server_address = server_socket.socket().address();
    let rebind = Arc::new(AtomicBool::new(false));
    let switched = rebind.clone();
    let proxy = tokio::spawn(async move {
        let mut client = None;
        let mut delayed = false;
        let mut outgoing = [0; 65536];
        let mut incoming = [0; 65536];
        let mut migrated = [0; 65536];
        loop {
            tokio::select! {
                received = front.recv_from(&mut outgoing) => {
                    let (len, address) = received.unwrap();
                    client = Some(address);
                    let backend = if switched.load(Ordering::Relaxed) { &rebound } else { &first };
                    backend.send_to(&outgoing[..len], server_address).await.unwrap();
                }
                received = first.recv_from(&mut incoming) => {
                    let (len, _) = received.unwrap();
                    front.send_to(&incoming[..len], client.unwrap()).await.unwrap();
                }
                received = rebound.recv_from(&mut migrated) => {
                    let (len, _) = received.unwrap();
                    if !delayed {
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        delayed = true;
                    }
                    front.send_to(&migrated[..len], client.unwrap()).await.unwrap();
                }
            }
        }
    });
    let downloads = root.join("downloads");
    tokio::fs::create_dir(&downloads).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let peer_closed = AtomicBool::new(false);
        let download = async {
            endpoint::download(&client, authority, &downloads).await.unwrap();
            assert!(peer_closed.load(Ordering::Relaxed), "the client must wait for CLOSE to reach the peer before returning");
        };
        let serve = async {
            let (_, _, connection) = incoming.recv().await.unwrap();
            let (_, (mut reader, mut writer)) = connection.accept_bi_stream().await.unwrap();
            let mut request = Vec::new();
            reader.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"GET /late.bin\r\n");
            writer.write_all(b"late path ").await.unwrap();
            writer.flush().await.unwrap();
            rebind.store(true, Ordering::Relaxed);
            writer.write_all(b"probe").await.unwrap();
            writer.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !connection.validated_paths().iter().any(|path| path.remote().addr() == rebound_address) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the client must validate the rebound path while the response is in progress");
            if let Err(error) = writer.shutdown().await {
                assert!(http09::is_normal_close(&error), "{error}");
            }
            let error = connection.accept_uni_stream().await.unwrap_err();
            assert!(
                matches!(&error, dquic::qbase::error::Error::App(error) if error.error_code() == 0 && error.reason() == "downloads complete"),
                "{error}"
            );
            peer_closed.store(true, Ordering::Relaxed);
        };
        tokio::join!(download, serve);

        // A normal close is acceptable after EOF, but must not hide an incomplete body.
        for complete in [true, false] {
            let download = async {
                let (_, _, connection) = client.connect(format!("localhost:{}", server_address.port())).await.unwrap();
                let (_, (mut reader, mut writer)) = connection.open_bi_stream().await.unwrap().unwrap();
                writer.write_all(b"GET /payload.bin\r\n").await.unwrap();
                writer.shutdown().await.unwrap();
                if complete {
                    let mut bytes = Vec::new();
                    reader.read_to_end(&mut bytes).await.unwrap();
                    assert_eq!(bytes, payload);
                } else {
                    reader.read_exact(&mut [0; 1]).await.unwrap();
                }
                connection.close(0u32.into(), "test complete").await;
            };
            let serve = async {
                let (_, _, connection) = incoming.recv().await.unwrap();
                let (_, (reader, writer)) = connection.accept_bi_stream().await.unwrap();
                let result = http09::serve(reader, writer, &root).await;
                if complete {
                    assert_eq!(result.unwrap(), payload.len() as u64);
                } else {
                    let error = result.unwrap_err();
                    assert!(http09::is_normal_close(&error), "{error}");
                }
            };
            tokio::join!(download, serve);
        }
    })
    .await
    .expect("the interop client must finish path validation and connection closing");
    assert_eq!(tokio::fs::read(downloads.join("late.bin")).await.unwrap(), b"late path probe");
    proxy.abort();
    let _ = proxy.await;
    ServerRegistry::global().remove("localhost");
    ArcAddrBook::global().del_sock_addr(client_address);
    drop((client_socket, server_socket));
    std::fs::remove_dir_all(root).unwrap();
}
