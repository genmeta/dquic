# Changelog

## [0.14.0] - 2026-12-30

### Changed

- Named QUIC endpoints share credentials and configuration by DNS name,
  ignoring ASCII case. Anonymous clients share one registration. Changes to
  ALPN, key logging, keep-alive and transport parameters apply to new
  connections without restarting the listener.
- Route selection, STUN and NAT traversal check address scopes and reject
  zero ports. IPv6 link-local mDNS replies use the receiving interface.
  On Windows, UDP preserves the interface index for link-local destinations.
- The workspace uses the independently published `dbasis 2.0.*`, `dyns 0.12`
  and `dmns 0.3`. The `dquic::dbasis` re-export remains available.

### Migration

- Replace `QuicEndpoint` with `ArcQuicEndpoint` and `ServerRegistry` with
  `QuicEndpointRegistry`. Use `listener(Some(name))` to look up a listener.
  Dropping a handle keeps its registration. Call `endpoint.dismiss()` before
  registering new credentials for the same name.
- Handle errors from `endpoint.set_alpn(protocols)?` and `listen`. Calling
  `listen` on an anonymous endpoint returns `io::ErrorKind::Unsupported`.
- Pass the receiving interface index to `ArcAddrBook::mdns_query(ip, ifindex)`.
  Import `qbase::net::addr::Routable` and replace `local.can_connect_to(peer)`
  with `local.can_route_to(&peer)`. Custom implementations of `Routable`
  must provide `can_route_to`.
- Update direct `dbasis` dependencies to `2.0.*` and remove local patches
  pointing at the former workspace member. Crates that exchange endpoint
  values or implement the same stream traits must use the same major version.

### Crates

- `qtls` v0.5.1
- `qbase` v0.13.0
- `qdatagram` v0.13.0
- `qevent` v0.13.0
- `qudp` v0.14.0
- `qprotocol` v0.13.0
- `qcongestion` v0.13.0
- `qrecovery` v0.13.0
- `qtraversal` v0.14.0
- `qtransport` v0.8.0
- `qconnection` v0.16.0
- `dquic` v0.14.0

`qmacro` remains at v0.7.0.

## [0.13.0] - 2026-12-29

This release requires Rust 1.100.0 or newer.

### Added

- Use `dquic::dbasis` or depend on `dbasis 1.1` directly to share endpoint
  identities, network addresses, stream traits and `VarInt` across protocols.
  `MaybeAppError::is_app_error()` returns the application close code and reason
  for local and peer application closes.
- Discover DHTTP endpoints on the LAN with signed multicast DNS records.
  Use `NameServices::global()?.mdns().join(ifindex, ip)?` and `leave` as
  interfaces change. A numeric suffix on a DHTTP name selects a certificate
  sequence. For other names it specifies the port.

### Changed

- `QuicEndpoint::connect` uses process-wide name services backed by `dyns`
  and `dmns`. System DNS is available without explicit registration.
  `NameServices::insert` overrides discovery for an exact name, including
  its port or sequence. An empty iterator removes the override.
- Stream I/O reports connection loss as `ConnectionAborted` and preserves
  the connection error in the source chain. Stream resets and stopped reads
  still report `BrokenPipe`.
- NAT traversal now uses the `enable_nat_traversal` transport parameter
  (`0x3d7e91`) and 1-RTT frames. With neither traversal parameter from the
  peer, dquic waits for an authenticated `ADD_ADDRESS` before advertising
  local candidates. Released peers such as v0.12.0 can initiate this exchange.
- When both peers advertise traversal and `active_candidate_limit` (`0x3d7e90`),
  they use `NEW_CANDIDATE` (`0x3d7e98/99`) with Retire Prior To. Exceeding
  the advertised limit results in `PROTOCOL_VIOLATION`. The default limit
  is 64 candidates per connection, or 8 on ESP-IDF. Legacy `ADD_ADDRESS`
  keeps its original encoding (`0x3d7e90/91`). `RETIRE_CANDIDATE` retains
  the wire format of `REMOVE_ADDRESS`.

### Fixed

- Bound the peer candidate registry per connection, including for legacy
  peers. Ignore legacy announcements outside the active sequence window.
- Accept the final valid remote stream ID without overflowing when advancing
  to the next stream.

### Migration

- If you name the return types of `ArcAddrBook::matches` or
  `ArcSpaces::poll_dump`, upgrade to `smallvec 2` and replace
  `SmallVec<[T; N]>` with `SmallVec<T, N>`.
- Replace `Endpoint::new(name, certs, der, ocsp)?` with
  `Endpoint::new(name, certs, load_private_key(der)?, ocsp)`. The constructor
  returns `Arc<Endpoint>` directly. Multiple endpoints can share a signing key.
- Remove `qdns` imports and `NameService::add(Arc::new(SystemDNS))`. After
  `RootCerts::set`, initialize `NameServices::global()?` on the long-lived
  Tokio runtime. For custom publication, replace
  `ArcAddrBook::change_then_publish_with_scope` with `watch_endpoints()`
  and filter each snapshot by scope before publishing.
- Define `type Error` in custom `Transport` implementations. The error must
  implement `dquic::dbasis::MaybeAppError`. Use `Transport<Error = dquic::Error>`
  where generic code needs the native connection error.
- Replace `qbase::ArcReceiving<T>` with `ReceivingValue<T>` and submit values
  with `with_value`. Use `ReceivingResult<T, E>` and `with_result` for
  fallible operations. Rename `is_received()` to `has_received()`.
- Import `RequiredParameters` from `qbase::param` and `SocketAddrSize` from
  `qbase::net`. Use `SocketAddr::MAX_SIZE` and `Link::MAX_SIZE` in place of
  `max_encoding_size()` for these address types.
- In custom traversal code, call `ArcPuncher::negotiate` before receiving
  1-RTT packets. Handle `NewCandidateFrame` alongside `AddAddressFrame`,
  rename `RemoveAddressFrame` to `RetireCandidateFrame` and replace
  `AddAddressFrame::tire()` with `tier()`.
- Remove references to `ParameterId::ClientName` (`0xffee`). Clients no longer
  send it and servers ignore it. Servers that rely on this parameter for
  client identification, including v0.7.2, may treat named clients as anonymous.

### Crates

- `qtls` v0.5.0
- `dbasis` v1.1.0
- `qbase` v0.12.0
- `qdatagram` v0.12.0
- `qevent` v0.12.0
- `qudp` v0.13.0
- `qprotocol` v0.12.0
- `qcongestion` v0.12.0
- `qrecovery` v0.12.0
- `qtraversal` v0.13.0
- `qtransport` v0.7.0
- `qconnection` v0.15.0
- `dquic` v0.13.0

Update direct dependencies on these crates together to use the same
`qbase` types. `qmacro` v0.7.0 is already published.

## [0.12.0] - 2026-12-24

### Added

- Read the stream ID from either `StreamReader::stream_id()` or
  `StreamWriter::stream_id()`, even after FIN, reset or connection failure.
  Generic code can require `dquic::GetStreamId` independently of
  `StopSending` and `CancelStream`.
- Call `qtls::TlsClient::ocsp_must_staple()` to require a server OCSP staple
  on subsequent handshakes. This disables session resumption so the client
  can check the server certificate and staple on each connection.

### Changed

- `QuicEndpoint::connect` requires a valid server OCSP staple for subdomains
  of `dhttp.net`. Matching ignores case, a trailing dot and the port. The
  bare domain and other hosts may omit the staple.
- Servers require a valid OCSP staple when a client presents a certificate.
  Anonymous clients can still connect. Both peers verify any supplied staple.

### Fixed

- `stop()` wakes pending reads. If FIN and all data arrive before the next
  read, the data remains readable. Once a read reports
  `StreamError::Stopped(code)`, later reads keep the same local error code
  even if the peer resets the stream.
- `cancel()` wakes pending writes, flushes and shutdowns. They report
  `StreamError::Reset` with the original cancellation code when polled again.

### Migration

- Update direct dependencies on the crates below together. The
  `ParameterId` derive in `qmacro 0.7` uses `VarInt::inner()` from
  `qbase 0.11`. Replace calls to `VarInt::into_u64()` with `inner()`.
- Pass a `VarInt` to `StopSending::stop`, `CancelStream::cancel` and
  `Outgoing::be_stopped`. Use `0u32.into()` for zero or
  `VarInt::try_from(code)` for a `u64`. The accessors
  `ResetStreamFrame::app_error_code()`, `StopSendingFrame::app_err_code()`
  and `ResetStreamError::error_code()` now return `VarInt`.
- Handle `StreamError::Stopped(code)` in exhaustive matches. Tokio reads
  surface this error as `io::ErrorKind::BrokenPipe`.
- Remove `ocsp-must-staple` from the features requested for `dquic`,
  `qconnection`, `qbase` and `qtls`. Remove matches on
  `InvalidLocalAuthority::EmptyOcsp`. Local credentials may omit a staple
  at construction. The peer enforces its policy during the handshake.

### Crates

- `qmacro` v0.7.0
- `qtls` v0.4.0
- `qbase` v0.11.0
- `qdatagram` v0.11.0
- `qevent` v0.11.0
- `qdns` v0.12.0
- `qudp` v0.12.0
- `qprotocol` v0.11.0
- `qcongestion` v0.11.0
- `qrecovery` v0.11.0
- `qtraversal` v0.12.0
- `qtransport` v0.6.0
- `qconnection` v0.14.0
- `dquic` v0.12.0

## [0.11.0] - 2026-12-23

### Added

- Inspect the leaf certificate with `Endpoint::leaf_cert()` and its extended
  key usages with `usage()`. Read the DHTTP sequence and identifier from its
  subject key identifier with `subject_id()`, or just the sequence with
  `sequence()`.
- Use `RootCerts::certificates()` to take a snapshot of the configured DER
  roots. Replacing the root store leaves existing snapshots intact.
- Inspect per-path congestion and RTT estimates with
  `CongestionController::path_stats()` and count packet authentication
  failures across paths with `ConnectionMetrics::failed_opened()`.

### Changed

- After handshake confirmation, prefer the highest-priority validated path.
  When pending stream data stays above 1 MiB, the scheduler can activate
  one more path per base probe timeout (PTO). Standby paths still handle
  ACKs, validation and keep-alive traffic.
- On the first Data PTO, requeue frames from up to two outstanding packets
  if a healthy path has room. Subsequent PTOs can requeue the rest. A path
  times out only after at least ten PTOs and 30 seconds of recovery.
- NewReno halves the congestion window once per recovery period and reduces
  it to two datagrams on persistent congestion.
- Track the packet length in `Metadata::pktlen` during assembly. Sealing
  adds the authentication tag to that length.

### Fixed

- Credit Data ACKs to the paths that sent the packets. Take an RTT sample
  only when the ACK returns on the path that sent the largest acknowledged
  packet.
- Send the server's first Initial ACK with ServerHello and Handshake data
  when available. If the ClientHello is incomplete or congestion credit is
  low, the server can send an unpadded ACK on its own.
- Keep probe credit separate for each packet number space. Use spare room
  in Initial datagrams to retransmit outstanding Initial and Handshake
  CRYPTO. Data probes can retransmit control frames such as HANDSHAKE_DONE
  as well as stream data.
- Wake the sender for loss recovery when a deadline expires. A pending PTO
  no longer wakes it on every timer tick.
- Retransmit a lost STREAM FIN with the last bytes or in an empty STREAM
  frame. Once the peer acknowledges the FIN, retransmitting earlier bytes
  no longer sends it again.
- Count each acknowledged STREAM byte once, discard cancelled stream data
  from the counters and wake flow-blocked senders on loss.
- Retain PATH_RESPONSE frames until UDP submission succeeds. On Linux and
  Android, apply UDP segmentation only to the messages that need it in a
  mixed batch.
- Let the HTTP/0.9 interop client read the response while the request FIN is
  pending. The server queues its FIN as soon as it writes the last byte.
- Keep reading the HTTP/3 interop response when the server stops the
  request stream with `H3_NO_ERROR`. The client still checks the response
  status and reads the body to completion.

### Migration

- Update direct dependencies on the crates below together to share the
  same `qbase` types. Replace `EndpointAddr::is_usable()` with `is_valid()`.
  Import `qbase::net::addr::Routable` to call `is_globally_routable()` on
  `EndpointAddr`, `Ipv4Addr` or `Ipv6Addr`. A private address can be valid.
- In `qcongestion::Transport` implementations, rename `on_blocked` to
  `on_credit_blocked`, `on_charged` to `on_credit_charged`, `send_quota` to
  `burst_budget` and `need_send_ack_eliciting` to `need_probe`. Remove
  `retransmit_and_expire_time`. Change the third argument of `on_pkt_sent`
  and `on_pkt_rcvd_at` from `is_ack_eliciting: bool` to
  `content: qbase::packet::PacketContent`.
- For custom transport wiring, pass `paths.metrics.clone()` to
  `DataStreams::new`. Use `on_sent(pn, in_flight, retention)` on packet
  spaces and sent journals. Remove their `on_tick` calls and drive path
  recovery with `qtransport::recv::tick`.
- If you drive the server handshake yourself, call `facts.allow_send()`
  and `paths.wake_all_to_send()` after processing the first Initial and
  polling TLS. `QuicEndpoint` handles this automatically.
- In `qrecovery::crypto`, replace `CryptoStreamWriter` and
  `CryptoStreamOutgoing` with `CryptoWriter` and `CryptoOutgoing`.
- Use `PacketBuffer::new(buffer, written, credit, frames, meta, tag_len)`.
  Set `written` to true only if another packet precedes this one in the
  datagram. Use `Metadata::new(packet_type)` for a new packet or pass the
  existing metadata to resume assembly. Initialize `path_responses` to zero
  in new metadata literals.
- In custom frame sources, read `buffer.meta.pktlen` in place of
  `buffer.written()`. Replace `for_frame` and `can_fit` with a size check
  against `buffer.estimate(frame_type)`. Limit writes to that budget.
  `remaining_mut()` reserves space for the tag only.

### Crates

- `qtls` v0.3.1
- `qbase` v0.10.0
- `qdatagram` v0.10.0
- `qevent` v0.10.0
- `qdns` v0.11.0
- `qudp` v0.11.0
- `qprotocol` v0.10.0
- `qcongestion` v0.10.0
- `qrecovery` v0.10.0
- `qtraversal` v0.11.0
- `qtransport` v0.5.0
- `qconnection` v0.13.0
- `dquic` v0.11.0

## [0.10.0] - 2026-12-15

### Added

- Use the new `dquic::Transport` trait to open and accept streams, inspect the
  local role and close a connection. `ArcConnection` implements the trait.
- Read a QUIC variable-length integer from an async reader with
  `VarInt::read_from`. EOF returns `None`, including after a partial encoding.
- On ESP-IDF, the default ring provider prefers P-256 key exchange and
  AES-128-GCM packet protection through ESP-IDF. Applications that depend on
  `esp-idf-sys` directly should use the 0.39 series.

### Changed

- Clients and servers now advertise a 60-second idle timeout by default,
  up from 20 and 30 seconds respectively. After handshake confirmation, each
  path can send keep-alive PINGs for 60 seconds after payload activity.
  Call `endpoint.keep_alive(Duration::ZERO)` before `connect` or `listen` to
  disable keep-alive PINGs without changing the negotiated idle timeout.
- Track Initial and Handshake CRYPTO sends and losses separately on each
  racing path. An acknowledgement on any path confirms the bytes on all paths.

### Fixed

- Retransmit outstanding Initial and Handshake data together when the server's
  probe timeout expires, with one backoff for the whole flight.
- Decode handshake ACK delays with the peer's exponent, using 3 until the
  peer advertises a value. Schedule ACKs from packet arrival time so delayed
  decryption does not postpone them.
- Sending an ACK-only packet no longer resets the connection idle timer.
- Include the standalone `qudp` fixes for socket control messages on musl and
  for unsegmented UDP sends on interfaces with TX checksum offload disabled.

### Migration

- Update direct dependencies on the crates below together so types such as
  `StreamId` and `EndpointAddr` come from the same version of `qbase`.
- Pass the ACK delay exponent to `FrameReader::new(payload, packet_type, exponent)`.
  Implementations of `qcongestion::Transport` must replace
  `on_pkt_rcvd` with `on_pkt_rcvd_at` and supply the packet arrival time.
- When assembling a connection manually, share one `ArcMultiBufMap` across
  `InitialSpace`, `HandshakeSpace` and `Paths`. Configure the idle timer with
  `set_local_timeout` and `set_peer_timeout` after construction.

### Crates

- `qtls` v0.3.0
- `qbase` v0.9.0
- `qdatagram` v0.9.0
- `qevent` v0.9.0
- `qdns` v0.10.0
- `qudp` v0.10.0
- `qprotocol` v0.9.0
- `qcongestion` v0.9.0
- `qrecovery` v0.9.0
- `qtraversal` v0.10.0
- `qtransport` v0.4.0
- `qconnection` v0.12.0
- `dquic` v0.10.0

## [0.9.2] - 2026-12-09

### Fixed

- Allow two authenticated QUIC endpoints in one process to exchange streams
  through the same UDP socket, including endpoints discovered through mDNS.
- Keep NAT hole punching from pairing an address with itself.

### Crates

- `qbase` v0.8.1
- `qtraversal` v0.9.1
- `qtransport` v0.3.1
- `dquic` v0.9.2

`qtransport 0.3.1` requires the matching traversal fix so a retained lock file
cannot keep `qtraversal 0.9.0` alongside the updated address matching.

## [0.9.1] - 2026-12-08

### Added

- Add `ArcConnection::update_keys()` to initiate a 1-RTT key update after
  handshake confirmation and acknowledgement of the current sending generation.
- Add HTTP/3 transfers using the published `h3x 0.8.0` crate and explicit key
  updates to the interoperability endpoint, with regression tests and CI reports.

### Changed

- Retain the Data space and paths until the last connection handle is released.
  The low-level `qtransport::ArcConnection::new` constructor now accepts shared
  `DataSpace` and `Paths` owners; `with_path_observer` is removed. Publish
  `qtransport 0.3.0` and its integration in `qconnection 0.11.0` together so older
  `qconnection 0.10` consumers retain the compatible `qtransport 0.2` dependency.
- Upgrade the compatible PKIX verification pair to `pkix-path 0.7.1` and
  `pkix-revocation 0.6.2`, and Windows socket bindings to `windows-sys 0.101`.
- Remove the ESP-IDF example workspace after its migration to h3x.

### Fixed

- Require both more than six PTOs and at least 16 seconds of recovery before
  declaring a path timed out. Preserve exponential backoff across Initial ACKs
  before address validation, and start a fresh recovery window after a validated
  ACK.
- Correct interoperability report validation and server startup readiness.

### Published crates

- `qtls` v0.2.1
- `qdns` v0.9.1
- `qudp` v0.9.1
- `qcongestion` v0.8.1
- `qtransport` v0.3.0
- `qconnection` v0.11.0
- `dquic` v0.9.1

Unchanged workspace crates retain their published versions. `h3x` remains on
v0.8.0 and does not require a coordinated release.

## [0.9.0] - 2026-12-05

### Added

- Add ESP-IDF UDP support, smaller TLS and recovery memory budgets, and
  ESP32-C3/C6 examples for QUIC echo, Wi-Fi provisioning, and h3x HTTP/3 lamp
  control; these examples are now maintained in h3x.
- Add an HTTP/0.9 QUIC interoperability endpoint and CI coverage against
  quic-go, ngtcp2, MsQuic, Quinn, and aioquic, with per-scenario reports.
- Add concurrent endpoint resolution and publication through `qdns::Service`
  and `NameService`. Sources are registered explicitly with `NameService::add`;
  use `NameService::get` to take a snapshot of the registered backends.
- Add runtime TLS key logging through `QuicEndpoint::set_keylog` and the
  corresponding `qtls` client/server APIs.

### Changed

- Rename `qresolve` to `qdns` to cover both name resolution (`Resolve`) and
  endpoint publication (`Publish`). Use `qdns` or the `dquic::qdns` re-export.
- Replace the previous resolver registry and HTTP source variants with
  `NameService`, `Service`, and `Source::Doh`. System DNS is opt-in and supports
  service names, numeric ports, and explicit address-family selection.
- Rework socket ownership around `Dock::use_socket` and `ephemeral_socket`;
  configure STUN nodes separately with `bootstrap4` and `bootstrap6`. Address
  publication and candidate discovery follow socket and bootstrap changes.
- Allow UDP binding by interface index, including index zero for system routing,
  and enable Linux/Android GSO/GRO through the default `udp_offload_opt` feature,
  replacing `gso`.
- Rework connection progress, packet spaces, key management, path validation,
  stream scheduling, and recovery journals. Affected crates move to new minor
  versions for the public API and shared-type changes.
- Allow missing OCSP staples by default; enable `ocsp-must-staple` to require
  them for all certificates. Certificate verification and validation of supplied
  OCSP responses remain enabled in both modes.
- Use `qrustls =0.23.46` and updated PKIX verification dependencies. Non-ESP
  builds support up to 16 supplied certificates within the TLS resource limits.

### Fixed

- Preserve the largest received packet after sending an ACK, apply the peer's
  ACK delay exponent, and coordinate anti-amplification credit with recovery.
- Recycle failed UDP sockets, withdraw their routes and addresses, and wake
  pending receivers when a socket closes.
- Wait for connection shutdown in clients and release transport resources after
  termination, including cancelled connection attempts.
- Correct long-chain and OCSP verification, and handle temporary ESP-IDF UDP
  transmit-buffer exhaustion without discarding the pending datagrams.

### Published crates

- `qtls` v0.2.0
- `qbase` v0.8.0
- `qdatagram` v0.8.0
- `qevent` v0.8.0
- `qdns` v0.9.0 (first release under the new name)
- `qudp` v0.9.0
- `qprotocol` v0.8.0
- `qcongestion` v0.8.0
- `qrecovery` v0.8.0
- `qtraversal` v0.9.0
- `qtransport` v0.2.0
- `qconnection` v0.10.0
- `dquic` v0.9.0

`qmacro` remains on v0.6.0. The standalone `dquic-esp-idf` example is not
published to crates.io.

## [0.8.1] - 2026-10-12

### Fixed

- Convert Android's signed IPv6 packet-info interface index to the unsigned
  socket scope ID without changing the UDP or QUIC interfaces.

### Published crates

- `qudp` v0.8.1
- `dquic` v0.8.1

Unchanged workspace crates remain on their existing published versions.

## [0.8.0] - 2026-10-12

### Added

- Introduce `qtls` for connection-independent QUIC TLS 1.3 handshakes,
  certificate and OCSP validation, and session resumption storage.
- Introduce `qtransport` for packet spaces, routing, path state, packet
  protection, recovery feedback, and connection shutdown.
- Add streaming DNS discovery and scoped AddressBook subscriptions for
  selecting connection paths and advertising NAT traversal candidates.
- Add `Anonymous` endpoints for clients that omit client credentials while
  still verifying the server's identity and OCSP response.
- Add a standalone STUN server with optional forwarding, deployment examples,
  and an isolated Docker NAT traversal test matrix.

### Changed

- Rebuild `qconnection` around sequential handshake phases, shared transport
  components, and connection-scoped hole punching.
- Make `dquic` the public entry point for `QuicEndpoint`, `Connected`, `Accepted`,
  and the related connection, socket, resolver, and TLS APIs.
- Remove the previous `dquic` Client/Server builder APIs, `qinterface`, and
  `h3-shim`. Applications must migrate to `QuicEndpoint` and explicitly configure
  trust roots, socket registrations, local addresses, and resolution sources;
  see [the public API guide](dquic/README.md).
- Use the crates.io `qrustls =0.23.45` package for the custom TLS backend and
  restore CI publication of the full workspace dependency chain.
- Require peer certificate OCSP validation.
- Update dependencies and move affected crates to new minor versions for the
  public API and shared-type changes.

### Fixed

- Coordinate path CID allocation and retirement, selecting the handshake path
  before assigning its peer CID.
- Prevent duplicate server connections when concurrent Initial packets carry
  the same original destination connection ID.
- Select registered endpoints by endpoint kind and address family, and reject
  candidate pairs that mix loopback and non-loopback addresses.
- Refine path validation, ACK and congestion feedback, stream scheduling, and
  recovery ticks across handshake transitions and path changes.
- Preserve pending packet data across partial UDP sends and wake concurrent
  senders when sockets become writable.
- Clean up cancelled connection attempts and propagate connection termination
  to waiting stream and transport tasks.

### Published crates

- `qmacro` v0.6.0
- `qtls` v0.1.0 (first release)
- `qbase` v0.7.0
- `qdatagram` v0.7.0
- `qevent` v0.7.0
- `qresolve` v0.9.0
- `qudp` v0.8.0
- `qprotocol` v0.7.0
- `qcongestion` v0.7.0
- `qrecovery` v0.7.0
- `qtransport` v0.1.0 (first release)
- `qtraversal` v0.8.0
- `qconnection` v0.9.0
- `dquic` v0.8.0

## [0.7.2] - 2026-08-24

### Added

- Add STUN transaction handling to `qprotocol`.

### Fixed

- Schedule keepalive traffic per path while respecting the connection-wide
  deferred-idle deadline.
- Let an unresponsive path time out without terminating healthy paths, and
  recover its outstanding 1-RTT data on the surviving paths.
- Discard obsolete Initial and Handshake recovery state at the corresponding
  handshake transitions.
- Preserve reliable frames that do not fit in the current packet for the next
  transmission attempt.

### Published crates

- `qbase` v0.6.4
- `qevent` v0.6.2
- `qudp` v0.7.2
- `qinterface` v0.7.2
- `qprotocol` v0.6.1
- `qdatagram` v0.6.2
- `qresolve` v0.8.1
- `qcongestion` v0.6.2
- `qrecovery` v0.6.2
- `qtraversal` v0.7.2
- `qconnection` v0.8.2
- `dquic` v0.7.2

## [0.7.1] - 2026-08-11

### Changed

- Promote the validated 0.7.1 beta line to a stable release without additional
  protocol changes.

### Published crates

- `qbase` v0.6.3
- `qevent` v0.6.1
- `qudp` v0.7.1
- `qinterface` v0.7.1
- `qdatagram` v0.6.1
- `qresolve` v0.8.0
- `qcongestion` v0.6.1
- `qrecovery` v0.6.1
- `qtraversal` v0.7.1
- `qconnection` v0.8.1
- `dquic` v0.7.1

## [0.7.1-beta.1] - 2026-08-11

### Fixed

- Bound received-packet ACK journals by evicting the oldest ranges instead of
  coupling receive-history retention to peer ACK progress.
- Preserve path-local ACK triggers and ensure each ACK's largest packet number
  belongs to the path that sends it.
- Process sparse multipath ACK ranges without assuming globally contiguous
  packet numbers.
- Preserve the configured STUN server address through traversal handling.

### Published crates

- `qbase` v0.6.3-beta.1
- `qevent` v0.6.1-beta.1
- `qudp` v0.7.1-beta.1
- `qinterface` v0.7.1-beta.1
- `qdatagram` v0.6.1-beta.1
- `qresolve` v0.8.0-beta.1
- `qcongestion` v0.6.1-beta.1
- `qrecovery` v0.6.1-beta.1
- `qtraversal` v0.7.1-beta.1
- `qconnection` v0.8.1-beta.1
- `dquic` v0.7.1-beta.1
