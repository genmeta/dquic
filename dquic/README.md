# dquic

`dquic` is the public entry point for the QUIC connection APIs implemented by
`qconnection`. It re-exports all public `qconnection` APIs, including
`ArcQuicEndpoint`, `Connected`, `Accepted`, `ArcConnection`, and `QuicEndpointRegistry`.

The crate also exports endpoint identities, stream types and errors, `Role`, transport
parameters, `Dock`, `UdpSocket`, `ArcAddrBook`, `NameServices`,
`RootCerts`, `CertificateDer`, `PrivateKeyDer`, `load_private_key`, and `default_provider` at its root. The `qbase`, `qconnection`,
`qprotocol`, `ddns`, `dmns`, `qtls`, and `qtransport` crates are available through
their own namespaces for parameter configuration, network registration,
resolution, TLS, and lower-level connection wiring.

```no_run
use dquic::{Anonymous, ArcQuicEndpoint, Connected, Endpoint, Error};
use std::sync::Arc;

async fn connect(identity: Arc<Endpoint>, peer: String) -> Result<Connected, Error> {
    let endpoint: ArcQuicEndpoint = identity.into();
    endpoint.connect(peer).await
}

async fn anonymous_request(peer: String) -> Result<Connected, Error> {
    let endpoint: ArcQuicEndpoint = Anonymous.into();
    endpoint.connect(peer).await
}
```

`Endpoint`, `Option<Endpoint>`, their `Arc` forms, and `Anonymous` convert into
`ArcQuicEndpoint`. All connections use `ArcQuicEndpoint::connect`; anonymous endpoints
omit client credentials and still verify the server. Calling `listen` on an anonymous
endpoint returns an error of kind `std::io::ErrorKind::Unsupported`.
The `listen` callback receives `Accepted` only after a successful handshake. Handshake
failures are logged and cleaned up internally; `listen` itself still returns local
configuration errors.

Named handles share a process-wide registration by case-insensitive DNS name.
The first registration keeps its credentials even if the caller drops the handle.
Call `endpoint.dismiss()` to unregister it and stop listening before rotating
credentials. `ArcQuicEndpoint::anonymous()`, `Anonymous.into()` and both
`None` conversions share the anonymous registration and its client settings.
Calling `dismiss()` clears that registration so the next anonymous handle
starts with defaults.
Changes to ALPN, key logging, keep-alive and transport parameters apply to
new connections without calling `listen` again. Existing connections keep
their negotiated settings. Use `endpoint.set_alpn(protocols)?` to replace
the protocol list. An invalid protocol leaves both roles unchanged.

Both `ClientParameters::default()` and `ServerParameters::default()` advertise
a 60-second idle timeout. Outside ESP-IDF, the defaults allow 100 streams per
direction, 1 MiB connection and stream windows, and 10 active connection IDs.
`new()` creates empty parameter sets
with protocol defaults for missing fields. ALPN defaults to `h3`. Configure transport parameters with
`set_parameters(role, id, value)`. `Connected` and `Accepted` report the actual
handshake identities. Dropping a pending connect future closes its unclaimed
connection and stops discovery through the normal lifecycle.

`Endpoint::new` takes an `Arc<dyn qtls::SigningKey>` and returns an `Arc<Endpoint>`.
Use `load_private_key(der)?` to load a DER key with the configured TLS backend.
Multiple endpoints can share the same signing key.

Use `Endpoint::leaf_cert()` to inspect the local leaf certificate, `usage()`
for its extended key usages and `subject_id()` for the DHTTP sequence and ID.
If the subject key identifier is missing or malformed, `subject_id()` returns
zero and an empty ID.

Before connecting or listening, install trust roots with `RootCerts::set`.
`RootCerts::certificates()` returns a snapshot of the installed certificates.
Create permanent sockets through `Dock::global().use_socket(addr)`.
To enable STUN discovery, call
`Dock::global().bootstrap4(nodes)` and/or `bootstrap6(nodes)` before creating sockets.
The iterators yield `SocketAddrV4` and `SocketAddrV6` respectively; all addresses are stored in separate family arrays.
Dock publishes local endpoints and, when nodes are configured, discovers STUN
Direct/Mediate mappings and measured NAT candidates automatically. Configure
interface selection through `with_socket_factory`; the default uses index zero.
Omit bootstrap when STUN discovery is not needed.

After configuring `RootCerts`, call `NameServices::global()?` on the application's
long-lived Tokio runtime. `connect` uses this service automatically. System DNS
handles conventional names. For DHTTP, use `services.mdns().join(ifindex, ip)?`
and `services.mdns().leave(ifindex, ip)?` as interface addresses change.
`services.resolve(name, family, None)` yields one host map per successful
resolver. A DHTTP numeric suffix selects a certificate sequence. Signed multicast
records are verified before delivery. Local listeners sign replies only for
actual LAN bindings allowed by their scopes. `ArcAddrBook::watch_endpoints`
provides the latest complete address list to observers.

Check endpoint validity separately from public routing. A private address
with a nonzero port can be valid on a local network.

```rust
use dquic::qbase::net::addr::{EndpointAddr, Routable};

let peer = EndpointAddr::direct("192.168.1.2:443".parse().unwrap());
assert!(peer.is_valid());
assert!(!peer.is_globally_routable());
```

See the [connection API documentation](../qconnection/README.md) and the
[runnable traversal examples](../qconnection/examples/traversal/README.md)
for the complete setup.

## OCSP, interop testing and TLS key logging

`Endpoint::new` accepts an empty OCSP response. The peer enforces its policy during the handshake.
`ArcQuicEndpoint::connect` requires the server to staple a valid OCSP response
when the target hostname ends in `.dhttp.net`. The check ignores case, a final
dot and the port. Other targets, including `dhttp.net` itself, may omit OCSP.
Servers require a valid OCSP response whenever a client presents a certificate.
Anonymous clients can still connect. Peers always verify supplied OCSP responses
along with certificate names, chains, signatures and validity.

The [interop endpoint](https://github.com/genmeta/dquic/tree/main/dquic/interop#quic-interop-endpoint) (`dquic/interop`) provides an HTTP/0.9
and HTTP/3 client and server for the QUIC Interop Runner. The Runner's hostnames
do not require OCSP.

TLS key logging is controlled by code and is disabled by default:

```no_run
let endpoint = dquic::ArcQuicEndpoint::anonymous();
endpoint.set_keylog(true);
```

New connections in both directions write NSS key logs to `SSLKEYLOGFILE`
when the variable is set. Call `set_keylog(false)` to disable logging for
future connections.

## Echo examples

[echo-server.rs](examples/echo-server.rs) and [echo-client.rs](examples/echo-client.rs)
use only `dquic` exports for QUIC, sockets, resolution and certificates. Tokio supplies
the runtime, Ctrl-C handling and async I/O extensions; no direct `q*` or Rustls imports are needed.
When an interface name is supplied, `netwatcher` resolves it to the actual index.

Run these commands in separate terminals. With no argument, the OS chooses the
outgoing interface:

```sh
cargo run -p dquic --example echo-server
cargo run -p dquic --example echo-client
```

To select an interface explicitly, pass its name. For localhost on Linux:

```sh
cargo run -p dquic --example echo-server -- lo
cargo run -p dquic --example echo-client -- lo
```

On macOS, replace `lo` with `lo0`. A supplied argument is always looked up as an
interface name. An unknown name returns an error.

The server listens on `127.0.0.1:4433`. The anonymous client verifies `localhost`,
connects, opens a bidirectional stream, writes `hello, dquic!`, and calls `shutdown()`
to send FIN. The server reads until EOF, writes the echo and shuts down its write half.
The client reads through the server's FIN, checks the reply and calls `close()`.
The server remains available for further clients; stop it with Ctrl-C.

The generated DER keychain in `examples/keychain` is embedded at compile time. It
contains an example CA certificate, a localhost server certificate, an unencrypted
PKCS#8 private key and a signed OCSP response. These public test credentials are for
local examples only and expire in October 2036. Regenerate them with OpenSSL 3 and
rebuild both examples:

```sh
sh dquic/examples/keychain/generate.sh
```

The script creates a fresh CA and server key, verifies the certificate and OCSP,
then discards its temporary CA private key and signing database.
