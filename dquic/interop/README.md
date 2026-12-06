# QUIC Interop endpoint

The `interop` example implements HTTP/0.9 over QUIC using `hq-interop` ALPN and
HTTP/3 using h3x and `h3` ALPN. It also initiates QUIC key updates.
It shares dquic's connection and transport implementation. Its source, tests and
container entry point live in this directory.
See [validation results](VALIDATION.md) for completed checks and the
aioquic-client to dquic-server handshake fix.

## Features and key logging

Default builds allow peers and local credentials without OCSP.
The optional `ocsp-must-staple` feature requires OCSP for all certificates,
independently of the certificate's TLS Feature extension. Leave it disabled for
the Runner. Certificate names, chains, signatures and validity are still checked,
and supplied OCSP is always validated.
The workspace supports chains of up to 16 supplied certificates by default,
including the Runner's nine-certificate amplification test. It uses a
published `qwebpki` dependency through `qrustls`; certificate byte limits and
all other validation rules remain enabled. Consumers need no local Cargo patch.
Cargo features apply to every use of the enabled crate within the same build;
use a separate build when a different OCSP policy is needed.

TLS key logging is a runtime API, independent of `ocsp-must-staple`:

```rust,no_run
let mut endpoint = dquic::QuicEndpoint::anonymous();
endpoint.set_keylog(true);
// Subsequent connect/listen calls write NSS secrets to SSLKEYLOGFILE, if set.
endpoint.set_keylog(false);
```

The default is disabled. `SSLKEYLOGFILE` alone does not enable logging.
The example's `--keylog` flag calls this API; the container entry point enables
it for Runner packet analysis. Key log files can decrypt captured traffic.

`ArcConnection::update_keys()` initiates an update through the existing 1-RTT
key state. It returns an error before handshake confirmation, or when a previous
update has not yet been acknowledged. The `keyupdate` client calls it after
reading the first 64 KiB of the response and continues the same download.
The Runner uses `transfer` on the peer server for this scenario.

The published `h3x` 0.8 crate and HTTP body helpers are dev dependencies for the
example and its tests. The interop stream wrapper implements h3x's published
qrecovery cancellation traits and delegates to native dquic streams. It needs
no workspace dependency overrides.

## Build and test

Run from the repository root:

```sh
cargo build -p dquic --example interop
cargo test -p dquic --test interop
cargo test -p qtls --tests -- --test-threads=1
cargo test -p qtls --features ocsp-must-staple --tests -- --test-threads=1
```

The interop tests include a real loopback QUIC connection, binary file transfers
over 128 streams, small receive windows, FIN handling and file root containment.
They also cover a 3 MiB download with an explicit key update, concurrent HTTP/3
downloads on one connection, empty files, HTTP errors, and a reset response that
must leave only a `.part` file.
The QUIC test omits OCSP by default and supplies a valid staple when
`ocsp-must-staple` is enabled. These tests do not require Docker.

## Runner contract

`ROLE` is `client` or `server`. Supported `TESTCASE` values are `handshake`,
`transfer`, `multiconnect`, `keyupdate` and `http3`; other values exit 127. Client errors exit 1;
completed downloads exit 0. The server keeps serving until stopped.

The server loads `/certs/cert.pem` and `/certs/priv.key`, trusts `/certs/ca.pem`,
and serves `/www` on UDP 443. It registers the Runner SNI names `server`,
`server4`, `server6` and `server46`. The client trusts the same CA, reads
space-separated HTTPS URLs from `REQUESTS`, and saves each URL's basename in
`/downloads`. Completed files are renamed from `.part` only after response FIN.
Duplicate basenames are rejected. URL paths are literal file paths; query
strings and fragments are not supported.

`handshake` and `transfer` use one connection per origin and concurrent streams.
`keyupdate` and `http3` also share one connection per origin. HTTP/3 uses h3x's
control and QPACK streams and streams file bodies without loading entire files.
It advertises credit for three unidirectional streams with 64 KiB receive windows.
`multiconnect` establishes a new connection for every file. Initial receive
windows are 64 KiB per stream and 1 MiB per connection, with 32 initial
bidirectional streams. Temporary sockets
publish only Direct addresses, without STUN bootstrap or NAT Candidates, so
the adapter does not advertise dquic traversal frames to standard peers.

dquic keeps its Forward marker at `0x20`. For short datagrams, the high bit of
the following byte distinguishes a dquic-issued DCID from a v0 Forward type:
issued CIDs always start with a set high bit, while the Forward type does not.
This lets standard peers send either Spin Bit value without changing the
Forward encoding or requiring Spin Bit negotiation. Initial packets use long
headers, so their original DCID does not need this mark.

Defaults bind the Runner's concrete IPv4 and IPv6 addresses. For local testing,
override `--bind`, `--certs`, `--www`, `--downloads`, and `--name` as needed:

```sh
# Server, using a PEM certificate directory containing ca.pem, cert.pem, priv.key
ROLE=server TESTCASE=transfer SSLKEYLOGFILE=/tmp/server.keys \
  target/debug/examples/interop --bind 127.0.0.1:4433 --name localhost \
  --certs /tmp/interop-certs --www /tmp/interop-www --keylog

# Client, in another terminal
ROLE=client TESTCASE=transfer SSLKEYLOGFILE=/tmp/client.keys \
  REQUESTS='https://localhost:4433/file.bin' \
  target/debug/examples/interop --bind 127.0.0.1:0 \
  --certs /tmp/interop-certs --downloads /tmp/interop-downloads --keylog
```

## Container

Build from the repository root with a current Docker/BuildKit installation:

```sh
docker build --platform linux/amd64 -f dquic/interop/Dockerfile \
  -t dquic-interop:local .
```

The Dockerfile-specific ignore file keeps local build output, agent settings
and credentials out of the build context. It follows the
[Docker build context convention](https://docs.docker.com/build/concepts/context/#filename-and-location).
The image retains the resolved Cargo.lock at `/usr/local/share/dquic/Cargo.lock`.
Pin base image digests and preserve the lockfile for repeatable benchmarks.

The build uses pinned `cargo-chef` 0.1.78 to cache third-party dependencies
separately from project sources. Workflow files and reporting scripts do not
enter the build context; `dquic/README.md` remains because the library includes
it. The final executable is built from the real sources with the planner's
original lockfile and `--locked`, after restoring local package versions.
This container alone disables release debug symbols to reduce cache and image
transfers; workspace profiles, tracing and TLS key logging are unchanged.
Actions exports intermediate layers with `mode=max`, builds the image once,
and shares a zstd artifact without recompressing it. Source changes can reuse
dependency layers when manifests and dependency resolution stay unchanged.
GitHub's branch cache access rules still apply: main builds seed the cache
available to PRs; a new PR cannot reuse another feature branch's private cache.

Add the following member to the Runner's `implementations_quic.json`:

```json
"dquic": {
  "image": "dquic-interop:local",
  "url": "https://github.com/genmeta/dquic",
  "role": "both"
}
```

Then run both directions from the Runner checkout:

```sh
python3 run.py -s quic-go -c dquic -t handshake,transfer,keyupdate,http3 -n quic-go,dquic
python3 run.py -s dquic -c quic-go -t handshake,transfer,keyupdate,http3 -n quic-go,dquic
```

The endpoint base image provides `/setup.sh` and `/wait-for-it.sh`.
`CLIENT_PARAMS` and `SERVER_PARAMS` accept whitespace-separated example options.
Server and client diagnostics are saved to `/logs/interop.log`.
Set `RUST_LOG=debug` when diagnosing handshake or transport failures.

Several Runner tests map to the endpoint's `transfer` behavior; supporting that
behavior does not declare those tests passed. Retry, resumption, 0-RTT,
v2 and preferred-address migration are not
implemented here. Version Negotiation responses are also not implemented.
QLOGDIR export is not wired by this adapter. The Docker image
and cross-implementation matrix run on Linux in the workflow below.

## GitHub Actions

[QUIC interop](../../.github/workflows/interop.yml) runs on pushes to `main`,
manual dispatch, and pull requests to `main` whose title contains `[interop]`.
For example: `fix: handle packet loss [interop]`. Adding the marker by editing
the title starts CI; subsequent commits and reopening the PR rerun it while
the marker remains. PR body edits neither rerun nor cancel it, and do not replace
the result comment. Untagged PRs skip the jobs. The endpoint image is built once
for `linux/amd64` and reused by five parallel peer jobs: quic-go,
ngtcp2, msquic, quinn and aioquic. No registry credentials are needed.

Each peer job runs both client/server directions through the official
[Interop Runner](https://github.com/quic-interop/quic-interop-runner), pinned to
`ee53e50e1ed33b7871bf67bdb0a7de7d173dd8bb`. Required scenarios are:

* `handshake`, `transfer`, `longrtt`, `multiplexing`, `blackhole`;
* `amplificationlimit`, `handshakeloss`, `transferloss`;
* `handshakecorruption`, `transfercorruption`, `ipv6`;
* `rebind-port`, `rebind-addr`, `keyupdate`;
* `http3` with quic-go, ngtcp2, quinn and aioquic, in both directions.

All 148 selected checks must succeed. MsQuic's official
[QNS entry point](https://github.com/microsoft/msquic/blob/main/scripts/run_endpoint.sh)
does not expose HTTP/3, so only its two `http3` checks are not selected; the report
marks them with `—`. Its `keyupdate` checks remain required.
A failed, unsupported, missing, duplicate
or unrun result fails CI. Automatic conversion of failures to unsupported is
disabled. The workspace regression runs with default features and with
`dquic/ocsp-must-staple` enabled.
The unsupported features listed above, and the ECN scenario requiring ECN
marking/validation, are outside this required set. A green workflow only covers
the selected scenarios.

The workflow's final `report` job publishes the complete matrix in its Actions
summary and in the downloadable `interop-report` artifact, including when tests
fail. This report is available before the PR-comment workflow reaches `main`.
It records the run, commit, build/regression status, both directions and every
selected test. MsQuic uses the official Runner image
`ghcr.io/microsoft/msquic/qns:main`; image digests are preserved with the logs.
The artifact includes its input result JSON and run/job metadata. After
extracting it, regenerate the report with:

```sh
python3 dquic/interop/report.py interop-results --run interop-run.json \
  --jobs interop-jobs.json --output interop-report.md
```

The simulator normally probes server readiness with an unknown QUIC version
and requires a Version Negotiation response. For dquic servers, `ci.py`
disables this preliminary probe using a Compose override; actual handshake and
transfer tests must still succeed. Peer servers retain the upstream probe.
The override also enables Rust debug logs. It does not change Runner test checks.
For MsQuic clients, a wrapper waits for dquic's listener-ready message before
starting a real request. A server healthcheck copies that message to a shared
readiness file; client-only unknown-case compliance checks still run immediately.
Each direction's complete Runner output is saved as `SERVER_CLIENT.log` in the
full peer artifact, including diagnostics for unsupported cases.

Enable `measurements` in a manual run to add upstream `goodput` and
`crosstraffic` measurements in both directions (five repetitions each). Their
results must also succeed; values are reported without a speed threshold.
Shared Actions machines and the simulated 10 Mbps link are useful for regression
checks, but hardware throughput comparisons require a dedicated benchmark host.

Each job publishes a result table in its Actions summary and an `interop-PEER`
artifact containing JSON results, endpoint diagnostics, packet captures, TLS
key logs, image IDs/digests and tool versions. The temporary CA and generated
traffic are only for these tests. Artifacts expire after seven days.

The interop endpoint advertises a 1 MiB connection receive window, 64 KiB
bidirectional stream receive windows and 32 initially available bidirectional
streams. The transfer inputs (2, 3 and 5 MiB) still require window updates, and
the 1999-file multiplexing test still requires MAX_STREAMS increases. The larger
connection window avoids ngtcp2's small-window transfer stall. The conservative
initial stream limit avoids partial request writes that quiche's HTTP/0.9
example client does not retry. These are adapter settings; native tests retain
their smaller windows and larger stream sets.

[QUIC interop report](../../.github/workflows/interop-report.yml) creates or
updates one bot comment on opted-in PRs, including fork PRs. It shows pass,
failure, unsupported and missing counts, all individual checks, regression
and image status, the tested commit and links to full artifacts. Older commits
and runs cannot overwrite newer results. Missing or invalid JSON stays missing.
The reporting workflow runs trusted default-branch code and reads only JSON
artifacts from the test run. Scenario rows and counts come from the Runner's
declared `tests` map, so a PR that adds scenarios remains readable by an older
default-branch reporter. Missing declared results remain missing; scenarios not
selected for a peer are shown as `—`. CI independently enforces its required
scenario list. The reporting workflow must first be merged into `main` before GitHub
can trigger its `workflow_run` event. No additional token secret is needed.

To run the same matrix entry locally with Docker and a recent tshark installed:

```sh
git clone https://github.com/quic-interop/quic-interop-runner target/interop-runner
git -C target/interop-runner checkout ee53e50e1ed33b7871bf67bdb0a7de7d173dd8bb
python3 -m pip install -r target/interop-runner/requirements.txt
docker build -f dquic/interop/Dockerfile -t dquic-interop:local .
python3 dquic/interop/ci.py target/interop-runner quic-go
```

Use a new `--output` directory for each rerun; Runner log directories must not
already exist. Add `--measurements` to include the performance checks.

## Functional coverage

The report describes the HTTP/0.9 and HTTP/3 interop endpoint and its shared dquic stack.
The latest completed results and limitations are recorded in
[VALIDATION.md](VALIDATION.md).

| Function | Verification |
| --- | --- |
| QUIC v1, TLS 1.3, ALPN `hq-interop` | `handshake`, both roles |
| IPv4 and IPv6 | normal scenarios and `ipv6` |
| Binary file transfers, receive-window updates and FIN | `transfer`, `longrtt`, native file-content tests |
| Concurrent streams and stream-limit updates | `multiplexing`, native 128-stream test |
| Recovery from temporary blackholes | `blackhole` |
| Address validation and amplification limits with a nine-certificate chain | `amplificationlimit` |
| Handshake and transfer under packet loss/corruption | four loss/corruption scenarios |
| NAT port and address rebinding | `rebind-port`, `rebind-addr` |
| Explicit key-update initiation and peer response | `keyupdate`, native key-authorization and 3 MiB transfer tests |
| HTTP/3 via h3x, `h3` ALPN, concurrent streamed files | `http3` with four peers, native binary/empty-file and error tests |
| Full TLS verification with up to 16 supplied certificates | native mutual-authentication, OCSP, invalid-chain and resource-limit regressions |
| Optional NSS TLS key logging | native subprocess test and Runner packet analysis |

The endpoint does not expose Retry, resumption, 0-RTT, QUIC v2,
or preferred-address migration. ECN and native
STUN/Forward/hole-punching extensions are outside this standard-peer matrix.
Throughput and TCP cross-traffic measurements require a separate manual run;
correctness results do not provide hardware throughput measurements.
