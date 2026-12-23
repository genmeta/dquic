# Publishing dquic through CI

Releases use `.github/workflows/publish-crates.yml`. Pull requests, pushes to
`main`, and manual workflow runs on branches perform validation and a publish dry run.
Pushing a `v*` release tag performs the actual crates.io upload and creates the
GitHub Release. Do not publish this workspace from a local machine.

## Versions for v0.11.0

The tag workflow skips `qmacro 0.6.0` and publishes the remaining crates in
the order below. Use the workspace tag `v0.11.0` for this release, including
`qudp`.

| Crate | Previous published version | Prepared version |
| --- | --- | --- |
| qtls | 0.3.0 | 0.3.1 |
| qbase | 0.9.0 | 0.10.0 |
| qdatagram | 0.9.0 | 0.10.0 |
| qevent | 0.9.0 | 0.10.0 |
| qdns | 0.10.0 | 0.11.0 |
| qudp | 0.10.0 | 0.11.0 |
| qprotocol | 0.9.0 | 0.10.0 |
| qcongestion | 0.9.0 | 0.10.0 |
| qrecovery | 0.9.0 | 0.10.0 |
| qtraversal | 0.10.0 | 0.11.0 |
| qtransport | 0.4.0 | 0.5.0 |
| qconnection | 0.12.0 | 0.13.0 |
| dquic | 0.10.0 | 0.11.0 |

`qbase 0.10` changes the address and packet assembly APIs. Its dependents
move to new minor versions together to keep shared types compatible. See
the [0.11.0 migration notes](CHANGELOG.md#migration) for the changes to
`PacketBuffer`, `qcongestion::Transport`, CRYPTO types and server startup.
`qtls 0.3.1` adds `RootCerts::certificates()` and remains compatible with
`qtls 0.3.0`.

Dry runs stage the full root workspace with
`cargo publish --dry-run --locked --workspace` so dependencies of both changed
and unchanged crates are available for verification. The `dquic/interop`
endpoint lives in its own excluded Cargo workspace so its published `h3x` and
`qrecovery` dependencies never enter the root `Cargo.lock`, while CI still
runs its tests separately. Keep the interop adapter on `qrecovery 0.8` for
the cancellation traits used by `h3x 0.8`.

## Interop validation for v0.11.0

The [five-peer matrix](dquic/interop/README.md#github-actions) runs in both
directions and requires all 148 checks to pass. The
[run on `30391b1c`](https://github.com/genmeta/dquic/actions/runs/51223625679)
passed 147 of 148 checks. The only failure was
[`handshakeloss` with dquic as client and Quinn as server](https://github.com/genmeta/dquic/actions/runs/51223625679/job/158221398072).

Across the two 30% impairment scenarios, 975 of 976 attempted connections
completed their file transfers (99.90% in this run). Under packet loss,
475 of 476 completed. The client timed out on connection 26 with Quinn
after all nine datagrams carrying ServerHello were lost, leaving 24
connections unattempted. Under packet corruption, all 500 completed.
Report the matrix result separately from the per-connection counts.

## CI authentication

All 13 crates in this release already exist on crates.io. Confirm Trusted
Publishing is configured for each using repository `genmeta/dquic` and workflow
`publish-crates.yml`. New versions use OIDC through
`rust-lang/crates-io-auth-action@v1`, even when a bootstrap token is present.

The repository Actions secret `CARGO_REGISTRY_TOKEN` is only needed when a
future release creates a crate that does not yet exist. The workflow fails
explicitly if that authentication is missing; it does not silently skip the
crate and publish its dependents.

## Release procedure

1. Commit the reviewed release changes and open a pull request. Confirm the
   existing Rust checks and the `Publish crates.io` dry run pass in CI.
   To run the QUIC interop matrix before merging, add the `interop` label
   to the pull request.
2. Confirm the CI authentication above is ready, then merge the release commit
   into `main` and wait for its checks to pass.
3. Extract the 0.11.0 changelog entry as the annotated tag message, then tag that
   checked commit and push the tag. The workflow uses this message for the
   GitHub Release notes:

   ```sh
   python3 - <<'PY'
   from pathlib import Path

   changelog = Path("CHANGELOG.md").read_text()
   entry = changelog.split("## [0.11.0]", 1)[1].split("\n## [", 1)[0]
   Path("/tmp/dquic-0.11.0-release-notes.md").write_text(
       "Release dquic 0.11.0\n\n" + entry.split("\n", 1)[1].strip() + "\n"
   )
   PY
   git tag -a v0.11.0 -F /tmp/dquic-0.11.0-release-notes.md
   git push origin v0.11.0
   ```

4. Follow the `Publish crates.io` workflow through upload and GitHub Release
   creation. If a transient failure interrupts publication, rerun the workflow:
   its existing version checks skip versions already uploaded.

Local checks may use `cargo test --workspace --all-features --all-targets --
--test-threads=1`, `cargo +1.88.0 check --workspace`, and `cargo package`. Actual
publication stays in CI. A local package check with uncommitted changes requires
`--allow-dirty`; the CI checkout must be clean.

## v0.8.1 patch release

Publish qudp 0.8.1 and dquic 0.8.1 for Android IPv6 packet-info compatibility.
All other workspace versions remain unchanged and are skipped during upload.

## qudp 0.9.2 standalone release

The `qudp-v0.9.2` tag publishes only `qudp` through the existing crates.io
workflow. This patch builds the UDP socket control messages with musl's ABI.
The ordinary `v*` tags continue to publish the DQUIC workspace. Merge after the
workspace and musl tests pass, then attach the qudp release notes to the tag.
