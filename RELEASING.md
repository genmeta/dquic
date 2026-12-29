# Publishing dquic through CI

Releases use `.github/workflows/publish-crates.yml`. Pull requests, pushes to
`main`, and manual workflow runs on branches perform validation and a publish dry run.
Pushing a `v*` release tag performs the actual crates.io upload and creates the
GitHub Release. Do not publish this workspace from a local machine.

## dbasis 1.0.0 standalone release

Push the annotated `dbasis-v1.0.0` tag on the tested release commit to publish
only `dbasis`. The first upload uses the `CARGO_REGISTRY_TOKEN` Actions secret.
The GitHub Release leaves the latest dquic release unchanged.

## Versions for v0.12.0

Use the workspace tag `v0.12.0` to publish all 13 crates in the order below.

| Crate | Previous published version | Prepared version |
| --- | --- | --- |
| qmacro | 0.6.0 | 0.7.0 |
| qtls | 0.3.1 | 0.4.0 |
| qbase | 0.10.0 | 0.11.0 |
| qdatagram | 0.10.0 | 0.11.0 |
| qevent | 0.10.0 | 0.11.0 |
| qudp | 0.11.0 | 0.12.0 |
| qprotocol | 0.10.0 | 0.11.0 |
| qcongestion | 0.10.0 | 0.11.0 |
| qrecovery | 0.10.0 | 0.11.0 |
| qtraversal | 0.11.0 | 0.12.0 |
| qtransport | 0.5.0 | 0.6.0 |
| qconnection | 0.13.0 | 0.14.0 |
| dquic | 0.11.0 | 0.12.0 |

Before publishing `qconnection`, release the matching `dyns` and `dmns` crates from
the ddns repository. Update both manifests to use those releases and remove the
local `../ddns` path overrides in this workspace and `dquic/interop`.

Publish `qmacro 0.7` before `qbase 0.11`. The updated `ParameterId` derive
calls `VarInt::inner()`. Keeping the previous macro on the 0.6 line lets
older versions of `qbase` continue to use `into_u64()`. The dependents of
`qbase` move together to keep shared types compatible. See the
[0.12.0 migration notes](CHANGELOG.md#migration) for stream error codes,
cancellation and the runtime OCSP policy in `qtls 0.4`.

Dry runs stage the full root workspace with
`cargo publish --dry-run --locked --workspace` so dependencies of both changed
and unchanged crates are available for verification. The `dquic/interop`
endpoint lives in its own excluded Cargo workspace so its published `h3x` and
`qrecovery` dependencies never enter the root `Cargo.lock`, while CI still
runs its tests separately. Keep the interop adapter on `qrecovery 0.8` for
the cancellation traits used by `h3x 0.8`.

## Interop validation for v0.12.0

The [baseline run on `4adbe650`](https://github.com/genmeta/dquic/actions/runs/51371917526)
passed all 148 checks in the [five-peer matrix](dquic/interop/README.md#github-actions)
before the version changes. The matrix covers both client and server roles
and requires all 148 checks to pass. Verify the release commit separately.
The HTTP/3 adapter converts `qrecovery 0.8` cancellation codes (`u64`) to
`qrecovery 0.11` codes (`VarInt`).

### Previous run for v0.11.0

The [run on `30391b1c`](https://github.com/genmeta/dquic/actions/runs/51223625679)
passed 147 of 148 checks. The only failure was
[`handshakeloss` with dquic as client and Quinn as server](https://github.com/genmeta/dquic/actions/runs/51223625679/job/158221398072).

Across the two 30% impairment scenarios, 975 of 976 attempted connections
completed their file transfers (99.90% in this run). Under packet loss,
475 of 476 completed. The client timed out on connection 26 with Quinn
after all nine datagrams carrying ServerHello were lost, leaving 24
connections unattempted. Under packet corruption, all 500 completed.
Report the matrix result separately from the per-connection counts.

## CI authentication

All 14 crates in this release already exist on crates.io. Confirm Trusted
Publishing is configured for each using repository `genmeta/dquic` and workflow
`publish-crates.yml`. Include `qmacro`, which the previous release skipped.
New versions use OIDC through
`rust-lang/crates-io-auth-action@v1`, even when a bootstrap token is present.

The repository Actions secret `CARGO_REGISTRY_TOKEN` is only needed when a
future release creates a crate that does not yet exist. The workflow fails
explicitly if that authentication is missing; it does not silently skip the
crate and publish its dependents.

## Release procedure

1. Replace `Unreleased` in the 0.12.0 heading in `CHANGELOG.md` with the
   release date. Commit the reviewed changes and open a pull request. Confirm the
   existing Rust checks and the `Publish crates.io` dry run pass in CI.
   To run the QUIC interop matrix before merging, add the `interop` label
   to the pull request.
2. Confirm the CI authentication above is ready, then merge the release commit
   into `main` and wait for its checks to pass.
3. Extract the 0.12.0 changelog entry as the annotated tag message, then tag that
   checked commit and push the tag. The workflow uses this message for the
   GitHub Release notes:

   ```sh
   python3 - <<'PY'
   from pathlib import Path

   changelog = Path("CHANGELOG.md").read_text()
   entry = changelog.split("## [0.12.0]", 1)[1].split("\n## [", 1)[0]
   Path("/tmp/dquic-0.12.0-release-notes.md").write_text(
       "Release dquic 0.12.0\n\n" + entry.split("\n", 1)[1].strip() + "\n"
   )
   PY
   git tag -a v0.12.0 -F /tmp/dquic-0.12.0-release-notes.md
   git push origin v0.12.0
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
