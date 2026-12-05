# Publishing dquic through CI

Releases use `.github/workflows/publish-crates.yml`. Pull requests, pushes to
`main`, and manual workflow runs on branches perform validation and a publish dry run.
Pushing a `v*` release tag performs the actual crates.io upload and creates the
GitHub Release. Do not publish this workspace from a local machine.

The v0.9.0 release renames `qresolve` to `qdns`, keeping its version `0.9.0`.
`qdns` requires first-publication authentication as described below.
Historical release records retain the previous crate name.

## Versions for v0.9.0

| Crate | Previous published version | Prepared version |
| --- | --- | --- |
| qmacro | 0.6.0 | 0.6.0 (unchanged) |
| qtls | 0.1.0 | 0.2.0 |
| qbase | 0.7.0 | 0.8.0 |
| qdatagram | 0.7.0 | 0.8.0 |
| qevent | 0.7.0 | 0.8.0 |
| qdns | first release under the new name | 0.9.0 |
| qudp | 0.8.1 | 0.9.0 |
| qprotocol | 0.7.0 | 0.8.0 |
| qcongestion | 0.7.0 | 0.8.0 |
| qrecovery | 0.7.0 | 0.8.0 |
| qtraversal | 0.8.0 | 0.9.0 |
| qtransport | 0.1.0 | 0.2.0 |
| qconnection | 0.9.0 | 0.10.0 |
| dquic | 0.8.1 | 0.9.0 |

The DNS, socket, connection, and transport changes affect public APIs and shared
types, so the affected existing crates move to new minor versions. Internal
dependency requirements must match these versions so packaged crates use the
updated APIs. `qmacro` has no functional changes and keeps its published version.
The workflow publishes the selected packages in dependency order, including
`qtraversal` before its dependent `qtransport`.

`qtls` and the TLS test dependencies use the published `qrustls =0.23.46` package;
no sibling checkout or Git dependency is required. Test certificates needed by
each crate are included under that crate's `tests/keychain/` directory. These are
public test fixtures, not credentials for deployment.

The standalone `dquic/esp-idf` workspace is not published and will move to h3x
later. Its sibling h3x dependency requirements and separate `Cargo.lock` will be
updated as part of that migration, outside this release. The main workspace
does not require h3x.

## CI authentication

For the first release of `qdns`, configure the repository
Actions secret `CARGO_REGISTRY_TOKEN` with a crates.io API token permitted to
create that crate. The workflow uses that token only for crates that do not
yet exist on crates.io. New versions of existing crates, including `dquic 0.9.0`, always use
OIDC through `rust-lang/crates-io-auth-action@v1`, even when the secret is present.
It fails explicitly if a release requires a new crate but no token is
configured; it does not silently skip the crate and publish its dependents.

After the first release, configure Trusted Publishing for the new crates using
repository `genmeta/dquic` and workflow `publish-crates.yml`. The bootstrap secret
can then be removed if all workspace crates are configured for Trusted Publishing.

## Release procedure

1. Commit the reviewed release changes and open a pull request. Confirm the
   existing Rust checks and the `Publish crates.io` dry run pass in CI.
2. Confirm the CI authentication above is ready, then merge the release commit
   into `main` and wait for its checks to pass.
3. Extract the 0.9.0 changelog entry as the annotated tag message, then tag that
   checked commit and push the tag. The workflow uses this message for the
   GitHub Release notes:

   ```sh
   python3 - <<'PY'
   from pathlib import Path

   changelog = Path("CHANGELOG.md").read_text()
   entry = changelog.split("## [0.9.0]", 1)[1].split("\n## [", 1)[0]
   Path("/tmp/dquic-0.9.0-release-notes.md").write_text(
       "Release dquic 0.9.0\n\n" + entry.split("\n", 1)[1].strip() + "\n"
   )
   PY
   git tag -a v0.9.0 -F /tmp/dquic-0.9.0-release-notes.md
   git push origin v0.9.0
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
