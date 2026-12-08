# Publishing dquic through CI

Releases use `.github/workflows/publish-crates.yml`. Pull requests, pushes to
`main`, and manual workflow runs on branches perform validation and a publish dry run.
Pushing a `v*` release tag performs the actual crates.io upload and creates the
GitHub Release. Do not publish this workspace from a local machine.

The v0.9.1 release adds explicit QUIC key updates, HTTP/3 interoperability
coverage, PTO timeout fixes, and updated PKIX and Windows dependencies.

## Versions for v0.9.1

| Crate | Previous published version | Prepared version |
| --- | --- | --- |
| qmacro | 0.6.0 | 0.6.0 (unchanged) |
| qtls | 0.2.0 | 0.2.1 |
| qbase | 0.8.0 | 0.8.0 (unchanged) |
| qdatagram | 0.8.0 | 0.8.0 (unchanged) |
| qevent | 0.8.0 | 0.8.0 (unchanged) |
| qdns | 0.9.0 | 0.9.1 |
| qudp | 0.9.0 | 0.9.1 |
| qprotocol | 0.8.0 | 0.8.0 (unchanged) |
| qcongestion | 0.8.0 | 0.8.1 |
| qrecovery | 0.8.0 | 0.8.0 (unchanged) |
| qtraversal | 0.9.0 | 0.9.0 (unchanged) |
| qtransport | 0.2.0 | 0.3.0 |
| qconnection | 0.10.0 | 0.11.0 |
| dquic | 0.9.0 | 0.9.1 |

Only the seven changed crates are republished. The low-level
`qtransport::ArcConnection` constructor changed and `with_path_observer` was
removed, so `qtransport` and `qconnection` move to new minor versions. Publishing
this change as `qtransport 0.2.1` would break the existing `qconnection 0.10.0`
integration. Workspace requirements select the new versions for `dquic 0.9.1`;
older consumers can still resolve the compatible `qtransport 0.2` line.

The workflow skips already published versions and publishes changed packages in
dependency order: `qtls`, `qdns`, `qudp`, `qcongestion`, `qtransport`,
`qconnection`, then `dquic`. Unchanged workspace crates keep their published
versions.

Dry runs use `cargo publish --dry-run --locked --workspace` to stage and verify
the complete dependency graph, including unchanged workspace crates. Selecting
only the seven new versions leaves registry dependencies such as `qbase 0.8.0`
locked to the previously published `qtls 0.2.0`, which conflicts with the new
`qtls 0.2.1` requirement. Full-workspace staging validates the new combination;
actual uploads still use only the changed-package list above.

`qtls` and the TLS test dependencies use the published `qrustls =0.23.46` package;
no sibling checkout or Git dependency is required. Test certificates needed by
each crate are included under that crate's `tests/keychain/` directory. These are
public test fixtures, not credentials for deployment.

The standalone ESP-IDF examples have moved to h3x. The published `h3x 0.8.0`
crate is a dev dependency of dquic's HTTP/3 interop example and tests. It depends
on `qbase 0.8` and `qrecovery 0.8`, both unchanged by this release; h3x does not
require a new version. Validate that example using the published crate, without
a sibling checkout or registry patch.

## CI authentication

All seven crates in this release already exist on crates.io. Confirm Trusted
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
2. Confirm the CI authentication above is ready, then merge the release commit
   into `main` and wait for its checks to pass.
3. Extract the 0.9.1 changelog entry as the annotated tag message, then tag that
   checked commit and push the tag. The workflow uses this message for the
   GitHub Release notes:

   ```sh
   python3 - <<'PY'
   from pathlib import Path

   changelog = Path("CHANGELOG.md").read_text()
   entry = changelog.split("## [0.9.1]", 1)[1].split("\n## [", 1)[0]
   Path("/tmp/dquic-0.9.1-release-notes.md").write_text(
       "Release dquic 0.9.1\n\n" + entry.split("\n", 1)[1].strip() + "\n"
   )
   PY
   git tag -a v0.9.1 -F /tmp/dquic-0.9.1-release-notes.md
   git push origin v0.9.1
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
