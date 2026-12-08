# Scripts

Shell and Python helpers for installing, running, releasing and checking Tally. Customers install
with [`install.sh`](../install.sh); these are what it and the maintainers use.

| Area | Scripts |
| --- | --- |
| Install and run | `install-runtime.sh`, `runtime-common.sh`, `data-services.sh`, `download-databases.sh`, `ensure-tally-tls.sh`, `announce-ready.sh`, `docker-run.sh` |
| Release | `build-release.sh`, `package-release.sh`, `publish-release.sh`, `push-image.sh`, `build-macos-client.sh` |

The four release archives can also be built on GitHub without a Mac: Actions, **Release archives**, Run workflow, with the tag of an existing release (`.github/workflows/release.yml`). It attaches the archives and `SHA256SUMS`; making the release "Latest" stays a manual step (`gh release edit <tag> --prerelease=false --latest`).
| Upgrade to Gödel Gate | `upgrade-tally-to-gate.sh`, `docker-upgrade.sh`, `upgrade-container-executor.sh`, the `import-*-to-gate.sql` files |
| Checks | `scrub-check.sh` (no internal notes or personal data in the public tree), `test-integration.sh` (database-backed tests in disposable containers), and the `test-*.py` deployment, startup, TLS and upgrade checks |
| Data | `update-mcp-catalog.py` |

`make check` runs the standard set.
