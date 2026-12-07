# Gate upgrade deployment contract

How a Compose installation of Tally is upgraded to Gödel Gate from the console. See also
[Gate compatibility for Tally enhancements](gate-embedding.md) and the
[upgrade guide](https://godel-labs.ai/docs/tally/upgrade-to-gate). Gate requires Docker. The Tally
deletion screen uses the same target → preview → confirmation flow in both products.

The default Compose stack does **not** mount the Docker socket: the application container has no control over the host. The in-console upgrade is opt-in through `docker-compose.gate-upgrade.yml`, which adds an accessible **local Docker Engine socket** and a writable host deployment root mounted at the **same absolute path** inside Tally. Download that file beside `docker-compose.yml`, set the two variables below, and start the stack with both files: `docker compose -f docker-compose.yml -f docker-compose.gate-upgrade.yml up -d`. Remove the override again after the upgrade. The UI launches a fixed-purpose same-image helper that shares source mounts, retains receipts in `/data/upgrade`, uses the source network and survives retiring Tally. Staging certificates and installer files live under the host deployment root so the host Docker daemon can mount them. PostgreSQL credentials and health checks use the appropriate container/network addresses.

Set these in `.env` before starting with the override:

```dotenv
TALLY_DEPLOYMENT_ROOT=/absolute/host/path/tally-deploy
TALLY_DOCKER_SOCKET=/var/run/docker.sock
```

Create that dedicated deployment directory and grant the configured Tally UID (65532 in the published image) write access using ownership or an ACL. Do not change ownership of unrelated directories. Docker Desktop, Colima and rootless engines may use a different socket path; set `TALLY_DOCKER_SOCKET` to the actual local socket. Tally preserves its numeric socket group when dropping privileges. Socket access grants administrative authority over that engine; no world-writable socket, privileged container or host networking is needed. External TCP Docker endpoints are not enabled by this path.

For an existing Compose installation, keep its project name, `.env`, named volumes and certificates; update the Compose file/image and recreate only the application service. Do not use `down -v`. A sibling Gate directory must be beneath the mounted deployment root. Preflight rejects missing tools, inaccessible engines, unwritable/mismatched mounts and unsupported runtimes before copying data.

Tally-to-Gate upgrades continue regardless of whether the source database version is newer, older, equal, or unknown. Gate initializes its own schema before data is copied; source schema definitions and migration ledgers are never imported. The data restore continues past incompatible tables, columns, constraints, or rows. A failed PostgreSQL COPY can skip an entire table, and conflicts with Gate's initial registry entries can leave Gate's defaults in place. Missing data, incomplete account imports, and changed registry decisions produce warnings and do not block preparation or cutover. Review the transferred data and accounts in Gate before approving the switch. Gate's installer, registration, credential re-encryption, and final TLS/API/worker health checks must still succeed. Source PostgreSQL/ClickHouse storage and the full source backup are retained; the existing ClickHouse history migration boundary is unchanged. Restore details are saved in `gate-upgrade/data-import.log`.

[Runtime capabilities](../specs/runtime-capabilities.json) records the standalone-containerd feasibility result and remaining platform tests. Standalone containerd/nerdctl is unsupported because Gate still relies on Docker-specific installer, Compose, network, health and filesystem contracts. Fully Apple-containerized Tally is also unsupported; native macOS with Apple-managed source databases remains a separate supported source mode. Docker Desktop, arm64 and rootless production cutovers require the live platform matrix before release certification.

If a helper is interrupted, inspect `/data/upgrade/gate-upgrade` and the recorded attempt log, source backup and maintenance markers. Restarting Tally does not resume retired writers. Use the UI's safe retry/cancel/reset paths only when their recorded state permits them; otherwise restore the retained source following the upgrade recovery procedure. Never manually start source writers alongside Gate writers.
