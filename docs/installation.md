# Installing Tally

<details>
<summary>Table of contents</summary>

- [Native installer (Linux and macOS)](#native-installer-linux-and-macos)
- [Run in containers](#run-in-containers)
- [Follow the setup progress](#follow-the-setup-progress)

</details>

Day-to-day operation (start, stop, logs, uninstall, administrator recovery) is in
[Operating Tally](operations.md). The [README](../README.md#try-tally) has the short quick start.

## Native installer (Linux and macOS)

Install the latest release on **Linux or macOS, amd64 or arm64**:

```bash
curl -fsSL \
  https://raw.githubusercontent.com/godellabs-ai/godel-tally/main/install.sh \
  -o install-tally.sh && \
  bash install-tally.sh --port 2357
```

The script downloads the matching binary from [GitHub Releases](https://github.com/godellabs-ai/godel-tally/releases/latest),
verifies its checksum, downloads private PostgreSQL and ClickHouse runtimes in parallel, and starts Tally
as a user service (`systemd --user` on Linux, a LaunchAgent on macOS). The web console is embedded in
the binary; Docker, Node.js, and nginx are not required.

Run as your normal user with Bash, curl, tar, and OpenSSL available. The default private
installation needs **macOS 15+** or **Linux with glibc 2.36+** (for example Debian 12 or
Ubuntu 24.04), on amd64 or arm64. It uses no Homebrew, apt/yum, Python, or sudo. Linux
needs a working systemd user session for automatic startup; `--no-service` supports
manual startup. See the [installation guide](https://godel-labs.ai/docs/tally/installation).

**Windows** is not supported by the installer, which stops with "Tally supports Linux and macOS." Use a Linux or macOS computer, or run it in containers (see below). Running the Linux installer inside WSL 2 with systemd turned on has not been tested.

Fresh installations live under `~/.godel-tally`: `app/` holds Tally, `runtime/` holds
versioned database binaries, `config/` holds settings and credentials, and `data/`
holds persistent database data, logs, and certificates. Set `TALLY_HOME` before installing
to choose another root; an installation in another root gets its own service name (`ai.godel.tally.server-h<hash>` on macOS, `tally-server-h<hash>.service` on Linux, saved as `TALLY_SERVICE_SUFFIX` in `tally.env`) so it never replaces the one in `~/.godel-tally`. Legacy installations keep their saved paths, settings and service names.
OS service registration files and Linux journal entries use the operating system's standard locations.

```text
~/.godel-tally/
├── app/       # Tally binary, launcher, scripts, and uninstaller
├── config/    # Configuration, credentials, and ClickHouse settings
├── runtime/   # Downloaded PostgreSQL and ClickHouse binaries
└── data/      # Database data, logs, certificates, and upgrade state
```

Database downloads are pinned and verified against SHA-256 hashes shipped with Tally;
reinstalling reuses complete cached runtimes. Database version changes require a new
Tally release; the installer does not fetch an untested “latest” database version.

After the installer finishes, the three ways to use Tally are:

```bash
https://localhost:2357    # the web console: create the first administrator here
tally tui                 # the terminal console (inside the install: tallyd tui)
tally login               # command line: shows a link, you approve it in the browser
```

`tally start`, `tally stop` and `tally restart` bring the installation back up or stop it
(see [Operating Tally](operations.md#start-stop-and-restart)). On Linux the service stops when you
log out unless you run `loginctl enable-linger` once. The terminal signs in separately from the
web console, so the first `tally login` needs one approval in the browser.

Choose another HTTPS port with `--port`, for example `bash install-tally.sh --port 9443`.
Reinstalling without this option keeps the saved port.

Open **https://localhost:2357** (or your selected port) and create the first administrator account. The local certificate is
self-signed. [Existing databases](https://godel-labs.ai/docs/tally/installation#existing-databases)
are supported too. To run everything in containers instead, see
[Run in containers](#run-in-containers). For native Rust/Next.js development with live reload, follow the
[development setup](https://godel-labs.ai/docs/tally/development).

## Run in containers

As an alternative to the binary installer, run Tally, PostgreSQL, and ClickHouse with Docker Compose.
The Tally image is published as `quay.io/godellabs-ai/godel-tally` for linux/amd64 and linux/arm64;
the application uses a slim Debian image with a static application binary, CA certificates, and the client tools needed for a UI-driven Gate upgrade. It includes Docker CLI/Compose and PostgreSQL clients, without a Docker or containerd server. Every setting lives in `.env` beside the Compose file, so create it first:

```bash
mkdir -p ~/godel-tally && cd ~/godel-tally
curl -fsSLO https://raw.githubusercontent.com/godellabs-ai/godel-tally/main/docker-compose.yml
(umask 077 && cat > .env <<EOF
TALLY_URL=https://localhost:2357
TALLY_PUBLISH_BIND=127.0.0.1:2357
TALLY_SECRET_KEY=$(openssl rand -hex 32)
TALLY_POSTGRES_PASSWORD=$(openssl rand -hex 32)
TALLY_CLICKHOUSE_PASSWORD=$(openssl rand -hex 32)
EOF
)
docker compose up -d --wait
```

The application container runs with a read-only root file system, no Docker socket, no added privileges and only the capabilities it needs to drop to an unprivileged user. Upgrading to Gödel Gate from the console needs the opt-in override described in [Gate upgrade deployment contract](gate-upgrade.md).

If Compose reports `unhealthy`, inspect both startup progress and the last probe errors:

```bash
docker compose logs --tail=100 tallyd
docker inspect "$(docker compose ps -aq tallyd)" --format '{{json .State.Health}}'
docker compose exec tallyd /usr/local/bin/tallyd healthcheck
```

The built-in probe connects to the internal listener without a proxy or public DNS lookup and verifies
the HTTPS certificate. Keep the `.env` and data volumes when retrying.

Tally creates a self-signed certificate on first start; put `tally.crt` and `tally.key` in the `tls`
folder beside the Compose file to use your own. On an Apple silicon Mac with macOS 26, the same `.env`
works with [Apple container](https://github.com/apple/container):

```bash
curl -fsSLO https://raw.githubusercontent.com/godellabs-ai/godel-tally/main/deploy/apple/tally-container.sh
bash tally-container.sh up
```

See the [container installation guide](https://godel-labs.ai/docs/tally/installation#containers) for
HTTPS, updates, and removal.

## Follow the setup progress

The installer shows seven numbered steps: check your computer, download Tally, verify the
download, prepare the application, prepare the databases, secure the browser connection, and
finish setup. Blue marks progress, green marks success, yellow marks notes, and red marks a
stopped installation. Each status also has a text label. Colors turn off when output is saved
to a file, or when you set `NO_COLOR=1`. Database downloads use the same status styling.
Detailed provisioning output is saved in a private setup log under your data directory;
the installer shows its path and includes recent output if a command fails.

Successful setup displays a Talloween banner inspired by our orange and purple terminal art.
Narrow terminals use a compact banner, and saved output stays concise. The final screen links
to the [getting started guide](https://godel-labs.ai/docs/tally/installation) and
[Discord community](https://discord.com/invite/HGXeCxJ532). These links are also available
on the sign-in page and in the console navigation.

Wait for **Tally is ready!**, then open the browser address shown. With `--no-start` or
`--no-service`, setup instead gives you a command to start Tally; it has not checked that the
browser console is ready. Private databases are prepared but stay stopped. Docker and
Apple-container provisioning may still start containers.

### If setup stops before Tally is ready

The installer reads Tally's startup log and explains the common causes in plain words.

- **"Data from a newer version."** An earlier, newer Tally on this computer wrote data that
  this version cannot read. Tally never changes data to an older version, so it refuses to
  start and changes nothing. Install a newer release to keep the data, or answer **y** when the
  installer offers to start fresh. To do it without the question, add `--fresh-start`:

  ```bash
  bash install-tally.sh --port 2357 --fresh-start
  ```

  Your previous data is moved, not deleted, to `~/.godel-tally/data.backup-<date>`. Your
  saved settings and the HTTPS certificate are kept.
- **"Another program is using a port."** Stop that program (the message shows the command that
  finds it), or choose another browser port with `--port`.

After a "newer data" stop, Tally records why and stays stopped instead of restarting every few
seconds. It tries again by itself once a newer Tally is installed.

If setup stops, read **Where**, **What happened**, and **What to do next** at the end of the
output. Correct the reported problem and rerun the same command. Keep the saved settings file
and data directory; reinstalling reuses them.

**No connectors ready yet?** Click **Add evaluation data** on an empty Overview. Follow GPT-4o, Claude Sonnet 4,
Gemini 2.5 Pro, Llama 3.3, and other real models through a realistic enterprise workspace spanning
all supported connector types, all four connector categories, and all eleven current event types — including managed agents, cloud and Kubernetes resources, network evidence, model
usage, and governance decisions.

**Settings → Evaluation workspace** lets an administrator add, restore, or remove these examples even
when real data is present. Removal previews the affected records and requires confirmation. Evaluation
records have their own identities; no credentials, scheduled polling, or network requests are created.

Then connect one real source, sync it, and follow a finding back to its evidence.
