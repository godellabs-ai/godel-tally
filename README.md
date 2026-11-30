<div align="center">

<img src=".github/assets/header.webp" alt="Gödel Tally" width="100%">

### Know which AI is in your organization. Know who is using it.

Open-source AI discovery, inventory, and governance, without storing prompts or responses.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-7051ff.svg)](LICENSE)
[![Status: Alpha](https://img.shields.io/badge/Status-Alpha-f59e0b.svg)](CHANGELOG.md)
[![Built with Rust](https://img.shields.io/badge/Built_with-Rust-171717.svg)](Cargo.toml)
[![Discord](https://img.shields.io/badge/Discord-join-5865f2.svg)](https://discord.com/invite/HGXeCxJ532)

[Try it](#try-tally) · [Three ways in](#three-ways-in) · [Command line](#command-line) · [Connectors](#connect-the-sources-you-already-have) · [How it works](#how-it-works) · [Docs](https://godel-labs.ai/docs/tally) · [Contribute](CONTRIBUTING.md)

</div>

An engineer starts a local model server. A team deploys an AI workflow. Someone connects a new
assistant to company tools. Your approved vendor list sees none of it.

**Tally turns cloud, gateway, endpoint, and network metadata into an AI inventory you can investigate.**
Follow the relationships between people, devices, agents, MCP servers, providers, and models. See
what is sanctioned, what needs review, and which source supplied the evidence.

<div align="center">
<img src=".github/assets/works-with.png" alt="Works with OpenAI, Anthropic, Gemini, Microsoft, AWS, Azure, Google Cloud, Cloudflare, Okta, Entra, Intune, Jamf, Kong, Docker, Kubernetes, Palo Alto Networks, Zscaler, GitHub Copilot, Ollama, LiteLLM, LangGraph and n8n" width="92%">
<br><sub>Some of the sources and AI that Tally reads. Product names and logos belong to their owners. <a href="https://godel-labs.ai/docs/tally/connectors">See every connector</a>.</sub>
</div>

## Start with your own computer

Tally scans your own computer **by default**, so there is something to see straight away.

- **`tally login`** scans this computer once after you sign in. It asks for your agreement the
  first time (`Scan this computer for AI? [Y/n]`) and reads nothing before that. Skip it with
  `tally login --no-scan`, or set `TALLY_NO_AUTO_SCAN=1`.
- **`tally tui`** does the same when it starts with a saved session and this computer has not been
  scanned.
- **The web console** scans the computer the Tally server runs on when an administrator opens an
  empty Overview (native installations).

```bash
tally scan              # scan again, then keep watching
tally scan --install    # keep this computer up to date in the background
```

Tally finds AI used in the browser, AI apps and extensions, running agents, local models and MCP
servers. Browser history is reduced on the computer to AI products and days. See
[what is read, sent and stored](docs/local-host-privacy.md). It never runs without a terminal, and
if there is still no data, the web console, `tally overview`, `tally ai` and the terminal console
say so and point to the scan.

## Three ways in

The web console, the command line and the terminal console use the same inventory, evidence,
connector and governance APIs, so what you see in one is what the others show.

| | Web console | Command line | Terminal console |
| --- | --- | --- | --- |
| **Open it** | `https://localhost:2357` | `tally` | `tally tui` |
| **Best for** | Exploring the map, investigating evidence, connecting sources | Quick answers, scripts and automation | Working over SSH, keyboard first |
| **Output** | Map, list, events and drawers | Readable tables; JSON when piped | The web console, drawn in your terminal |

### 1. The map

<img src=".github/assets/posters/poster-map.webp" alt="The Overview map: the AI estate, its surfaces, the locations and the AI found there" width="100%">

The Overview **Map** reads left to right: the AI estate, then its **surface**, then the
**location** where the AI was found, then each AI item. Every item sits under one of five surfaces:

| Surface | What it holds |
| --- | --- |
| **Coding agents** | Local coding agents such as Claude Code, Codex and Cursor, and the MCP servers they use |
| **Models** | Local models and hosted model endpoints |
| **Browsers** | Browser AI and AI sites seen in browser history, proxy or DNS records |
| **Framework agents** | Managed and framework-built agents, agents on cloud workloads, and cloud AI such as Bedrock, Vertex and Azure AI |
| **AI apps** | Desktop, SaaS and OAuth AI applications |

A location reads `Device · name` for a computer, `Cloud · name` for a cloud or SaaS tenant and
`Network · address` for an address with no device behind it (a proxy or NAT can hide many
computers). Counts are exact; long branches link to the list.

### 2. The evidence

<img src=".github/assets/posters/poster-investigate.webp" alt="An AI item's details: what each source reported, the associated identities and the timeline" width="100%">

Open any item to see what each source reported, which identities sources associate with it, and
when. An installed application, a configured agent, a network connection, and an inference request
are different evidence, and Tally keeps them apart. An owner, a user who consented, or a seat
assignee is an association, not proof that the person used the AI. See
[AI inventory](docs/ai-inventory.md).

### 3. The sources

<img src=".github/assets/posters/poster-connect.webp" alt="The Connectors page: category tabs and connector cards" width="100%">

[Connect the sources you already have](#connect-the-sources-you-already-have): cloud AI platforms,
gateways, endpoint security, identity, SaaS, MDM, DNS and network security. Every connector is
read-only and keeps metadata, not prompts.

### 4. The start page

<img src=".github/assets/posters/poster-startpage.webp" alt="The Start page: setup progress and four getting-started steps" width="100%">

New installations open on **Start**: connect a discovery source, scan this computer, review the
findings, and decide what is sanctioned. Tally marks each step done when what it asks for exists,
so the page always shows where you are.

## Command line

<img src=".github/assets/posters/poster-cli.webp" alt="A terminal running tally ai, tally overview and tally status" width="100%">

Ten commands cover everyday use. In a terminal they print readable tables and summaries; piped or
redirected, they print the API's JSON unchanged, with exit codes a script can trust. Inside the
installed binary, write `tallyd cli <command>` and `tallyd tui` in place of `tally`.

| Command | What it does |
| --- | --- |
| `tally login` · `logout` · `status` | Sign in (guided), sign out, check the server and your account |
| `tally scan` | Find AI on this computer. Asks before reading anything |
| `tally overview` | Your AI estate at a glance |
| `tally ai` | The AI found, by surface. `tally ai KEY` shows one item's evidence |
| `tally events` | The activity events Tally has kept |
| `tally connectors` | List connectors; `sync`, `history`, `pause`, `resume`, `configure`, `show`, `delete` |
| `tally decide` | Sanction a provider or model, or allow or deny an MCP server |
| `tally tui` | The interactive terminal console |

```bash
tally login --url https://localhost:2357 --email you@example.com
tally scan
tally ai --surface coding,models --review unsanctioned
tally connectors sync "Corporate proxy" --wait
tally decide mcp github deny --tool create_issue
```

Every earlier command name still works in scripts. See the [command line guide](docs/terminal.md#command-line).

## Terminal console

<img src=".github/assets/posters/poster-tui.webp" alt="The terminal console: the Overview inventory filtered to Coding agents, with the estate summary" width="100%">

`tally tui` is the web console in your terminal: Start, Overview, Connectors and AI Registry,
with the keyboard or the mouse. It follows your terminal's light or dark background, signs in (or
creates the first administrator) on its first screen, and connects sources from the Connectors
page. See the [terminal guide](docs/terminal.md).

## More inside

- **Passive MCP discovery** adds a dedicated **AI Registry → MCP** tab, server decisions with tool
  overrides, and MCP nodes on the map. Existing proxy, EDR and Kubernetes evidence is matched
  against a dated 177-server catalog; Cloudflare MCP Portal, Kong and MCPX logs plus Docker
  configuration projections supply more metadata. See [MCP discovery](docs/mcp-discovery.md).
- **A standalone [AI inventory](docs/ai-inventory.md)** backed by the server: which AI is present or
  observed, where, on what evidence, and which identities sources associate with it.

## What can you answer?

| Question | What Tally gives you |
| --- | --- |
| **What AI do we have?** | An inventory of observed providers, models, agents, MCP servers, cloud resources, and self-hosted runtimes. |
| **Who is using it?** | Source-reported people, endpoints, destinations, workloads, and bounded client/framework hints, where available. |
| **What needs a decision?** | Sanctioned, Unsanctioned, and Authorization Queue views, with provider and model decisions. |
| **Why do we believe this?** | Evidence type, originating connectors, timestamps, attribution confidence, and linked metadata. |
| **What changed?** | Connector run history, retained AI activity, and an audit trail of administrative operations. |

An installed application, a configured agent, a network connection, and an inference request are
different evidence. Tally preserves that distinction. Coverage depends on the sources you connect
and the permissions they have; an inventory is not proof that every AI system has been found.

## Try Tally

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

Choose another HTTPS port with `--port`, for example `bash install-tally.sh --port 9443`.
Reinstalling without this option keeps the saved port.

Open **https://localhost:2357** (or your selected port) and create the first administrator account. The local certificate is
self-signed. [Existing databases](https://godel-labs.ai/docs/tally/installation#existing-databases)
are supported too. To run everything in containers instead, see
[Run in containers](#run-in-containers). For native Rust/Next.js development with live reload, follow the
[development setup](https://godel-labs.ai/docs/tally/development).

### Run in containers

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

The application container runs with a read-only root file system, no Docker socket, no added privileges and only the capabilities it needs to drop to an unprivileged user. Upgrading to Gödel Gate from the console needs the opt-in override described under [Gate upgrade deployment contract](#gate-upgrade-deployment-contract).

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

### Follow the setup progress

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

### Start, stop, and restart

After installation, Tally runs as your user. On **Linux**:

```bash
systemctl --user start tally-server
systemctl --user stop tally-server
systemctl --user restart tally-server
systemctl --user status tally-server
```

On **macOS**:

```bash
# Stop
launchctl bootout "gui/$(id -u)/ai.godel.tally.server"
# Start again after stopping
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/ai.godel.tally.server.plist"
# Restart: run the Stop command, then the Start command above
```

These commands start and stop **Tally and its private databases together**. Tally waits
for authenticated database readiness before starting its application. If a private database
exits or fails repeated health checks, the supervisor stops the application and remaining
database; the user service manager restarts the stack. A manual stop keeps it stopped.
Container and existing database lifecycles stay separate.

Private PostgreSQL uses local port `5433` and ClickHouse uses `8124` by default.
If another service already uses either port, Tally reports the database and port
and refuses startup before starting either database. It leaves that service alone
and does not automatically select another port.

Tally also listens on loopback `127.0.0.1:8789` for the console's upgrade service (the
console reaches it through the application, so it is never exposed). Change it with
`TALLY_UPGRADE_BIND` (a loopback `host:port`) when another program or a second Tally on
the same computer uses that port; startup names this port and variable if it cannot bind.

With `--no-service`, run `bash ~/.godel-tally/app/tally.sh` and stop with Ctrl+C.
Private database logs are `~/.godel-tally/data/postgres.log` and `clickhouse.log`.
See [service management](https://godel-labs.ai/docs/tally/operations) for details.

### Application logs

Tally's application log levels use red for **ERROR**, yellow for **WARN**, green for **INFO**,
blue for **DEBUG**, and purple for **TRACE**. Level names remain visible without colour.
`TALLY_LOG` controls which levels are emitted.

Docker Compose and Apple container installations default to coloured, human-readable logs,
including when the container has no terminal. Follow Docker logs with:

```bash
docker compose logs -f --tail=100 tallyd
```

Set `TALLY_LOG_COLOR=never` in the deployment `.env` for plain text, or `TALLY_LOG_FORMAT=json`
for structured log collectors. JSON output never includes colour formatting. After changing
`.env`, run `docker compose up -d tallyd` to recreate the application with the new settings.
These defaults apply to an image built with this change; editing `.env` does not update an
older binary or image.

Native binaries default to `TALLY_LOG_COLOR=auto`: colours appear when stdout is a terminal,
and turn off for files, pipes, and `TERM=dumb`. `always` enables colours even without a terminal;
`never` disables them. A nonempty `NO_COLOR` disables colours in all modes, including containers
(set it in the deployment `.env` so it reaches the application).

For a native Linux user service, set these values in `~/.godel-tally/config/tally.env`
(or your installation's configuration directory):

```dotenv
TALLY_LOG_FORMAT=pretty
TALLY_LOG_COLOR=always
```

Then restart the service and follow new entries:

```bash
systemctl --user restart tally-server
journalctl --user -u tally-server -f -o cat --no-pager
```

The journal retains the application's colour codes. Use `-o cat` to display those codes;
the usual `journalctl` short view and `systemctl status` may strip them. See the
[journalctl output modes](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html#-o)
for details. Existing entries keep their original formatting. On macOS, the same `always`
setting works when following `~/.godel-tally/data/server.log` with `tail -f` after restarting Tally.

### Uninstall

```bash
curl -fsSL \
  https://raw.githubusercontent.com/godellabs-ai/godel-tally/main/uninstall.sh \
  -o uninstall-tally.sh && \
  bash uninstall-tally.sh
```

The uninstaller removes Tally's application files and user services, and stops its private database
services and owned database containers. It **keeps configuration, credentials, database data, container
volumes, downloaded database runtimes, and legacy PostgreSQL/ClickHouse packages** so you can reinstall without losing data. Existing database
servers are untouched. Run `bash uninstall-tally.sh --dry-run` to preview, or set `TALLY_CONFIG_DIR` for
a custom installation. New installations also include `~/.godel-tally/app/uninstall.sh`.

To also remove managed PostgreSQL and ClickHouse **and permanently delete their data**:

```bash
bash uninstall-tally.sh --remove-databases --dry-run
bash uninstall-tally.sh --remove-databases
```

This removes private database data and downloaded runtimes, owned containers, and legacy packages/volumes recorded as created by
the installer. Pre-existing packages, existing database servers, and unrecorded volumes are kept.
Older installs without ownership records retain their packages. Configuration, certificates, logs,
and backups outside the database directories remain. Back up before using this option; Linux package
removal for legacy package-based installations may use sudo. Private downloads never need sudo. See [uninstall details](https://godel-labs.ai/docs/tally/operations#remove-databases).

## Connect the sources you already have

| Category | Sources |
| --- | --- |
| **AI agents & workflows** | Gemini AI Studio, Claude, OpenAI, ServiceNow, n8n, Microsoft Copilot Studio, LangSmith / LangGraph, Dify |
| **Cloud AI platforms** | AWS Bedrock / SageMaker and AgentCore, Azure OpenAI / Foundry, Google Vertex AI and Vertex Agent Engine |
| **AI gateways & proxies** | Cloudflare AI Gateway, LiteLLM |
| **MCP servers & gateways** | Cloudflare MCP Portal, Kong, MCPX, Docker MCP |
| **Device management (MDM)** | Microsoft Intune, Jamf, Addigy, Iru |
| **Identity & OAuth** | Microsoft Entra, Okta, Google Workspace |
| **SaaS apps & licenses** | GitHub Apps and Copilot seats, Microsoft Teams apps, SaaS inventory imports, Cloudflare CASB integrations |
| **Endpoint security** | Microsoft Defender API and event stream, CrowdStrike Falcon, Rapid7 InsightIDR DNS and process activity |
| **DNS & network security** | Corporate DNS and proxy logs, Route 53 Resolver, NextDNS, Cloudflare Zero Trust, Netskope, Zscaler, Palo Alto Networks, Cato Networks |
| **Infrastructure discovery** | AWS, Azure and Google Cloud network flows, Kubernetes workloads |

Different sources expose different evidence. A managed-agent inventory shows configuration; DNS
and flow logs show network activity; supported request signatures can identify AI usage. Network
telemetry alone cannot identify a local agent or a stdio MCP server. Client hints are not proof of
a particular running agent.

The [connector catalog](apps/web/lib/connector-catalog.ts), [sanitized fixtures](testdata/connectors),
the [continuous security telemetry guide](docs/security-telemetry.md),
[Teams inventory](docs/teams-inventory.md), [GitHub inventory](docs/github-inventory.md),
[AWS AgentCore runtime inventory](docs/agentcore-inventory.md),
[Google Vertex Agent Engine inventory](docs/vertex-agent-inventory.md),
and [user guide](https://godel-labs.ai/docs/tally/inventory-and-findings) describe the implementations. Evaluation coverage demonstrates the
data model; it does not certify a live integration with each vendor.

## Metadata, with a purpose

Tally normalizes supported source metadata and discards raw source payloads, prompts, responses,
documents, and unrelated non-AI logs. Retained attribution can include hostnames, IP addresses,
user emails or source IDs, workload names, and bounded client identifiers. **Metadata is still
sensitive data**: deploy and grant access accordingly.

- AI logs expire after **90 days by default**; durable inventory survives log expiration.
- Connector credentials are encrypted at rest with the installation's `TALLY_SECRET_KEY`.
- Standalone access requires sign-in. The first account is an administrator; subsequent users need an invitation, which grants the Member or Administrator role. Tally always keeps at least one enabled administrator.
- Passwords are 12 to 1,024 characters (at most 4,096 UTF-8 bytes) and may not be whitespace-only, common, use fewer than four distinct characters, or contain the account's email address. Sessions last 12 hours from sign-in. Invitations last 7 days and reset links one hour.
- Credential endpoints share a per-IP token bucket: a burst of 20 requests, replenished at 20 requests per minute. Five failures for one email pause that address/email pair; 30 failures across emails pause the address. Failure windows last 15 minutes from the first failure. An account locks for 15 minutes after 50 consecutive failures across addresses; attempts during that lock do not extend it or revoke existing sessions.
- Limits use the connection's peer IP, not forwarded headers. Users behind a reverse proxy or shared NAT share its budget and address-wide pause; the Next.js development proxy also shares one address. Direct HTTPS access preserves distinct addresses where the network permits. In-memory IP limits reset on restart; account locks persist in PostgreSQL.
- Throttling retains at most 50,000 address and address/email entries. At capacity, new addresses receive HTTP 429 until space is reclaimed. If a failed sign-in cannot allocate an email entry, that address is paused for 15 minutes. Existing pauses are preserved; expired entries are reclaimed at most once per minute.
- The audit log records the signed-in user for account changes, sign-ins, connector, registry and data operations, including deletion of the audit log itself.
- Administrators can preview and delete selected data categories or all operational data. Accounts, installation identity, and the built-in catalog are preserved.

Read the [privacy and storage model](https://godel-labs.ai/docs/tally/privacy-and-data) and [security policy](SECURITY.md).

### Recover administrator access

The eye button on sign-in, registration, and password-reset fields shows or hides what you
have typed. Passwords start hidden; the button does not retrieve a saved account password.

A sole administrator can use **Forgot password?** on the sign-in page. With email delivery
configured, Tally sends a single-use link to the account’s email address. The link expires
after one hour. Resetting the password clears the account’s lockout and revokes its existing
sessions; accounts, connectors, and collected data remain intact.

If email was never configured, the server operator can enable it without signing in:

1. Add `EMAIL_ENABLED=true`, `EMAIL_PROVIDER`, `EMAIL_FROM`, and the chosen provider’s settings
   to the installation’s configuration. The native installer uses
   `~/.godel-tally/config/tally.env` by default; Docker Compose uses its `.env` file.
   See [.env.example](.env.example) for SMTP and provider settings. Keep `TALLY_URL` set to
   the console address reachable by the administrator.
2. Restart the native Tally service, or recreate the Compose application service with
   `docker compose up -d tallyd`, then use **Forgot password?** with the existing account email.

Settings saved through **Settings → Email delivery** take precedence over environment
variables, including an explicit disable. If saved settings are disabled or broken and all
administrators are locked out, the server/database operator must repair that configuration
before email recovery will work. There is currently no dedicated local password-recovery
command. A database reset is not required for this recovery path. If the account email is
also forgotten, the database operator can look up the enabled administrator in
`tally_auth_users`; the reset still goes to that account’s mailbox.

## How it works

```mermaid
flowchart LR
    Sources["Cloud · Gateways · Endpoint & network telemetry · This computer"] --> Normalize[Normalize metadata]
    Normalize --> Evidence[AI observations & evidence]
    Registry[Provider & model registry] --> Evidence
    Evidence --> Inventory[Inventory & relationships]
    Evidence --> Findings[Findings & governance review]
    Inventory --> Surfaces["Five surfaces: coding agents · models · browsers · framework agents · AI apps"]
    Surfaces --> Web[Web console]
    Surfaces --> CLI[tally CLI]
    Surfaces --> TUI[Terminal UI]
    Findings --> Web
    Findings --> CLI
    Findings --> TUI
```

The primary production package is **one Rust executable, `tallyd`**, with its web console embedded.
It runs the API, authentication, connector worker, registry, and upgrade runtime. PostgreSQL stores
control and governance data; ClickHouse stores AI telemetry and inventory. Production does not need
Node.js or nginx.

```bash
make build       # Build tallyd with the production UI embedded
make run         # Run locally; Docker databases by default
```

Release binaries are available for Linux and macOS on amd64 and arm64. The installer supports private downloaded (`native`),
Docker, Apple-container, or existing databases, independently for PostgreSQL and ClickHouse. The same
executable is published as the `quay.io/godellabs-ai/godel-tally` image for the
[container deployment](#run-in-containers); `make push-image` publishes it for linux/amd64 and linux/arm64.
See [installation and operations](https://godel-labs.ai/docs/tally/installation) for deployment details.

### Tally and Gödel Gate

Tally is the inventory and governance product. A sanction decision records organizational approval;
it does not, by itself, block a request at a provider, gateway, or endpoint.

Gödel Gate adds enforcement capabilities and embeds Tally's discovery components. The Tally
deletion screen uses the same target → preview → confirmation flow in both products. The
[upgrade guide](https://godel-labs.ai/docs/tally/upgrade-to-gate) explains the cutover and migration boundaries. Gate requires Docker.

## Activity attribution and local identity inventory

The finding drawer keeps each event's user, device, process, agent signature, client hint and model together, with source receipts and per-field provenance. Missing fields stay unavailable. Independent finding summaries are never combined into invented request chains. Later source revisions can fill missing context; conflicting values remain reviewable.

**Connector identity correlation** records minimal identity facts before AI admission, including non-AI endpoint evidence. Inventory does not require MDM and does not add AI usage. It preserves typed user roles, scoped device identifiers, IPv4/IPv6 address roles, source report times, snapshot times and history. Native IDs are scoped to installation, connector and tenant. Explicit matching Entra tenant/device IDs can reconcile Defender and Intune. Hostnames, serials, public IPs and differently hashed source IDs never cause automatic merges. IP-only candidates remain ambiguous, even if the local inventory contains one matching device. Process enrichment requires the same scoped endpoint and native process ID, or PID with exact start time; an owner is never promoted to request actor.

For **Microsoft Defender on macOS**, successful Graph authentication alone does not establish
endpoint readiness. Approve the Endpoint Security and Network extensions and Full Disk Access,
then verify `mdatp health` reports healthy. Enable Network Protection in audit or block mode to
collect destination-domain telemetry; see [Microsoft's deployment guidance](https://learn.microsoft.com/en-us/defender-endpoint/network-protection-macos).
Network connections can establish the contacted AI service and source process, but not the model
used. Unspecified addresses and unavailable native process IDs are omitted from attribution;
PID plus creation time identifies the process when a native ID is unavailable.

Defender history is read in windows of up to one day, with five minutes reserved for source
settling. Windows exceeding the configured row limit are bisected and retried before the cursor
advances. The connector shows the history boundary even when a window contains no events.
The connector job's `backfill/preview` and `backfill` APIs support a 60–604800 second replay,
preserving existing evidence. Replaying source records can restore executable names discarded
by an older parser; the migration alone cannot reconstruct fields that were never retained.

Source facts remain intact. Historical re-enrichment uses durable, bounded generations and does not increment usage. Disabled or removed sources stop contributing derived context. Existing aggregate findings retain their labels; their original event associations cannot be reconstructed retroactively.

Read-only MDM sources are available in the connector catalog:

| Source | Collection and permissions | Boundary |
| --- | --- | --- |
| Iru | Tenant Kandji US/EU API, device list and detail read; assigned-user metadata | Device-family fields vary; no device secrets or management actions |
| Addigy | API v2 organization device search, `x-api-key`, selected facts, complete pagination | Read-only POST search; local/current and IdP-associated account facts are distinct from request actors |
| Intune | Microsoft Graph v1.0 managedDevices, application `DeviceManagementManagedDevices.Read.All`, licensed tenant | Associated user is not assumed primary/active; no beta hardware/current-IP dependency |
| Jamf | Regional Jamf Platform `/pro/v4/computers-inventory`, `X-Tenant-Id`, `devices:read` | v4 computer inventory only; Classic/on-prem endpoints are not enabled |

All four sources use sealed credentials, scheduled full snapshots, bounded retries and strict projections. Failed/partial snapshots do not retire missing devices. A successful empty snapshot retires only that source's presence. Source device check-in is distinct from collection time; absent check-in stays unknown. Credential rotation uses the existing connector edit flow. LiteLLM can persist explicit device/hostname fields under `metadata.spend_logs_metadata`; a request body/header field that the gateway does not log remains unavailable in Tally.

[Connector capabilities](specs/connector-capabilities.json) maps every catalog entry, transport and additional import surface to implementation paths and evidence boundaries. `GET /api/v1/tally/connectors/capabilities` adds observed field coverage for this installation. Static and fixture coverage does not certify a live vendor deployment.

Identity history defaults to 365 days (`TALLY_IDENTITY_HISTORY_RETENTION_DAYS`); the latest durable source fact is retained. Activity/process history defaults to 90 days (`TALLY_AI_LOG_RETENTION_DAYS`). Inventory deletion removes source facts, aliases, relationships, corrections and derived context; AI-log deletion removes event associations, revisions and process history while retaining the durable inventory. Retention never deletes source data in a vendor system.

## Gate upgrade deployment contract

The default Compose stack does **not** mount the Docker socket: the application container has no control over the host. The in-console upgrade is opt-in through `docker-compose.gate-upgrade.yml`, which adds an accessible **local Docker Engine socket** and a writable host deployment root mounted at the **same absolute path** inside Tally. Download that file beside `docker-compose.yml`, set the two variables below, and start the stack with both files: `docker compose -f docker-compose.yml -f docker-compose.gate-upgrade.yml up -d`. Remove the override again after the upgrade. The UI launches a fixed-purpose same-image helper that shares source mounts, retains receipts in `/data/upgrade`, uses the source network and survives retiring Tally. Staging certificates and installer files live under the host deployment root so the host Docker daemon can mount them. PostgreSQL credentials and health checks use the appropriate container/network addresses.

Set these in `.env` before starting with the override:

```dotenv
TALLY_DEPLOYMENT_ROOT=/absolute/host/path/tally-deploy
TALLY_DOCKER_SOCKET=/var/run/docker.sock
```

Create that dedicated deployment directory and grant the configured Tally UID (65532 in the published image) write access using ownership or an ACL. Do not change ownership of unrelated directories. Docker Desktop, Colima and rootless engines may use a different socket path; set `TALLY_DOCKER_SOCKET` to the actual local socket. Tally preserves its numeric socket group when dropping privileges. Socket access grants administrative authority over that engine; no world-writable socket, privileged container or host networking is needed. External TCP Docker endpoints are not enabled by this path.

For an existing Compose installation, keep its project name, `.env`, named volumes and certificates; update the Compose file/image and recreate only the application service. Do not use `down -v`. A sibling Gate directory must be beneath the mounted deployment root. Preflight rejects missing tools, inaccessible engines, unwritable/mismatched mounts and unsupported runtimes before copying data.

Tally-to-Gate upgrades continue regardless of whether the source database version is newer, older, equal, or unknown. Gate initializes its own schema before data is copied; source schema definitions and migration ledgers are never imported. The data restore continues past incompatible tables, columns, constraints, or rows. A failed PostgreSQL COPY can skip an entire table, and conflicts with Gate's initial registry entries can leave Gate's defaults in place. Missing data, incomplete account imports, and changed registry decisions produce warnings and do not block preparation or cutover. Review the transferred data and accounts in Gate before approving the switch. Gate's installer, registration, credential re-encryption, and final TLS/API/worker health checks must still succeed. Source PostgreSQL/ClickHouse storage and the full source backup are retained; the existing ClickHouse history migration boundary is unchanged. Restore details are saved in `gate-upgrade/data-import.log`.

[Runtime capabilities](specs/runtime-capabilities.json) records the standalone-containerd feasibility result and remaining platform tests. Standalone containerd/nerdctl is unsupported because Gate still relies on Docker-specific installer, Compose, network, health and filesystem contracts. Fully Apple-containerized Tally is also unsupported; native macOS with Apple-managed source databases remains a separate supported source mode. Docker Desktop, arm64 and rootless production cutovers require the live platform matrix before release certification.

If a helper is interrupted, inspect `/data/upgrade/gate-upgrade` and the recorded attempt log, source backup and maintenance markers. Restarting Tally does not resume retired writers. Use the UI's safe retry/cancel/reset paths only when their recorded state permits them; otherwise restore the retained source following the upgrade recovery procedure. Never manually start source writers alongside Gate writers.

## Status and contributing

**Alpha.** APIs, schemas, and operational behavior may change before 1.0. Live vendor behavior and
coverage need validation in your environment. We welcome reproducible connector gaps, sanitized
fixtures, privacy improvements, and feedback on the review workflow.

```bash
make check       # Build UI, format-check, lint, test, and verify generated contracts
```

Check occupied PostgreSQL and ClickHouse ports against a built binary without starting databases:

```bash
python3 scripts/test-supervisor-ports.py --binary /path/to/tallyd
```

Start with [CONTRIBUTING.md](CONTRIBUTING.md). To propose connector support, include the source,
the metadata it exposes, and a sanitized example. Please keep credentials and customer data out of
issues. Report security vulnerabilities through [SECURITY.md](SECURITY.md).

| Explore | Link |
| --- | --- |
| Operate Tally | [User guide](https://godel-labs.ai/docs/tally/inventory-and-findings) · [Installation](https://godel-labs.ai/docs/tally/installation) · [FAQ](FAQ.md) |
| Understand the internals | [Architecture](https://godel-labs.ai/docs/tally/architecture) · [AI estate](https://godel-labs.ai/docs/tally/inventory-and-findings) · [Data model](https://godel-labs.ai/docs/tally/privacy-and-data) |
| Build integrations | [OpenAPI](specs/openapi.json) · [JSON schemas](specs) · [Connector fixtures](testdata/connectors) |
| Follow changes | [Changelog](CHANGELOG.md) |
| Join the community | [Discord](https://discord.com/invite/HGXeCxJ532) |

Licensed under [Apache 2.0](LICENSE).

### Operational metrics

`GET /api/v1/tally/metrics` returns OpenMetrics text with three gauges: process start time, uptime and build information. It requires a signed-in console session (a session cookie), so Prometheus cannot scrape it with a token today, and it reports no request, error or queue counters. Use `GET /api/v1/tally/health/ready` for liveness checks. Token-based scraping and richer metrics are not available yet.

### SCIM directory provisioning

Administrators can configure SCIM in **Settings → Directory provisioning (SCIM)** to enrich observed users with current departments and groups. Provisioning is independent of SSO and does not grant console access. See [SCIM setup and supported operations](docs/scim.md).
