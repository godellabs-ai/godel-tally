<div align="center">

<img src=".github/assets/ribbon.png" alt="Gödel Tally" width="420">

### Know which AI is in your organization. Know who is using it.

Open-source AI discovery, inventory, and governance, without storing prompts or responses.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-7051ff.svg)](LICENSE)
[![Documentation](https://img.shields.io/badge/Documentation-godel--labs.ai%2Fdocs%2Ftally-7051ff.svg)](https://godel-labs.ai/docs/tally)
[![Status: Alpha](https://img.shields.io/badge/Status-Alpha-f59e0b.svg)](CHANGELOG.md)
[![Built with Rust](https://img.shields.io/badge/Built_with-Rust-171717.svg)](Cargo.toml)
[![Discord](https://img.shields.io/badge/Discord-join-5865f2.svg)](https://discord.com/invite/HGXeCxJ532)

[Try it](#try-tally) · [Three ways in](#three-ways-in) · [Command line](#command-line) · [Connectors](#connect-the-sources-you-already-have) · [How it works](#how-it-works) · [Documentation](https://godel-labs.ai/docs/tally) · [Repo guides](docs/README.md) · [Contribute](CONTRIBUTING.md)

</div>

An engineer starts a local model server. A team deploys an AI workflow. Someone connects a new
assistant to company tools. Your approved vendor list sees none of it.

**Tally turns cloud, gateway, endpoint, and network metadata into an AI inventory you can investigate.**
Follow the relationships between people, devices, agents, MCP servers, providers, and models. See
what is sanctioned, what needs review, and which source supplied the evidence.

<div align="center">
<img src=".github/assets/tour.webp" alt="A 35-second tour of Tally: the web console, the terminal console and the command line, then connecting sources, the Overview map and the evidence behind an item" width="880">
</div>

<details>
<summary><b>Table of contents</b></summary>

- [Start with your own computer](#start-with-your-own-computer)
- [Three ways in](#three-ways-in)
- [Command line](#command-line)
- [Terminal console](#terminal-console)
- [What can you answer?](#what-can-you-answer)
- [Try Tally](#try-tally)
- [Connect the sources you already have](#connect-the-sources-you-already-have)
- [Metadata, with a purpose](#metadata-with-a-purpose)
- [How it works](#how-it-works)
- [Documentation](#documentation)
- [Status and contributing](#status-and-contributing)

</details>

## Start with your own computer

Tally scans your own computer **by default**, so there is something to see straight away.

- **`tally login`** scans this computer once after you sign in. It asks for your agreement the
  first time for each server (`Scan this computer for AI? [Y/n]`) and reads nothing before that. Skip it with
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

The Overview **Map** reads left to right: the AI estate, then its **surface**, then the
**location** where the AI was found, then each AI item. Every item sits under one of five surfaces:

| Surface | What it holds |
| --- | --- |
| **Coding agents** | Coding agents, AI editors and AI command-line tools such as Claude Code, Codex, Cursor and Gemini CLI, and their editor extensions |
| **MCP servers** | The MCP servers your agents and AI apps are set up to use, counted apart from the agents |
| **Models** | Local models and hosted model endpoints |
| **Browsers** | Browser AI and AI sites seen in browser history, proxy or DNS records |
| **Framework agents** | Managed and framework-built agents, agents on cloud workloads, and cloud AI such as Bedrock, Vertex and Azure AI |
| **AI apps** | Desktop, SaaS and OAuth AI applications |

A location reads `Device · name` for a computer, `Cloud · name` for a cloud or SaaS tenant and
`Network · address` for an address with no device behind it (a proxy or NAT can hide many
computers). Counts are exact; long branches link to the list.

- **The evidence.** Open any item to see what each source reported, which identities sources
  associate with it, and when. An owner, a user who consented, or a seat assignee is an
  association, not proof that the person used the AI. See [AI inventory](docs/ai-inventory.md).
- **The sources.** Every connector is read-only and keeps metadata, not prompts. See
  [Connect the sources you already have](#connect-the-sources-you-already-have).
- **The start page.** New installations open on **Start**: connect a discovery source, scan this
  computer, review the findings, and decide what is sanctioned. Tally marks each step done when
  what it asks for exists.

## Command line

A few commands cover everyday use. In a terminal they print readable tables and summaries; piped or
redirected, they print the API's JSON unchanged, with exit codes a script can trust. Inside the
installed binary, write `tallyd cli <command>` and `tallyd tui` in place of `tally`.

| Command | What it does |
| --- | --- |
| `tally login` · `logout` · `status` | Sign in through your browser (a link and a code, no password to type), sign out, check the server and your account |
| `tally scan` | Find AI on this computer. Asks before reading anything |
| `tally overview` | Your AI estate at a glance |
| `tally ai` | The AI found, by surface. `tally ai KEY` shows one item's evidence |
| `tally events` | The activity events Tally has kept |
| `tally connectors` | List connectors; `sync`, `history`, `pause`, `resume`, `configure`, `show`, `delete` |
| `tally decide` | Sanction a provider or model, or allow or deny an MCP server |
| `tally start` · `stop` · `restart` | Start or stop Tally on this computer. `start` waits until it is ready and shows where to open it |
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

`tally tui` is the web console in your terminal: Start, Overview, Connectors and AI Registry,
with the keyboard or the mouse. It follows your terminal's light or dark background, signs in (or
creates the first administrator) on its first screen, and connects sources from the Connectors
page. See the [terminal guide](docs/terminal.md).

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

Also inside:

- **Passive MCP discovery** adds a dedicated **AI Registry → MCP** tab, server decisions with tool
  overrides, and MCP nodes on the map. Existing proxy, EDR and Kubernetes evidence is matched
  against a dated 177-server catalog; Cloudflare MCP Portal, Kong and MCPX logs plus Docker
  configuration projections supply more metadata. See [MCP discovery](docs/mcp-discovery.md).
- **A standalone [AI inventory](docs/ai-inventory.md)** backed by the server: which AI is present or
  observed, where, on what evidence, and which identities sources associate with it.

## Try Tally

Install the latest release on **Linux or macOS, amd64 or arm64**: (Windows is not supported by this installer; use [containers](docs/installation.md#run-in-containers).)

```bash
curl -fsSL \
  https://raw.githubusercontent.com/godellabs-ai/godel-tally/main/install.sh \
  -o install-tally.sh && \
  bash install-tally.sh --port 2357
```

The script downloads the matching binary from [GitHub Releases](https://github.com/godellabs-ai/godel-tally/releases/latest),
verifies its checksum, downloads private PostgreSQL and ClickHouse runtimes, and starts Tally as a
user service (`systemd --user` on Linux, a LaunchAgent on macOS). The web console is embedded in the
binary; Docker, Node.js, and nginx are not required. It runs as your normal user and uses no
Homebrew, apt/yum, Python, or sudo.

Open **https://localhost:2357** (or your selected port) and create the first administrator
account. The local certificate is self-signed, so your browser will say the connection is not
private. That is expected: choose **Advanced**, then **Continue to localhost**.
Tally keeps running in the background, also when you close the terminal. Stop or start it any
time (your data is kept) with `tallyd cli stop` and `tallyd cli start`. On Linux, a service
stops when you log out unless you run `loginctl enable-linger` once. Then connect one real source, sync it, and follow a
finding back to its evidence. With no connectors ready yet, click **Add evaluation data** on an
empty Overview.

| Need | Where |
| --- | --- |
| Requirements, install paths, ports, existing databases, setup progress | [Installing Tally](docs/installation.md) |
| Run in containers with Docker Compose or Apple container | [Run in containers](docs/installation.md#run-in-containers) |
| Start, stop, logs, uninstall, recover administrator access, metrics | [Operating Tally](docs/operations.md) |
| Native Rust and Next.js development with live reload | [Development setup](https://godel-labs.ai/docs/tally/development) |

## Connect the sources you already have

<div align="center">
<img src=".github/assets/connectors.webp" alt="Tally reads from the tools you already run: cloud AI, gateways, MDM, identity, endpoint and DNS. Read-only. Metadata, never prompts." width="880">
</div>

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

See the [connector catalog](apps/web/lib/connector-catalog.ts), [sanitized fixtures](testdata/connectors),
the per-source guides in [docs/](docs/README.md#connectors-and-discovery), and the
[user guide](https://godel-labs.ai/docs/tally/inventory-and-findings). Evaluation coverage demonstrates the
data model; it does not certify a live integration with each vendor. How identities are attached to
findings is described in [Activity attribution](docs/activity-attribution.md).

## Metadata, with a purpose

Tally normalizes supported source metadata and discards raw source payloads, prompts, responses,
documents, and unrelated non-AI logs. Retained attribution can include hostnames, IP addresses,
user emails or source IDs, workload names, and bounded client identifiers. **Metadata is still
sensitive data**: deploy and grant access accordingly.

- AI logs expire after **90 days by default**; durable inventory survives log expiration.
- Connector credentials are encrypted at rest with the installation's `TALLY_SECRET_KEY`.
- Standalone access requires sign-in. The first account is an administrator; subsequent users need an invitation. Tally always keeps at least one enabled administrator.
- The audit log records the signed-in user for account changes, sign-ins, connector, registry and data operations.
- Administrators can preview and delete selected data categories or all operational data.

Password rules, sign-in throttling and the full list are in [Data, privacy and access](docs/data-and-privacy.md).
See also the [security policy](SECURITY.md).

## How it works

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
[container deployment](docs/installation.md#run-in-containers); `make push-image` publishes it for linux/amd64 and linux/arm64.

**Tally and Gödel Gate.** Tally is the inventory and governance product. A sanction decision records
organizational approval; it does not, by itself, block a request at a provider, gateway, or endpoint.
Gödel Gate adds enforcement capabilities and embeds Tally's discovery components. The Tally
deletion screen uses the same target → preview → confirmation flow in both products. The
[upgrade guide](https://godel-labs.ai/docs/tally/upgrade-to-gate) explains the cutover and migration
boundaries, and the [Gate upgrade deployment contract](docs/gate-upgrade.md) covers Compose
installations. Gate requires Docker.

## Documentation

| Explore | Link |
| --- | --- |
| Everything in this repository | [Documentation index](docs/README.md) |
| Operate Tally | [Installing](docs/installation.md) · [Operating](docs/operations.md) · [SCIM](docs/scim.md) · [FAQ](FAQ.md) |
| Understand the internals | [Architecture](https://godel-labs.ai/docs/tally/architecture) · [Activity attribution](docs/activity-attribution.md) · [Data and privacy](docs/data-and-privacy.md) |
| Build integrations | [OpenAPI](specs/openapi.json) · [JSON schemas](specs) · [Connector fixtures](testdata/connectors) |
| Follow changes | [Changelog](CHANGELOG.md) |
| Join the community | [Discord](https://discord.com/invite/HGXeCxJ532) |

## Status and contributing

**Alpha.** APIs, schemas, and operational behavior may change before 1.0. Live vendor behavior and
coverage need validation in your environment. We welcome reproducible connector gaps, sanitized
fixtures, privacy improvements, and feedback on the review workflow.

```bash
make check       # Build UI, format-check, lint, test, and verify generated contracts
```

Start with [CONTRIBUTING.md](CONTRIBUTING.md). To propose connector support, include the source,
the metadata it exposes, and a sanitized example. Please keep credentials and customer data out of
issues. Report security vulnerabilities through [SECURITY.md](SECURITY.md).

Licensed under [Apache 2.0](LICENSE).
