# Local-host scanning: what Tally reads, sends and stores

Status: design contract (Phase 0). The scanner is not shipped yet. The upload contract is
fixed in code: `crates/tally-core/src/local_host.rs`, published as
[`specs/local-host-snapshot.schema.json`](../specs/local-host-snapshot.schema.json).
The phased plan is in [local-host-discovery-plan.md](local-host-discovery-plan.md).

macOS and Linux come first; Windows follows later and is already covered by this contract.

The local-host scanner finds AI on the computer it runs on: AI products used in the
browser, installed AI apps and extensions, AI processes, local model servers and model
files, and MCP configuration. It is built so a security team can verify each claim below
from the code, the schema and the tests.

## Principles

1. **Browser history never leaves the computer.** The scanner matches history against
   Tally's AI product registry on the device and keeps only a per-product summary.
2. **No per-visit record exists anywhere.** Not on the wire, not in PostgreSQL, not in
   ClickHouse.
3. **Consent first.** Nothing is read until the person answers a one-time prompt.
4. **Push only, to your own server.** The scanner sends to the Tally server it was
   configured with. It never answers requests, so a server cannot pull data from it. There
   is no telemetry to Gödel Labs or any third party.
5. **Least privilege.** It runs as the signed-in user without administrator rights and
   reads only that user's own files.

## What the scanner reads

| Collector | Reads | Never reads |
| --- | --- | --- |
| Browser history | Chromium `History`, Firefox `places.sqlite`, Safari `History.db` for the current user | Cookies, saved passwords (`Login Data`), autofill (`Web Data`), sessions, local storage, cache, bookmarks, page titles |
| Installed apps | Application folders, Windows uninstall registry keys, package manager metadata | App data or documents |
| Extensions | Extension manifests for VS Code and its forks, JetBrains and browsers | Extension storage or settings |
| Processes | Executable names, matched against process signatures | Command lines are classified in memory and never retained |
| Model servers | Loopback addresses only (`127.0.0.1`, `::1`), registry fingerprint requests that list models | Prompts or responses; no request is sent off the computer |
| Model files | Model folder names (Ollama, Hugging Face cache, LM Studio) | Model weights or other file contents |
| MCP configuration | Server names, transport, package or command name, remote host | Arguments, environment variables, headers, tokens, full URLs |

Browser history is handled in memory. The file is copied into a memory buffer and opened
read-only because browsers lock it; nothing is written to disk. Only the URL column is
selected, and each URL is reduced to a host, matched against the registry and discarded.
Buffers are cleared afterwards.

Reading Safari history on macOS requires Full Disk Access. Without it, Safari is reported as
a coverage gap (`access_denied`); the scanner does not ask for broader access.

## What is sent

One snapshot per scan, per OS account, per computer. Everything that can be sent is a field
in the schema; the server rejects unknown fields.

| Field | Example | Notes |
| --- | --- | --- |
| Device key | `lh1_9f…` | HMAC-SHA256 of the OS machine ID with a per-installation salt, computed on the device. The raw machine ID is not sent. |
| Device label | `Build laptop` | Chosen by the user at consent time; defaults to the hostname. |
| OS and version | `windows`, `11 (26100)` | |
| OS account name | `AzureAD\jdoe@example.com` | Used to attribute findings to a person through the directory. `root`, `SYSTEM` and service accounts are marked as non-person accounts. |
| Browser AI use | `app.openai.chatgpt`, `edge`, last active `2026-11-12`, active on 18 of the last 30 days | One row per registry product and browser. |
| Installed app | signature `cursor`, name, version, publisher, bundle ID | |
| Extension | host `vscode`, ID `github.copilot`, version | |
| Running AI process | `agent`, `Claude Code` | No PID or command line. |
| Model server | fingerprint, loopback port, model names | |
| Model file | store `ollama`, model `llama3.1:8b` | |
| MCP server | client `cursor`, name `github`, transport, package, remote host | |
| Coverage | each collector and browser: complete, access denied, unsupported, not collected | Gaps are reported, never hidden. |

**Never sent:** URLs, paths, query strings, page titles, individual visit times, visit
counts, browser profile names, domains that are not registry AI products, command lines,
process IDs, MCP arguments, environment variables, headers or tokens, file contents, and
prompts or responses.

Validation rejects anything shaped like a URL (`://`, `?`, `#`) in every text field, rejects
spaces and `=` in MCP package names so arguments such as `--api-key=…` cannot be carried,
and accepts browser products only as registry IDs such as `app.openai.chatgpt`, never as
hostnames or URLs. Activity is day-granular and limited to the last 90 days.

Before anything is sent, `tally scan --dry-run` prints the exact bytes that would be
uploaded. Every upload leaves a local receipt of what was sent.

## What the server stores

- **Browser AI use is inventory, not events.** It is stored as a snapshot in PostgreSQL and
  replaced by the next scan. Nothing from browser history is written to the event stream
  (`tally_ai_events` in ClickHouse). The AI inventory projection in ClickHouse
  (`tally_estate`) holds the same derived fact as for MDM software: this product, on this
  device, first and last active day.
- **Live mode cannot build a timeline.** A product in a browser changes at most once per day
  per device: the first visit of the day updates "last active"; later visits change nothing,
  so nothing is sent.
- **Retention.** Products not active within the administrator's retention window expire.
  Deleting a computer's source uses Tally's existing data deletion with a preview.
- **Visibility.** Administrators see every computer. Members see only their own computers.
- **Audit.** Consent, every upload, revocation and deletion are recorded in the audit log.

## Credentials

A computer uploads with a credential scoped to its own source. It can only submit snapshots
for that source; it cannot read any data. It is stored in the OS keystore (macOS Keychain,
Windows DPAPI, Linux Secret Service; an owner-only file only where none is available), rotated,
and revocable from the computer's source page. TLS is required; there is no option to skip
certificate verification.

## Threat model

| Threat | Mitigation |
| --- | --- |
| A curious administrator wants someone's browsing history | It is not on the server. The most detailed browser fact stored is "product X, last active day, active days in 30". |
| The Tally server is compromised | The scanner is push-only and never answers requests. The attacker gets the derived inventory already stored, not history. The per-computer credential cannot read data. |
| A tampered or buggy client tries to upload URLs or secrets | The server validates the fixed schema, rejects unknown fields and URL-shaped values, and accepts products, signatures and fingerprints only if they exist in its registry. |
| The upload is intercepted | TLS with certificate verification; no bypass option. |
| The scanner binary is replaced | Signed releases (Apple notarization, Windows Authenticode), published checksums and an SBOM. |
| The scanner is mistaken for an info-stealer by EDR | It never opens cookie, password or session files. The exact file list above is published for EDR allowlisting. |
| A shared computer mixes users | The scan runs as the signed-in OS account and reads only that account's files. Each account is attributed separately. |
| Consent is assumed | Nothing is read before the one-time prompt is answered. Turning scanning off revokes the credential and offers deletion. |

## How to verify

- Schema: [`specs/local-host-snapshot.schema.json`](../specs/local-host-snapshot.schema.json)
  is generated from the Rust types and checked in CI (`make schema-check`).
- Contract tests in `crates/tally-core/src/local_host.rs` show that the wire format rejects
  URL, title, visit-count, profile, argument, environment, header and machine-ID fields, and
  that no valid snapshot can contain a URL-shaped value.
- `tally scan --dry-run` on your own computer shows exactly what would be sent.
