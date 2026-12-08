# Local-host scanning: what Tally reads, sends and stores

The local-host scanner finds AI on the computer it runs on: AI products used in the
browser, installed AI apps and extensions, running AI agents, local model servers and model
files, and MCP configuration. It is built so a security team can verify each claim below
from the code, the schema and the tests.

- Scanner: `crates/tally-host-sensor` (macOS and Linux; Windows later).
- Upload contract: `crates/tally-core/src/local_host.rs`, published as
  [`specs/local-host-snapshot.schema.json`](../specs/local-host-snapshot.schema.json).
- Server: `crates/tally-connectors/src/local_host.rs` and `crates/tally-api/src/local_host.rs`.

## How to run it

On any macOS or Linux computer, as the person whose computer it is:

```sh
tallyd cli --url https://your-tally login --email you@example.com
tallyd cli --url https://your-tally scan --dry-run   # show exactly what would be sent
tallyd cli --url https://your-tally scan
```

The standalone `tally` client accepts the same commands. On a native installation, an
administrator can also press **Scan this computer** on the empty Overview or on Connectors;
that scans the computer Tally runs on, for the account Tally runs as. It is not offered when
Tally runs in a container, because a container is not the person's computer.

## Principles

1. **Browser history never leaves the computer.** The scanner matches history against
   Tally's AI product registry on the computer and keeps only a per-product summary.
2. **No per-visit record exists anywhere.** Not on the wire, not in PostgreSQL, not in
   ClickHouse.
3. **Consent first.** `tally scan` reads nothing until the person agrees once on that
   computer. In the console, pressing **Scan this computer** is the agreement.
4. **Push only, to your own server.** The scanner sends to the Tally server it was
   configured with. It never listens for requests, so a server cannot pull data from it.
   There is no telemetry to Gödel Labs or any third party.
5. **Least privilege.** It runs as the signed-in account without administrator rights and
   reads only that account's files and processes.

## What the scanner reads

| Collector | Reads | Never reads |
| --- | --- | --- |
| Browser history | Chromium `History` (Chrome, Chromium, Edge, Brave, Arc, Vivaldi, Opera and Opera GX, Comet, Dia), Firefox `places.sqlite`, Safari `History.db`; URL and visit time columns only | Cookies, saved passwords (`Login Data`), autofill (`Web Data`), sessions, local storage, cache, bookmarks, page titles |
| Installed apps and command-line tools | macOS: `Info.plist` of apps in `/Applications`, `/Applications/Setapp` and `~/Applications`. Linux: desktop entries. Both: file names in standard `bin` folders (`/usr/local/bin`, `/opt/homebrew/bin`, `~/.local/bin`, npm, nvm, Volta, Bun and Cargo), matched case-sensitively (`claude`, `codex`, `gemini`, `copilot`, `ollama`, ...) | App data or documents; the files are not opened or run; the `PATH` variable is not used |
| Extensions | `package.json` identity and version for extensions of VS Code (and Insiders, Remote), Cursor, Windsurf and Devin, Antigravity and Antigravity IDE, Kiro, Trae and VSCodium; Chrome, Edge and Brave extension folder names | Extension storage or settings |
| Processes | Executable and process names of the scanning account's own processes | Command lines, arguments, environment, process IDs, other accounts' processes |
| Model servers | `GET http://127.0.0.1:<port>` model lists on Ollama (11434), LM Studio (1234), vLLM (8000) and llama.cpp (8080) ports, and Ollama's loaded models (`/api/ps`), proxies bypassed | Prompts or responses; no request leaves the computer |
| Model files | Folder names under Ollama, Hugging Face cache and LM Studio model folders (the defaults, the folder named in `~/.lmstudio-home-pointer` and LM Studio's `downloadsFolder` setting, the only setting read); `.gguf` file names in llama.cpp and GPT4All folders | Model weights or other file contents; other LM Studio settings |
| MCP configuration | MCP files of Claude Desktop, Claude Code (including installed and account-synced plugins, never marketplace catalogs), Cursor, VS Code and Insiders, Windsurf, Codex (`config.toml`), Gemini CLI, Antigravity, Kiro, GitHub Copilot CLI and Cline: server name, transport, package or command name, remote host | Arguments, environment variables, headers, tokens, URL paths and queries, Claude Code project paths, Codex `env` tables |

Browser history is read in memory. Browsers lock their history file, so the scanner copies the
database and its write-ahead log into a memory buffer (zeroed when dropped), applies committed
log frames, and opens the image read-only in SQLite; nothing is written to disk. Each URL is
reduced to its host, matched against the registry and dropped. Titles are never selected.

macOS protects browser history: Safari always, and on recent macOS releases Chromium browsers
too. A program reads it only when it has Full Disk Access. When the system refuses, the
browser is reported as a coverage gap (`access_denied`) rather than skipped, and the scanner
does not ask for broader access. The console shows what each computer's latest scan could not
read, on the Overview and under **Scanned computers**, with the steps to allow it; `tally
scan` prints the same. **Scan this computer** runs inside the Tally service, so it needs the
permission for `~/.godel-tally/app/tallyd`; a scan from Terminal uses Terminal's permission.

The server keeps each computer's latest coverage (collector, browser or client, status and
how many items were examined) in `local_host_coverage`, replaced by every scan.

## What is sent

One snapshot per scan, per OS account, per computer. Everything that can be sent is a field
in the schema; the server rejects unknown fields.

| Field | Example | Notes |
| --- | --- | --- |
| Device key | `lh1_9f…` | HMAC-SHA256 of the OS machine ID with a per-installation salt, computed on the computer. The raw machine ID is not sent. |
| Device label | `Build laptop` | `--label`, or the hostname. |
| OS and version | `macos`, `15.1` | |
| OS account name | `jdoe` | Attributes findings to a person; resolved to a directory user only when the resolver confirms it. `root` and service accounts are marked as non-person accounts. |
| Browser AI use | `app.openai.chatgpt`, `chrome`, last active `2026-11-12`, active on 18 of the last 30 days | One row per registry product and browser. |
| Installed app | signature `cursor`, name, version, bundle ID | |
| Extension | host `vscode`, ID `github.copilot`, version | |
| Running AI agent | `agent`, `Claude Code` | No process ID or command line. |
| Model server | fingerprint, loopback port, model names, which of them are loaded | |
| Model file | store `ollama`, model `llama3.1:8b` | |
| MCP server | client `cursor`, name `github`, transport, package, remote host | |
| Coverage | each collector and browser: complete, access denied, incomplete, not collected | Gaps are reported, never hidden. |

**Never sent:** URLs, paths, query strings, page titles, individual visit times, visit
counts, browser profile names, domains that are not registry AI products, command lines,
process IDs, MCP arguments, environment variables, headers or tokens, file contents, and
prompts or responses.

Validation, on the computer and again on the server, rejects anything shaped like a URL
(`://`, `?`, `#`) in every text field, rejects spaces and `=` in MCP package names so
arguments such as `--api-key=…` cannot be carried, and accepts browser products only as
registry IDs such as `app.openai.chatgpt`. Activity is day-granular and limited to 90 days.

`tally scan --dry-run` prints the exact request body without sending it. After every upload
the client keeps a private receipt of exactly what was sent in
`~/.local/state/godel-tally/local-host-last-upload.json`.

## What the server stores

- **Browser AI use is inventory, not events.** The server writes it only to the AI inventory
  projection (`tally_estate`): this product, on this computer, for this account, first and
  last active day. Nothing from browser history is written to the event store
  (`tally_ai_events`), and active-day counts are not stored.
- **Other records** are stored like the same evidence from other sources: installed
  software, process signatures, MCP configuration and model servers become events and
  inventory, without arguments or paths.
- **One source per computer and account.** Its ID is derived from the device key and account,
  and the server refuses a snapshot whose ID does not match, so one computer cannot write
  into another's source. Deleting the source uses Tally's existing data deletion.
- **Signatures are checked.** Products, software, extension, process and fingerprint IDs must
  be ones this server issued.

## Watching for changes

After the first scan, `tally scan` keeps watching, and **Scan this computer** keeps the
server's own computer watched, until scanning is stopped in the console.

- **Only changes are sent.** Each round (every 60 seconds by default) scans again; a
  snapshot is sent only when what was found changed. Otherwise a heartbeat carries only
  the source ID; the server records the time it arrived. Rescans read the same sources and
  send the same fields as the first scan.
- **What the console shows.** An item seen running at an earlier scan but missing from the
  computer's latest snapshot shows as *Not running now*. A computer is *Live* while its
  watcher checks in; otherwise it shows when it was last seen.
- **A credential per computer.** The watcher does not keep a person's login. At the first
  scan the signed-in client obtains a credential bound to this computer's source. It can
  only fetch scan signatures and send this computer's snapshots and heartbeats; any other
  request or another computer's source is refused. The server stores only its SHA-256
  hash; the client keeps it in a private file (mode 0600, owner-only directory). Obtaining
  a new one revokes the previous one, and deleting the computer's data disables it.
- **Stopping.** **Stop scanning** in the console revokes the credential. The watcher stops
  at its next check and deletes its copy; what it found stays until deleted.

## Threat model

| Threat | Mitigation |
| --- | --- |
| A curious administrator wants someone's browsing history | It is not on the server. The most detailed browser fact stored is "product X on this computer, last active day". |
| The Tally server is compromised | The scanner is push-only and never listens. The attacker gets the derived inventory already stored, not history. |
| A tampered or buggy client tries to upload URLs or secrets | The server validates the fixed schema, rejects unknown fields and URL-shaped values, binds the snapshot to its source ID, and accepts only signature IDs it issued. |
| The upload is intercepted | TLS with certificate verification for every non-loopback server; no bypass option. |
| The scanner is mistaken for an info-stealer by EDR | It never opens cookie, password or session files. The exact file list above can be used for EDR allowlisting. |
| A shared computer mixes users | The scan runs as the signed-in OS account and reads only that account's files and processes. Each account is a separate source. |
| Consent is assumed | Nothing is read before the person agrees. The agreement is stored privately on that computer (`local-host-consent.json`). |
| A watcher's credential is stolen | It can only send scans for that one computer and read the public scan signatures; it cannot read the inventory or reach any other route. Revoke it with **Stop scanning**. |

## Not done yet

- The OS keystore (macOS Keychain, Secret Service) for the computer credential; today it
  is a private file, like the session.
- OS connection-table and packet-level evidence (Phases 2 and 3).
- Limiting members to their own computers. Today scanned computers follow the existing
  inventory permissions.
- Signed and notarized client builds with published checksums.
- Windows.

## How to verify

- Schema: [`specs/local-host-snapshot.schema.json`](../specs/local-host-snapshot.schema.json)
  is generated from the Rust types and checked by `make schema-check`.
- Contract tests in `crates/tally-core/src/local_host.rs` show that the wire format rejects
  URL, title, visit-count, profile, argument, environment, header and machine-ID fields.
- Scanner tests show that only history databases are opened, that titles and paths do not
  survive reduction, and that MCP arguments, keys and project paths are dropped.
- `tally scan --dry-run` on your own computer shows exactly what would be sent.
