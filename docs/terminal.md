# Terminal operation

The Rust TUI and JSON CLI call the same authenticated HTTP APIs as the GUI. They
do not connect directly to PostgreSQL, run a local discovery agent, or use the
collector import token. The terminal client is included in `tallyd`; a smaller
standalone `tally` client can also be built from this checkout.

## Start

Using a binary built from this branch:

```sh
export TALLY_CLIENT_URL=https://your-tally-host
tallyd cli login --email you@example.com
tallyd tui
```

Login prompts for the password without echo. For local development:

```sh
cargo build -p tally-terminal
./target/debug/tally --url https://your-tally-host login --email you@example.com
./target/debug/tally --url https://your-tally-host tui
```

For an installation with a private/self-signed CA, pass `--ca-cert /path/to/ca.pem`
on each command. The certificate must match the server hostname. There is no TLS
verification bypass. HTTP is accepted only for loopback development servers.
`TALLY_CLIENT_URL` is separate from the server's `TALLY_URL` configuration.

## Views and controls

The TUI opens on a **Dashboard**: AI items by surface and by strongest evidence,
inventory decision counts (unsanctioned, awaiting decision, sanctioned), source
health and collection gaps, the provider/model review backlog, and the most
recent AI evidence. Every number comes from the same backend APIs as the console;
nothing is grouped in the terminal.

| Section (number key) | What it shows |
| --- | --- |
| 1 Dashboard | Summary panels and the most recent AI items (Enter to investigate) |
| 2 AI inventory | One row per AI item and location: where, strongest evidence, associated identity, last evidence. Search, totals and pages are server-side. |
| 3 Sources | Each source's health, last success and coverage gaps; sync, pause/resume, run history |
| 4 Events | The retained event stream, searched on the server |
| 5 Findings | Provider/model usage findings |
| 6 Registry | Providers, Models and MCP decisions (`[` / `]` switch) |

| Control | Action |
| --- | --- |
| 1–6, Tab / Shift-Tab | Jump between sections |
| ↑↓ or j/k, Enter, Esc | Select, open, go back |
| / | Search on the server (inventory, events) or filter the page shown |
| f / v / g / w / x (inventory) | Cycle surface, cycle evidence state, cycle decision (sanctioned, unsanctioned, authorization queue, flagged), cycle activity window (30/7/90 days), clear filters |
| n / b | Next/previous page |
| o (in an AI item) | Follow its newest evidence into Events; Esc returns to the item |
| a / d (in an AI item) | Sanction/unsanction where a decision applies (provider/model registry, MCP, reviewable resources) |
| f (in an AI item) | Flag or unflag for review; installed software, OAuth and SaaS inventory stay neutral |
| x (in a detail) | Toggle the raw JSON record |
| s / p / h (Sources) | Queue a sync, pause/resume, run history |
| a / d / c (Registry) | Sanction, unsanction, clear an MCP override |
| r, e, ?, q | Refresh, export what is on screen as JSON, help, quit |

An AI item shows the evidence chain (one sentence per source and what it established),
each associated identity with its role and basis, the timeline with its caveats, the
creator when a source reports one, and other AI at the same location.

Mutations show a confirmation before submission. A confirmation does not grant
permissions: the server still applies the same account/host RBAC as the GUI.
Standalone members can read inventory/history, sync and record provider/model
decisions. Schedule configuration and pause/resume require an administrator;
standalone MCP decisions also require an administrator.

An actively leased job returns a conflict when paused; wait for its bounded step
to finish. Pausing a native OAuth or SaaS inventory schedule cancels unfinished paged acquisition and clears
its outbox/checkpoint. The last complete inventory remains. Resuming schedules a
fresh run. This does not claim to interrupt a vendor request already in flight.
Run history includes durable import receipts, failed collection attempts and empty
polls. The connector details separately show the job's current lease/outcome and
OAuth and SaaS run/scope progress.

Evidence retains its source meaning: an installation, grant, assigned subject,
process start or configured resource is not an inferred request actor or invocation.
The evidence view includes the server's identity, software/OAuth/SaaS lifecycle and MCP
decision context. It does not compute a second correlation model.

## JSON CLI

Read commands write JSON to stdout; errors go to stderr with a nonzero exit code.
Redirect stdout to export a response. Responses retain pagination and coverage
metadata; a single page is not a whole-tenant export.

```sh
tallyd cli overview
tallyd cli connectors
tallyd cli capabilities
tallyd cli ai-inventory --query cursor --surface device_app,agent --window-days 30
tallyd cli ai-item ITEM_KEY
tallyd cli inventory --limit 100
tallyd cli events --kind process_start --page-size 100
tallyd cli events --query 'AI editor' --connector SOURCE_UUID
tallyd cli history SOURCE_UUID --limit 100
tallyd cli registry mcp
tallyd cli findings > findings.json
tallyd cli sync SOURCE_UUID
tallyd cli --yes pause SOURCE_UUID
tallyd cli --yes resume SOURCE_UUID
tallyd cli --yes decide provider PROVIDER_UUID allow
tallyd cli --yes mcp-decide SERVER_KEY deny --tool TOOL_NAME
```

Event pages return `snapshot`; reuse it with `--snapshot` and `--page` while paging
to preserve the receipt-time cutoff. Inventory returns `next_cursor`, passed as
`--after`; history passes its `next_cursor` as `--before`. Event CLI filters also
include `--status`, `--from` and `--until` (Unix milliseconds). The TUI's `r` command
discards the paging cutoff and starts fresh.

`tallyd cli configure --file connector.json` submits the same request as the GUI's
`POST /api/v1/tally/connectors/schedules`. Its schema is in `specs/openapi.json` under
`ConnectorScheduleRequest`. It includes `source_kind`, source-specific fields,
`interval_seconds`, `acknowledge_source_access`, optional `connector_instance_id`,
`friendly_name` and `paused`. Credentials supplied in the file follow the same
encrypted server storage. Keep a credential-bearing input file private and remove
it when it is no longer needed. The TUI itself has no separate credential editor.

## Scan a computer

`tally scan` (or `tallyd cli scan`) finds AI on the macOS or Linux computer it runs on
and sends it to Tally. It asks once before reading anything; see
[local-host-privacy.md](local-host-privacy.md) for what it reads and sends.

```sh
tallyd cli --url https://tally.example login --email you@example.com
tallyd cli --url https://tally.example scan             # scan, then keep watching
tallyd cli --url https://tally.example scan --dry-run   # print the request; send nothing
tallyd cli --url https://tally.example scan --once      # scan and exit
tallyd cli --url https://tally.example scan --install   # keep watching in the background
tallyd cli --url https://tally.example scan --uninstall
```

After the first scan the client obtains a credential for this computer and keeps
watching: it rescans every `--interval` seconds (60 by default), sends a snapshot only
when what it finds changes, and otherwise sends a heartbeat so the console shows the
computer as live. The credential can only fetch scan signatures and send this
computer's snapshots and heartbeats; it is stored like the session, in a private file
under `$XDG_STATE_HOME/godel-tally`. **Stop scanning** in the console revokes it; the
watcher stops at its next check and deletes its copy.

`--install` hands watching to a systemd user service (`tally-scan.service`; run
`loginctl enable-linger` to keep it running while logged out) or a macOS
`LaunchAgent` (`ai.godel.tally-scan`, logs in `~/Library/Logs/tally-scan.log`).
`--uninstall` removes it; the credential stays until revoked in the console.

## Sessions and embedding hosts

Standalone login reuses the existing 12-hour session and account lockout rules.
The only other credential is the per-computer scan credential described above. The origin-bound
session is stored under `$XDG_STATE_HOME/godel-tally` or
`$HOME/.local/state/godel-tally`. Linux/macOS storage requires an owned directory
with mode 0700 and a regular file with mode 0600; symlink/hardlink session files and
group/other access are rejected. Override the file with `--session-file`, placing
it in a private directory. Passwords are not stored, accepted as command-line
arguments, or printed. `login --password-stdin` supports redirected input when an
interactive prompt is unavailable.

`logout` revokes the standalone session and removes the local file.
`session-forget` removes only the local credential, including an expired session.
Requests never forward credentials through redirects or to another origin.

An embedding host such as Gate retains its own login and RBAC. Use that host's
normal authenticated session and import its Cookie header through redirected
stdin with `tallyd cli --url https://host session-import --hours 1`. This checks
inventory access before saving; it neither mints a host token nor bypasses host
authentication. Use the host's console origin/proxy, which already translates its
browser session into host API authentication. Login/logout/whoami commands describe
standalone Tally accounts; use the host's own session controls for host accounts.

Gate's MCP tool pages and allow/deny requests use its existing host-owned registry
route and payload. Gate's current API does not support clearing those decisions;
the client reports that limit. Standalone server/tool override clearing remains
available. Gate SSO automation and new scoped CLI tokens are not implemented.

Active network scanning of other hosts (VPC or corporate ranges) remains deferred.
`tally scan` reads only the computer and account it runs as.

## Verification

`cargo test -p tally-terminal` exercises the terminal model, safe credential
storage and the actual CLI process against controlled HTTP servers. The ignored
`tests/native.rs` additionally requires an authorized HTTPS preview account and its
PostgreSQL database; it creates/deletes only its own fixture connector and drives
the actual TUI through `tests/terminal_pty.py`. The fixture has no vendor credentials.
The PTY test uses Pyte to interpret the actual terminal screen (including cursor
updates), rather than assuming each repaint writes a complete line. Install its
isolated test dependency before opting into the ignored test:

```sh
python3 -m venv .local/terminal-tests
.local/terminal-tests/bin/pip install -r apps/tally-terminal/tests/requirements.txt
export TALLY_TERMINAL_TEST_PYTHON="$PWD/.local/terminal-tests/bin/python"
# Supply the authorized test URL, account and database variables named by the test.
cargo test -p tally-terminal --test native -- --ignored --test-threads=1
```

That test is a running Tally acceptance check, not vendor-live validation.

`crates/tally-store-postgres/tests/connector_operations.rs` uses a disposable
database for lease conflicts, source/installation isolation, credential preservation,
audited changes and run-history paging. Standalone auth integration and the tracked
Gate host fixture exercise their respective permission boundaries separately.

The UI uses [Ratatui](https://ratatui.rs/installation/) with Crossterm; password entry
uses [rpassword](https://docs.rs/rpassword/latest/rpassword/fn.prompt_password.html).

Validated on 28 October 2026: workspace `make check` passed (578 Rust tests,
75 explicitly ignored integration tests, 65 UI tests); four PostgreSQL
schedule/paged-OAuth tests, standalone authentication integration and three Gate
PostgreSQL host tests passed separately. The redeployed native HTTPS preview
passed the CLI/PTY acceptance test and five existing OAuth browser tests. Gate
API/worker compilation passed; no Gate deployment or submodule publication was
performed. Initial PTY attempts failed on raw terminal-output matching and a
fixture outside the visible connector rows; the screen interpreter and filtered
selection corrected the harness. No vendor-live or full Gate SSO validation is
claimed.
