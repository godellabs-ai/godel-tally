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

Login prompts for the password without echo. The separate `login` is optional: `tui`
opens an introduction with **Sign in**, **Use invitation** and, on a new installation,
**Create account** for the first administrator, so a person can go from nothing to a
working console without leaving the terminal. A saved session skips straight to Start,
and an expired one returns to the sign-in screen. For local development:

```sh
cargo build -p tally-terminal
./target/debug/tally --url https://your-tally-host login --email you@example.com
./target/debug/tally --url https://your-tally-host tui
```

For an installation with a private/self-signed CA, pass `--ca-cert /path/to/ca.pem`
on each command. The certificate must match the server hostname. There is no TLS
verification bypass. HTTP is accepted only for loopback development servers.
`TALLY_CLIENT_URL` is separate from the server's `TALLY_URL` configuration.
If the TUI cannot reach the server it says so on the introduction screen (the usual cause
is an untrusted certificate, which `--ca-cert` fixes) and retries every few seconds.

## Views and controls

The TUI is laid out like the web console. After sign-in it opens on **Start**, and a
numbered sidebar on the left (collapse it with `«` or `B`) lists the sections. Nearly
everything can be clicked: sidebar sections, tabs, filter chips, table rows, cards,
buttons, the Sign out button and every action at the bottom. A click does what the
matching key does, so the keyboard and the mouse stay in step. The scroll wheel moves
the selection, and a **▾ N more below / ▴ N more above** pill marks anything off screen.
Click a row once to select it and again to open it.

| Section (number key) | What it shows |
| --- | --- |
| 1 Start | Setup progress, the next step, getting-started steps and resources |
| 2 Overview | **List**: the AI inventory with decision chips, filters, search and an estate summary. **Events**: the retained event stream (V switches) |
| 3 Connectors | The web console's integration catalog as cards in category tabs; open a card to connect, or to edit, sync, pause and delete its connections |
| 4 AI Registry | Provider categories, AI Models and MCP servers, with sanction decisions |
| 5 Users, 6 Audit logs | Administrators only: console users and invitations, and the audit log (read-only) |

Overview, Connectors and AI Registry use the same backend APIs as the console; nothing
is grouped in the terminal. The Map view is web-only.

| Control | Action |
| --- | --- |
| 1–6, Tab / Shift-Tab | Jump between sections |
| ↑↓ or j/k, PageUp/PageDown, Enter, Esc | Select, scroll a page, open, go back |
| / | Search on the server (Overview) or filter the page shown |
| F, V (Overview) | Open Filters (surface, evidence, activity window); switch List and Events |
| f / v / g / w / x (Overview) | Cycle surface, evidence state and decision, cycle the activity window, clear filters |
| n / b | Next/previous page |
| o (in an AI item) | Follow its newest evidence into Events; Esc returns to the item |
| a / d (in an AI item) | Sanction/unsanction where a decision applies (provider/model registry, MCP, reviewable resources) |
| f (in an AI item) | Flag or unflag for review; installed software, OAuth and SaaS inventory stay neutral |
| x (in a detail) | Toggle the raw JSON record |
| Enter, [ ] (Connectors) | Connect a card (or list its connections); switch category |
| N, Enter, D, s, p, h (a card's connections) | New connection, edit, delete, queue a sync, pause/resume, run history |
| S (Connectors) | Sync every connection |
| a / d / c (AI Registry) | Sanction, unsanction, clear an MCP override |
| B, L | Collapse the sidebar, sign out |
| r, e, ?, q | Refresh, export what is on screen as JSON, help, quit |

The window must be at least 80×24. The sidebar is open by default and stays as you leave
it for the session.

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

## Connect a source from the terminal

**Connectors → a card → Enter** opens the same setup the web console shows. The form is
generated from the console's own field definitions, so it asks for the same fields:

- a name, the source's settings, secrets (masked; **Ctrl-T** shows them) and files such as
  a private key (type the path; the file's contents are sent), then the sync interval and
  whether the schedule is active or paused;
- **Required access** (F2) lists the permissions the source needs;
- for file-based sources (DNS, proxy and MCP logs, and so on) you give the path of a JSON
  or NDJSON export, **Preview** it on the server, approve that exact batch and
  **Import batch**. The file is read on your computer and Tally does not keep it.

Editing a connection loads its stored settings; secrets are never fetched, and a blank
secret keeps the stored one. Deleting asks first and keeps the evidence already collected,
as in the console. The setup forms are generated from `assets/connector-schemas.json`
and the cards from `assets/connector-catalog.json`; after changing the web console's
connector definitions regenerate them with
`node apps/tally-terminal/assets/extract_connector_schemas.mjs` and
`python3 apps/tally-terminal/assets/extract_connector_catalog.py`. A test fails if they
drift from the web sources.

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
it when it is no longer needed. The TUI has its own setup form (below), so a file is optional.

## Errors and exit codes

A failed command prints one message on stderr that names the address or file involved, and
exits with a code that says what kind of failure it was:

| Exit | Meaning |
| --- | --- |
| 0 | Success. |
| 1 | Any other failure: invalid input, an unusable `--ca-cert` or session folder, a response that is not Tally's. |
| 2 | Usage error (unknown command or option, a value out of range). Printed by the argument parser. |
| 3 | Could not reach the server: connection refused, name not found, TLS certificate problem, wrong protocol, or a timeout. |
| 4 | Not signed in, or the session expired or was revoked. Run `tally login`. |
| 5 | The server answered and rejected the request (any other HTTP error). |
| 141 | The output pipe was closed early (`tally findings \| head`), which ends quietly like other Unix tools. |

`--json-errors` (or `TALLY_JSON_ERRORS=1`) prints the failure as one JSON object on stderr
instead of text; usage errors keep the parser's text. `kind` is `connect`, `auth`, `server`
or `error`, `status` is the HTTP status when the server answered, and `code` is the server's
machine-readable code when it sent one:

```json
{"error":{"kind":"server","status":404,"code":"connector_not_found","message":"HTTP 404: That connector does not exist; list connectors with `tally connectors`."}}
```

**Cannot reach the server.** The message says which of these it is and what to do:

| It says | Cause and fix |
| --- | --- |
| Nothing is listening at URL | Wrong host or port in `--url`, or Tally is not running. |
| Cannot find the host "name" | The name does not resolve; check spelling, DNS or VPN. |
| The TLS certificate presented by URL is not trusted | Self-signed or private CA. Pass `--ca-cert /path/to/ca.pem`. With `--ca-cert` it says that file did not issue the certificate. |
| ... is not valid for "name", the host name in --url | The certificate lists other names (it prints them). Use one of those in `--url`. |
| ... expired on DATE / is not valid until DATE | Renew the certificate, or fix this computer's clock. |
| URL did not answer with TLS / with HTTP | `https://` to a plain-HTTP port, or `http://` to a TLS port. Fix the scheme. Plain HTTP is accepted only for loopback addresses. |
| Timed out after 10 seconds connecting | Nothing was sent. Check the address and any firewall. |
| No answer ... within the 30 second limit | The request was sent. A change may still have completed; check before repeating it. |

`--ca-cert` is checked before anything else: the file must be readable and hold at least one
PEM certificate, otherwise the command stops with `cannot read PATH: reason` or
`PATH is not a PEM certificate`. A bad file never shows up later as a connection error.

If the request origin is not the address Tally is configured for (HTTP 403), the message names
both: `Tally expects requests for https://localhost:2357 but --url is https://127.0.0.1:2357`.
Use the address in `TALLY_URL`.

## Light and dark terminals

The console is drawn for a dark terminal. On a light one it switches to a light palette (pale panels, dark text, softer lines, the same purple accents and the light wordmark), so nothing is left as pale grey on white. It decides on its own: at start-up it asks the terminal for its background colour (the standard `OSC 11` query, answered by VS Code, iTerm2, Kitty, WezTerm, GNOME Terminal and most others) and waits at most 0.3 s for the answer. A terminal that does not answer falls back to the `COLORFGBG` variable that some set, and then to dark. Set `TALLY_TERMINAL_THEME=light` (or `dark`) to choose explicitly; that also skips the query. Colours are adjusted so that text keeps at least 4.5:1 contrast with its background. Terminals without 24-bit colour still get the 256-colour mapping.

The last button in the sidebar (or the `T` key) switches between the light and the dark look while the console is open. Once you use it, the console paints its own background and text colours, so the chosen look is readable whatever the terminal's own colours are. The choice lasts until you quit; `TALLY_TERMINAL_THEME` sets the starting look.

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

`login` checks the session location before it asks for or sends a password. An unsafe folder
fails first, naming the fix (`chmod 700 <folder>`); a read-only folder reports
`cannot write the session file in <folder>`. If saving still fails after a successful sign-in,
the new session is revoked on the server and the message says so.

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

`cargo test -p tally-terminal` exercises the terminal model and every screen (rendered
into a test buffer, including mouse clicks), safe credential storage, the connection-error
classifier against local TLS servers (self-signed, another host name, expired, wrong protocol,
closed port) and the actual CLI process against controlled HTTP servers (messages, exit codes
and session storage).

Two opt-in tests drive the real `tally` binary in a pseudo-terminal against a real Tally,
using Pyte to interpret the actual screen. Install their isolated dependency first:

```sh
python3 -m venv .local/terminal-tests
.local/terminal-tests/bin/pip install -r apps/tally-terminal/tests/requirements.txt
```

- `tests/tui_connector_e2e.py` signs in (or creates the first administrator), connects
  **Corporate DNS logs** from a file, checks the evidence in Overview and Events, then deletes
  the connection. It needs only a URL, and must be pointed at a **disposable** Tally:
  `TALLY_E2E_URL=https://localhost:2357 TALLY_E2E_CA=.local/tls/tally.crt
  .local/terminal-tests/bin/python apps/tally-terminal/tests/tui_connector_e2e.py target/debug/tally`.
- The ignored `tests/native.rs` requires an authorized HTTPS preview account and its
  PostgreSQL database; it creates/deletes only its own fixture connector and drives the TUI
  through `tests/terminal_pty.py` (pause/resume with confirmation, history, export, resize and
  terminal restore). The fixture has no vendor credentials. Set
  `TALLY_TERMINAL_TEST_PYTHON` to the interpreter above and `TALLY_TERMINAL_TEST_CA` if the
  preview uses a private CA.
