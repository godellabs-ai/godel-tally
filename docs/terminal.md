# Terminal operation

The Rust TUI and command line call the same authenticated HTTP APIs as the GUI. They
do not connect directly to PostgreSQL, run a local discovery agent, or use the
collector import token. The installer adds the `tally` command; it can also be built
from this checkout (`cargo build --release -p tally-terminal`).

## Start

Run `tally` on its own to see where you stand: the Gödel Tally logo, whether you are signed
in, and what to run next. Then sign in once; `login` remembers the server (and the CA
certificate), so later commands need no flags:

```sh
tally             # welcome: sign-in state and next steps
tally login       # shows a link: approve it in your browser, no password to type
tally status      # server, connection, who you are, when the session expires
tally overview
tally tui         # the interactive console
```

In a terminal, `tally login` signs you in through your browser, like other developer tools:

```text
  To sign in, open this link in your browser:

    https://localhost:2357/connect-terminal?code=WDJB-MJHT

  Your code is WDJB-MJHT. Check that the page shows the same code.
  Waiting for you to approve in the browser… 9:41 left
```

The link opens a page in the web console where you are already signed in (or asked to sign in,
and brought back). It shows the code, the computer's name and when it asked; check the code
matches and choose **Approve**. The terminal then signs in by itself, with the same 12-hour
session as the web, and no password is typed into it. Over SSH, open the link on any computer
where you can sign in; the code is single-use and expires after ten minutes. Approving and
denying are recorded in the audit log.

It does not ask for the address when Tally answers where this computer's installation says it
is. When it does not, it asks for the web address you open Tally at, and, when its certificate
is not trusted, for the CA certificate file. To type your email and password in the terminal
instead, use `tally login --password` (or give `--email`). `--no-browser` only shows the link;
`--browser` insists on the browser even without a terminal. For scripts use
`tally login --url https://your-tally-host --ca-cert ca.pem --email you@example.com --password-stdin`,
which is unchanged. A Tally server older than this feature falls back to the password prompt.

A typed password is prompted for without echo (or read with `--password-stdin`). The `tui` also signs in by
itself: its introduction offers **Sign in**, **Use invitation** and, on a new installation,
**Create account** for the first administrator.

Which server a command talks to: `--url` or `TALLY_CLIENT_URL` if given, else the server you
last signed in to, else `https://localhost:2357`. A remembered CA certificate is reused only
for the server it was remembered with. `TALLY_CA_CERT` sets the CA without a flag. The
remembered server is kept, owner-only, in `client.json` next to the saved sessions; a login
with `--session-file` does not change it.

There is no TLS verification bypass; plain HTTP is accepted only for loopback development
servers. `TALLY_CLIENT_URL` is separate from the server's `TALLY_URL` configuration. If the
TUI cannot reach the server it says so on the introduction screen and retries every few
seconds. For local development:

```sh
cargo build -p tally-terminal
./target/debug/tally login --url https://your-tally-host --email you@example.com
```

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
| 1–4 (5–6 for administrators), Tab / Shift-Tab | Jump between sections |
| ↑↓ or j/k, PageUp/PageDown, Enter, Esc | Select, scroll a page, open, go back |
| / | Search on the server (Overview) or filter the page shown |
| F, V (Overview) | Open Filters (surface, evidence, activity window); switch List and Events |
| f / v / g / w / x (Overview) | Cycle surface, evidence state and decision, cycle the activity window, clear filters |
| n / b | Next/previous page |
| o (in an AI item) | Follow its newest evidence into Events; Esc returns to the item |
| Space, or click the switch (Overview, Events, AI Registry) | Step the row's `✕ ⚑ ✓` switch to the next decision, like the web switch. A decision from the switch is saved at once, as on the web, with no confirmation. Enter does the same in the AI Registry. An Overview row loads its item's records quietly and saves without opening it, and an event changes the provider and model it was linked to |
| a / d (in an AI item or an event) | Sanction/unsanction where a decision applies (provider/model registry, MCP, reviewable resources). The drawer has the same switch as named buttons (✕ Unsanctioned, ⚑ Awaiting decision, ✓ Sanctioned), and a note while an item is flagged. Everywhere the decision is the web's three-way switch, `✕ ⚑ ✓`: click a segment, press `d` ✕, `f` ⚑ (Awaiting decision; `c` does the same in AI Registry) or `a` ✓, or press Space to step to the next one. The rules are the web's: an item's ⚑ flags all its records and ✕/✓ also clears its flag; an MCP server's ⚑ needs a decision of its own to clear; an MCP tool has no flag (`c` inherits the server); MCP decisions are for administrators. A `?` beside a decision (in the TUI) or "· Tally default" (in the CLI tables) means it is still Tally's built-in decision; it goes once someone decides. Items with nothing to sanction read "Not applicable" |
| f (in an AI item) | Flag for review (the switch's ⚑); installed software, OAuth and SaaS inventory take no decision and have no switch |
| x (in a detail) | Show or hide the raw JSON record. An event opens as sections (summary, authorization, person and endpoint, AI service and destination, evidence, source references), like the web drawer |
| Enter, [ ] (Connectors) | Connect a card (or list its connections); switch category |
| N, Enter, D, s, p, h (a card's connections) | New connection, edit, delete, queue a sync, pause/resume, run history |
| S (Connectors) | Sync every connection |
| Space, Enter, a / d / c (AI Registry) | Flip the switch, sanction, unsanction, clear an MCP override |
| B, L | Collapse the sidebar, sign out |
| r, e, ?, q | Refresh, export what is on screen as JSON, help, quit |

The window must be at least 80×24. The sidebar is open by default and stays as you leave
it for the session.

An AI item shows the evidence chain (one sentence per source and what it established),
each associated identity with its role and basis, the timeline with its caveats, the
creator when a source reports one, and other AI at the same location.

Other changes (syncs, pause and resume, deletes) show a confirmation before submission; a
decision from the switch is saved at once, as on the web. Neither grants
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

## Command line

In a terminal, commands print a readable summary or table. When the output is piped or
redirected they print the API's JSON unchanged, so scripts keep working; `--json` forces JSON
in a terminal too. Colour is used only in a terminal and is turned off by `NO_COLOR`.
Responses keep their pagination and coverage metadata; one page is not a whole-tenant export.

The everyday commands (`tally --help` lists them):

| Command | What it does |
| --- | --- |
| `login`, `logout`, `status` | Sign in (guided), sign out, and check the server, connection and account |
| `scan` | Find AI on this computer and send it to Tally; asks before reading anything |
| `overview` | Your AI estate at a glance |
| `ai` | The AI found, by surface; `tally ai KEY` shows one item's evidence |
| `events` | The activity events Tally has kept |
| `connectors` | List connectors; `sync`, `history`, `pause`, `resume`, `configure`, `show`, `delete`, `template` |
| `decide` | Sanction a provider or model, or allow or deny an MCP server |
| `start`, `stop`, `restart` | Start or stop Tally on this computer; no sign-in needed. `start` waits until it is ready |
| `tui` | The interactive console |

```sh
tally status
tally overview
tally ai --surface coding,models --review unsanctioned --limit 20
tally ai ITEM_KEY
tally events --kind process_start --page-size 50
tally ai --json > ai.json
```

`--surface` takes the six surfaces the Overview map uses: `coding`, `mcp`, `models`, `browser`,
`framework` and `apps`. The earlier command names (`ai-inventory`, `ai-item`, `whoami`, `sync`,
`history`, `pause`, `resume`, `configure`, `mcp-decide`, `findings`, `registry`, `inventory`,
`capabilities`) still work in scripts but are hidden from help.

Connectors can be named by full ID, by the first characters of the ID (8 are shown in lists,
4 are enough when unique), by exact name, or by a unique part of the name. A name or prefix
that matches more than one connector is refused and the matches are listed. The names below are
examples: use the IDs and names `tally connectors` lists.

```sh
tally connectors                          # health, last run, records, last error
tally connectors show 361e89bb            # schedule and saved settings (never secrets)
tally connectors sync "Corporate proxy" --wait   # run now and print the outcome
tally connectors sync --all               # run every connector
tally connectors history 361e89bb         # recent runs with their errors
tally connectors pause proxy -y && tally connectors resume proxy -y
tally connectors delete 361e89bb          # evidence already collected is kept
tally decide provider anthropic allow     # also: decide model <name> deny | clear
tally decide mcp github deny              # an MCP server, by its name or key
tally decide mcp github deny --tool create_issue   # one tool of that server
```

An MCP server is named as `tally ai --surface mcp` lists it, and must have been found first.
`clear` removes a decision: an MCP server goes back to Awaiting decision, a tool follows its
server again, and a provider or model is set to Awaiting decision. It does not restore Tally's
default decision.

Commands that change something ask first. `--yes` (`-y`) skips the question; without a
terminal to ask in, they stop and say to add `--yes`. Declining changes nothing.

`connectors sync --wait` follows the run until the connector reports a new poll (default limit 120
seconds, `--timeout` to change it) and prints the records read and accepted. A failed run
exits 1 with its error code; `connectors history` shows the details.

### Create a connector

```sh
tally connectors template                  # every type; file-import types say to use the TUI
tally connectors template litellm > litellm.json
# fill in the values shown as <…>
tally connectors configure --file litellm.json --dry-run
tally connectors configure --file litellm.json
```

The template is built from the web console's own form definitions: defaults are filled in and
anything you must supply is shown as `<…>`. `connectors configure` checks the file first (`source_kind`,
`interval_seconds`, `acknowledge_source_access: true`, no placeholders left), shows what it will
save with secrets hidden, then asks. `--dry-run` only checks, and needs no server or sign-in.
Without `connector_instance_id` the server uses the type's default connector, so saving can
replace an existing connector of that type; the result says whether it created or updated
one. To add another of the same type, give it a new UUID in `connector_instance_id`. The file
is the same request as the web console's `POST /api/v1/tally/connectors/schedules`
(`ConnectorScheduleRequest` in `specs/openapi.json`). Credentials in it are encrypted by the
server; keep the file private and delete it afterwards. Sources imported from export files
(DNS, proxy and MCP logs) are added in the TUI or the web console.

### Paging

`ai` and `connectors history` take `--cursor` with the `next_cursor` from the
previous page (`--after` and `--before` are still accepted); in a terminal the footer prints
the exact command for the next page. `events` pages by number: pass the response's `snapshot`
back with `--snapshot` and `--page` to keep a fixed receipt-time cutoff. Event filters also
include `--status`, `--from` and `--until` (Unix milliseconds) and `--connector`.

### Completions

```sh
source <(tally completions zsh)      # zsh, the macOS default
source <(tally completions bash)     # bash 4 or newer; also fish, powershell, elvish
```

Add the line for your shell to `~/.zshrc` or `~/.bashrc`. The bash 3.2 that comes with macOS
cannot load it this way.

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
| 141 | The output pipe was closed early (`tally ai \| head`), which ends quietly like other Unix tools. |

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

The console is drawn for a dark terminal. On a light one it switches to a light palette (pale panels, dark text, softer lines, the same purple accents and the light wordmark), so nothing is left as pale grey on white. It decides on its own: at start-up it asks the terminal for its background colour (the standard `OSC 11` query, answered by VS Code, iTerm2, Kitty, WezTerm, GNOME Terminal and most others) and follows it with a second, plain question (device attributes) that every terminal answers, so it knows when the colour answer has been fully read and nothing is left to appear late on screen or in your prompt, however slow the connection. It waits up to about a second. A terminal that does not answer falls back to the `COLORFGBG` variable that some set, and then to dark. Set `TALLY_TERMINAL_THEME=light` (or `dark`) to choose explicitly; that also skips the query. Colours are adjusted so that text keeps at least 4.5:1 contrast with its background. Terminals without 24-bit colour still get the 256-colour mapping.

The last button in the sidebar (or the `T` key) switches between the light and the dark look while the console is open. Once you use it, the console paints its own background and text colours, so the chosen look is readable whatever the terminal's own colours are. The choice lasts until you quit; `TALLY_TERMINAL_THEME` sets the starting look.

## Scan a computer

`tally scan` finds AI on the macOS or Linux computer it runs on
and sends it to Tally. It asks once before reading anything; see
[local-host-privacy.md](local-host-privacy.md) for what it reads and sends.

It never runs by itself: signing in, `tally tui` and opening the web console do not scan.
Run `tally scan`, or press **Scan this computer** on the console's empty Overview. It is the first
thing to do on a new installation. Before there is any data, `tally overview`,
`tally ai` and the console's inventory say so and point to `tally scan` (or a connector)
instead of showing an empty table. To scan another computer, run the same command there.

```sh
tally --url https://tally.example login --email you@example.com
tally --url https://tally.example scan             # scan, then keep watching
tally --url https://tally.example scan --dry-run   # print the request; send nothing
tally --url https://tally.example scan --once      # scan and exit
tally --url https://tally.example scan --install   # keep watching in the background
tally --url https://tally.example scan --uninstall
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
stdin with `tally --url https://host session-import --hours 1`. This checks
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
