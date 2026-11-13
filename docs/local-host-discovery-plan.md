# Local-host AI discovery: phased plan

Goal: a new installation shows real AI on the evaluator's own computer within a minute,
before any connector is configured. Privacy and security rules are in
[local-host-privacy.md](local-host-privacy.md); this plan never relaxes them.

This is unrelated to the network Native Scanner withdrawn in `61101b4`, which probed
subnets. Its HTTP fingerprint code can be adapted for loopback model-server probes.

## Decisions

| Question | Decision |
| --- | --- |
| Where the scan runs | Both. Native `tallyd` installs scan their own computer. The `tally` client scans other computers, including those next to a Docker install. |
| Platforms | macOS and Linux first. Windows follows in Phase 4; the contract already accepts it. |
| Default | `tally scan` runs a one-off scan of past AI use, then continues in live mode unless `--once` is given. Native installs offer the same after the first administrator signs in. |
| Consent | One-time prompt, "Scan this computer for AI? [Y/n]", default yes. Nothing is read before the answer. |
| Live mode privileges | No administrator rights. Packet capture is a separate opt-in (`--capture`), Linux and macOS first. |
| Browser history | Matched on the device. Only per-product summaries leave it. No per-visit record is stored anywhere. |
| OS account name | Sent, and resolved to a person through the directory when the resolver confirms a match. System accounts are marked as such. |
| Visibility | Administrators see every computer; members see only their own. |
| Fleet rollout | Later phase. Phases 1–2 keep one source per computer and a per-computer credential so enrollment can be added without rework. |

## Architecture

- **One scanner library, two callers.** `crates/tally-host-sensor` holds the collectors.
  `tallyd` calls it in-process on native installs; the `tally` client
  (`apps/tally-terminal`) calls it everywhere else.
- **One contract.** Both callers produce a `LocalHostSnapshot`
  (`crates/tally-core/src/local_host.rs`). The client filters on the device using
  signature lists fetched from its server; the server validates the snapshot and checks every
  product, signature and fingerprint against its registry.
- **Existing pipeline.** Snapshots arrive through import preview and commit as adapter
  `local_host`, connector type `local_host_v1`. Identity correlation, AI inventory, the map,
  history, health and data deletion work unchanged.
- **One source per computer and OS account**, keyed by the device key.

Mapping to the existing model. Only what the scanner saw running is **Running**; installed
apps are **Installed** and model files are **Files on disk**, never running:

| Record | Observation kind | Evidence state | Surface |
| --- | --- | --- | --- |
| `installed_application`, `extension` | `software_inventory` | Installed | Device apps |
| `running_process` | `process_start` (`is running` edge) | Running | Local agents |
| `model_server` (the server) | `scan_fingerprint` (`is running`) | Running | Local models |
| `model_server` model in `loaded_models` | `scan_fingerprint` (`is running`) | Running | Local models |
| `model_server` model only listed | `scan_fingerprint` (`stores`) | Files on disk | Local models |
| `model_artifact` | `software_inventory` (`match_basis: model_artifact`, `stores`) | Files on disk | Local models |
| `mcp_server` | MCP configuration, as in the Docker MCP projection | Configured | MCP |
| `browser_ai_use` | Inventory only, never an event | `browser_visit` | Network / browser |

A listed model is only available. Only Ollama reports which models are loaded
(`GET /api/ps`); OpenAI-compatible servers (LM Studio, vLLM, llama.cpp) list models without
saying so, so their models are shown as on disk. Running items sort first in the inventory and
lead the computer's related items.

## Phase 0: contracts and spikes

- [x] Upload contract with validation and tests (`local_host.rs`).
- [x] Generated schema `specs/local-host-snapshot.schema.json`, checked by `make schema-check`.
- [x] Privacy contract and threat model (`local-host-privacy.md`).
- [x] Read history in memory with the browser running: done on Linux for Chromium and
      Firefox (write-ahead-log replay, tested against a live writer). Safari awaits macOS.
- [ ] How CrowdStrike and Defender for Endpoint (macOS, Linux) react to reading history
      files; Apple notarization plan.
- [x] Per-installation device salt (`/local-host/signatures`).
- [ ] Per-computer upload credential (Phase 2).

## Phase 1: one-off scan of past AI use

Status (2026-11-12): working end to end on Linux and macOS. Both computers are scanned into
the public preview (https://62.169.20.185) and shown with real data.

- [x] Scanner crate `tally-host-sensor`: browser history (Chromium family, Firefox, Safari)
      read in memory with write-ahead-log replay; installed apps; editor and browser
      extensions; the account's own AI processes; loopback model servers; model folders; MCP
      configuration. Coverage gaps are reported per collector and browser.
- [x] Server: `/api/v1/tally/local-host/signatures`, `/local-host/snapshots` (members may
      scan their own computers) and `/local-host/self-scan` (administrators, native installs
      only). Snapshots are bound to their source ID and checked against issued signatures.
      Browser AI use is written to inventory only, never to the event store.
- [x] `browser_visit` evidence state; browser visits are attributed to the scanning account.
- [x] Registry 2026.11.1 adds Claude, Gemini, Google AI Studio, NotebookLM, Microsoft
      Copilot, Perplexity, Le Chat, Grok and Meta AI as browser products.
- [x] `tally scan` / `tallyd cli scan` with the one-time consent prompt, `--dry-run`,
      `--json`, `--label`, a terminal summary and a private local receipt.
- [x] Console: **Scan a computer** on the empty Overview and on Connectors, with one-click
      self-scan and the list of scanned computers.
- [x] Run on macOS (see "Handover: macOS" below).
- [x] Running, Installed and Files on disk are separate states. Only what the scanner saw
      running (a process, a model server, a model the server reports loaded) is Running; it
      has a green badge, sorts first and leads a computer's related items. Installed apps and
      extensions stay Installed; model folders and models a server only lists are Files on
      disk. Scanned computers are not described as hostname-matched.
- [ ] Limit members to their own computers (today scanned computers follow existing
      inventory permissions).
- [ ] Publish the `tally` client on its own, signed and notarized, so laptops do not need
      the server binary. The console currently shows `tallyd cli … scan`.
- [ ] Browser extension catalog is small (Grammarly only); add verified extension IDs.
- [ ] Commit the end-to-end browser test (today it is a scratch Playwright script: reset an
      empty install, press **Scan this computer**, expect a populated Overview).
- [x] CHANGELOG entry.
- [ ] A `tally scan` section in `docs/terminal.md`.
- [ ] The installer's final screen should point to **Scan this computer**.

Verified on Linux: a fresh installation shows nine real AI items about one second after
**Scan this computer** (browser use of ChatGPT, Claude, Gemini, Perplexity and Grok from
Chromium history; Claude Code and Codex running; Ollama installed and serving a model).

Verified on the preview (2026-11-12), Linux VM `vmi2805702` through **Scan this computer**:
15 items. Running: Ollama server, Claude Code, Codex. Installed: Ollama, the Claude Code and
Codex VS Code extensions. Files on disk: eight Hugging Face models and `hermes3:latest` in
Ollama (listed, not loaded, which `ollama ps` confirmed).

## Handover: macOS

**Verified on 2026-11-12** on an Apple silicon MacBook Pro (macOS 26.5.2), with the client
cross-built on Linux (`scripts/build-macos-client.sh`) and run over SSH, first against a test
server through an SSH reverse tunnel, then directly against the public preview over HTTPS.
On the preview the Mac shows 31 items: four Running (ChatGPT desktop, Claude Desktop, Claude
Code, Codex), six Installed, 18 Files on disk and three browser products (Perplexity, last
used in August, is outside the 30-day activity window):

- A 1.1-second scan uploaded 32 records: Chrome history (Claude on 17 of the last 30 days,
  Gemini 9, ChatGPT 10, Perplexity in August), ChatGPT, Claude and Codex apps from
  `Info.plist`, Copilot, Copilot Chat and Cline in VS Code, ChatGPT desktop, Claude Desktop,
  Claude Code and Codex running, and 18 Hugging Face models. Nothing URL-shaped was sent.
- Safari history was readable over SSH (sshd holds Full Disk Access there). A Terminal
  session without Full Disk Access should report Safari as `access_denied`; not yet tried.
- On this Mac, ChatGPT.app and Codex.app both report bundle ID `com.openai.codex`; Codex is
  now a name-only software signature (signatures 2026-11-12.1).

**Building for the Mac.** `scripts/build-macos-client.sh /path/to/MacOSX.sdk` builds the
client with clang-18 and ld64.lld; copy the SDK from the Mac's Command Line Tools first (the
script header shows how). The binary is ad-hoc signed by lld and runs on Apple silicon; it is
not notarized, so a downloaded copy needs `xattr -d com.apple.quarantine`.

**Still to check on a Mac:**

- Safari from Terminal with and without Full Disk Access.
- Arc, Edge or Brave while open (only Chrome had history on the test Mac).
- Ollama or LM Studio serving models (neither was installed).
- MCP servers in Claude Desktop, Cursor and VS Code (the test Mac had none configured).
- **Scan this computer** from a native macOS install (LaunchAgent `tallyd`).
- EDR behaviour when reading `History` and `History.db`.

**Inventory UX found on the Mac:**

- [x] Local models have their own surface, and model files are Files on disk, not
  installed apps. Still open: group many model files (18 here) per store into one row.
- A running app and the same installed app (Claude Desktop, ChatGPT) are separate rows;
  fold them when they come from one local-host source.
- Empty browser collectors (installed browsers without history) are listed as complete with
  `examined: 0`; omit them from the terminal summary's coverage line.
- Fixed (2026-11-13): browser visits are dated at noon of the last active day and sorted
  after Installed and Files on disk rows stamped with the scan time. The inventory now lists
  rows with activity in the window (running, browser, network, process) before rows that are
  only installed, configured or on disk, newest first within each group.
- Installed apps and running processes are matched by different signature sets, so the
  installed Ollama app and the running Ollama server are separate rows.
- An Ollama model only listed is Files on disk; LM Studio, vLLM and llama.cpp do not say
  which listed models are loaded, so theirs are never Running. LM Studio's `/api/v0/models`
  reports a `state` and could be used.
- Inventory written by an earlier projection is not rewritten when the projection changes.
  For the preview, this VM's old rows were removed in ClickHouse (backup table
  `backup_local_host_vm_20261112`) and the computer rescanned.

## Phase 2: live mode by default

Status (2026-11-12): watching works end to end on Linux (client and native self-scan) and
on macOS (client in the foreground). Verified against a test server: a test process named
`aider` appeared as "+ Running now: Aider" within one 15-second round and, once it exited,
as "- Running now: Aider" and **Not running now** in the inventory, on both the Linux VM and
the Mac; unchanged rounds sent only heartbeats; **Stop scanning** stopped both the client
watcher and the server's self-watch at their next round. Not yet verified: `--install` as a
running service on either OS.

Verified on the public preview (2026-11-13, a8e32f3): the Linux VM and the Mac each minted a
credential on their first upload and are listed as **Live** under Scanned computers. The
`aider` test process was picked up by both watchers within 15 seconds and shown as Running;
after it exited, both watchers reported it gone at their next round and the inventory showed
**Not running now** about 25 seconds later, once the server had processed the snapshot. A
watcher started with `nohup` on the Mac kept running after its SSH session closed.

- [x] `tally scan` keeps watching after the first scan; `--once` exits; `--watch` / `--live`
      are accepted for scripts and the service. Each round (`--interval`, default 60 s,
      15–3600) rescans and sends a snapshot only when `LocalHostSnapshot::findings_key`
      changes (records plus collector coverage, not run ID, time or examined counts),
      otherwise `POST /local-host/heartbeat`. The terminal prints what started and stopped.
- [x] Per-computer credential (`tlh_` + 32 random bytes): minted by the signed-in client
      after its first upload (`POST /api/v1/auth/local-host/credentials`), stored as a
      SHA-256 hash in `tally_local_host_credentials` (tallyd auth migration 0004), one
      active per source. It may only `GET /local-host/signatures` and `POST` snapshots and
      heartbeats for its own source (`LocalHostUploadScope`); it stops working when revoked
      or when the source is deleted. Audited as `local_host.credential_issued` / `_revoked`.
- [x] Liveness: heartbeats set `last_poll_at`; snapshots set `last_source_at`. Running
      evidence older than its source's latest snapshot is shown as **Not running now**
      (`stopped`). The scanned-computers list shows **Live** (checked in within 3 minutes)
      or "Last seen …", and **Stop scanning** (revoke) for computers being watched.
- [x] Native self-scan: **Scan this computer** also records a credential for the server's
      own computer; tallyd's job loop rescans it every 60 s while that credential is
      active (`apps/tallyd/src/self_watch.rs`). Stop scanning ends it.
- [x] `tally scan --install` / `--uninstall`: systemd user unit `tally-scan.service`
      (`Restart=on-failure`) or LaunchAgent `ai.godel.tally-scan` (`KeepAlive` on failure
      only). A revoked credential exits 0, so the service does not restart.
- [ ] Run `--install` for real on Linux and macOS (blocked in this session: installing a
      persistent service needs the user's approval).
- [ ] Keep the credential in the OS keystore (Keychain, Secret Service) instead of a
      private file.
- [ ] Pause and resume: the heartbeat returns `paused` when the source's health is paused
      and the watcher then stops sending snapshots, but the console has no pause control
      for scanned computers yet.
- [ ] Connections of known AI apps from the OS connection table (no administrator rights).
- [ ] Show liveness in the TUI.
- [ ] A computer that was not live for a long time still shows its last Running items as
      Running; consider "Running at last scan" once a computer is no longer live.
- [x] Members must prove the computer to mint its credential: the device key and account
      sent with the request must hash to the source ID, as for uploads. Otherwise knowing a
      source ID would let a member revoke another computer's credential and send heartbeats
      for it. Administrators may mint for any scanned computer (the console does so for the
      computer Tally runs on).

## Phase 3: opt-in packet capture (`--capture`)

DNS queries and TLS server names (including HTTP/3), attributed to processes, in memory only.
Linux uses eBPF or pcap; macOS uses BPF. Recorded as `dns_query` and `http_metadata` evidence.
Encrypted Client Hello and encrypted DNS appear as coverage gaps.

## Phase 4: Windows

- Windows build of the `tally` client. `scripts/build-release.sh` builds only Linux and macOS.
  Cross-checking from Linux stops at `aws-lc-sys`, which needs a C cross-compiler
  (`x86_64-w64-mingw32-gcc`); build on a Windows runner or with `cargo-xwin`.
- Collectors for Windows paths, the uninstall registry keys and the TCP table with process IDs.
- Background service as a scheduled task at logon; credential in DPAPI.
- Authenticode signing and a Defender check.
- Packet capture needs a decision between an Npcap OEM licence and ETW DNS tracing, which
  requires administrator rights.

## Phase 5: fleet rollout

Enrollment tokens, signed packages for MDM (pkg, msi, deb), auto-update, an administrator
policy in place of the per-user prompt, and device-scoped permissions.

## Risks

- Browsers lock history files and keep recent visits in a write-ahead log, so both are
  copied into memory; some visits appear after a short delay.
- EDR products may flag a process reading browser history. Signing and the published file
  allowlist must be ready in Phase 1.
- Safari history needs Full Disk Access; it is reported as a gap otherwise.
- Browser coverage is not complete: AI built into ordinary sites (Notion AI, Gemini in Docs,
  Copilot in Office) uses the same domains as the base product, private windows leave no
  history, and sites that call AI providers from their own servers are invisible to the
  computer.
