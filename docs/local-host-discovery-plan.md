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

Mapping to the existing model:

| Record | Observation kind | Evidence state | Surface |
| --- | --- | --- | --- |
| `installed_application`, `extension` | `software_inventory` | Installed | Device apps |
| `running_process` | `process_start` | Process start | Local agents |
| `model_server` | `scan_fingerprint` | Configured | Local agents |
| `model_artifact` | `software_inventory` (`match_basis: model_artifact`) | Installed | Local agents |
| `mcp_server` | MCP configuration, as in the Docker MCP projection | Configured | MCP |
| `browser_ai_use` | New inventory snapshot, PostgreSQL only | New: `browser_visit` | Network / browser |

## Phase 0: contracts and spikes

- [x] Upload contract with validation and tests (`local_host.rs`).
- [x] Generated schema `specs/local-host-snapshot.schema.json`, checked by `make schema-check`.
- [x] Privacy contract and threat model (`local-host-privacy.md`).
- [ ] Spike: read Chromium, Firefox and Safari history in memory on macOS and Linux, with the
      browser running (locked file, write-ahead log).
- [ ] Spike: how CrowdStrike and Defender for Endpoint (macOS, Linux) react to reading history
      files; Apple notarization plan.
- [ ] Spike: per-installation salt for device keys, and the per-computer upload credential.

## Phase 1: one-off scan of past AI use

1. **Scanner crate.** Collectors for browser history, installed apps, extensions, processes,
   loopback model servers, model folders and MCP configuration. No administrator rights.
   Fixed file allowlist for browser data. Each collector reports coverage, including
   access-denied gaps.
2. **Server.** `local_host` import adapter; `browser_ai_use` snapshot table in PostgreSQL;
   `browser_visit` evidence state; evidence wording such as "Edge on *Build laptop*: ChatGPT
   active on 18 of the last 30 days"; OpenAPI and capability specs; evaluation sample data;
   deletion coverage; member visibility limited to their own computers.
3. **Client.** `tally scan` with the consent prompt, a local preview of what will be sent,
   upload, and a terminal summary grouped by surface with a link to the console.
   `--dry-run` and `--json` print without uploading. Also available as `tallyd cli scan`.
4. **Native self-scan.** After the first administrator signs in, the console asks the same
   consent question; `tallyd` then scans its own computer. Container installs show the
   `tally scan` command instead.
5. **Console and TUI.** Empty Overview: "Scan this computer" (native) or "Scan your laptop"
   with commands per OS. Connectors hub: a **Computers** card listing scanned computers with
   last scan and coverage. TUI: `browser_visit` in the evidence filter, computers in Sources.
6. **Docs.** `docs/local-host.md`; update the "installs nothing on employee devices"
   statements in `passive-network.md`, the FAQ and the README.

Exit: on a fresh native install on a developer Mac, the AI inventory is populated within
about 30 seconds of consent. `tally scan` on a Linux laptop against a Docker install does the
same.

## Phase 2: live mode by default

1. `tally scan` continues watching after the first scan; `--once` exits; `--watch` or
   `--live` starts watching directly. Native installs run the self-scan on the connector
   scheduler every 30–60 seconds.
2. Polled without administrator rights: AI processes starting and stopping, model servers
   coming up or down, new browser history days, MCP configuration changes, and connections
   of known AI apps from the OS connection table. A snapshot is sent only when its content
   changes, plus a heartbeat for liveness.
3. `tally scan --install` registers a background user service (systemd user unit or
   LaunchAgent); `--uninstall` removes it.
4. Per-computer upload credential minted at first scan, scoped to that source, write-only,
   stored in the OS keystore, revocable from the console. Logins last 12 hours, so the
   watcher cannot use one.
5. Console and TUI: live indicator and "last seen live" per computer; pause and resume
   honoured by the watcher; "Stop scanning this computer" revokes consent and the credential
   and offers deletion.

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
