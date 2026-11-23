# Changelog

## Unreleased

- Recognise DNS and proxy contact with Amazon Bedrock: registry 2026.11.2 adds an Amazon Bedrock provider (the same `aws-bedrock` provider as Bedrock cloud usage) and the Bedrock Runtime API with the exact regional `bedrock-runtime` and `bedrock-runtime-fips` hostnames from AWS's endpoint list. Route 53 lookups of `bedrock-runtime.us-east-1.amazonaws.com` were not shown as AI. Other `amazonaws.com` hosts, the Bedrock control plane and unknown regions are not matched.
- Record an AWS AgentCore runtime that AWS reports as `CREATE_FAILED` or `UPDATE_FAILED` with the new SaaS resource status `failed` ("Reported failed" in the evidence drawer) instead of plain "configured". `failed` is added to the observation and OpenAPI schemas; observation schema version `1.0.0-alpha.14`. Existing stored inventory is unchanged.
- Name managed cloud AI resources by service, kind and region ("Vertex AI endpoint · us-central1", "Azure OpenAI deployment · eastus2", "Amazon Bedrock model · us-east-1") instead of "Managed AI resource". Customer-chosen display names are still not collected. Resources recorded before this change keep their old label until they are next polled.
- Say on AWS VPC, Google Cloud VPC and Azure VNet flow-log connections that flow logs carry only IP addresses and cannot name AI services on their own, and that a DNS or proxy source lets Tally name the destinations. A healthy flow-log connection with no AI found no longer looks like proof that there is no AI traffic.
- Name a Kong MCP server by its Kong service name (for example `mcp-github`) instead of the raw `ai.mcp.mcp_server_id` UUID when the server is not in the MCP catalog. The server ID stays its identity, and event IDs are unchanged, so logs imported before this change are still recognised as duplicates.
- Locate Route 53 Resolver lookups at the EC2 instance the log names (`srcids.instance`): such a row now reads "AWS instance at 10.100.12.41" and is one device, instead of "10.100.12.41 (source address, not a unique device)". The instance ID itself stays pseudonymized and is never shown; lookups without an instance are still shown as a source address.
- Accept Route 53 Resolver query-log records whose `srcport` is a numeric string (`"47943"`) as well as a number; a string rejected the whole file. AWS's field reference does not say which form exports use. Non-numeric, zero and out-of-range ports are still rejected.
- Say why an imported JSON or NDJSON record was rejected: "record 2 is malformed: missing required field event_id", "unknown field user_email", "a field has the wrong type", "a field has an invalid value (for example a timestamp that is not RFC 3339)", or, for a CSV file, that the record is not JSON and only JSON or NDJSON is accepted. Only the record number and field names are shown, never a record's values. The error code is unchanged.
- Open an AWS or Google Cloud connector saved with keys in the keys mode when editing it. The edit form chose "VM service account" because these credentials are secret and never returned; the connector configuration now says how it authenticates (`credential_mode`, from the names of the saved credentials only, never their values). The AWS collector identity option is labelled "Collector IAM identity". Saved keys were and are kept when the secret fields are left blank.
- A managed-cloud model call the provider rejected (for example a Bedrock call AWS denied) is no longer counted as AI usage: it is recorded as contact with the service, and drawn as an observed connection instead of a call. A connection card whose source re-reads a window on every poll (CloudTrail's last hour) now says how many of the records read were new, so 6 calls read on 12 polls show as "72 records read · 6 new" instead of "72 records".
- Show an Azure OpenAI or AI Foundry resource in its real region. The region typed into the connector form (default `eastus`) was stamped on every deployment, so an account in `eastus2` showed as `eastus`. The collector now reads the account's own location (with the already documented `Microsoft.CognitiveServices/accounts/read`) and uses it; if it cannot be read, the configured region is kept as before.
- Read the Splunk-style Zscaler NSS web field names: `datetime` (the NSS default text time, read as UTC/GMT, the NSS feed default), `user`, `ClientIP`, `hostname` and `clientpublicIP`. Such a record was rejected for a missing `time`, or lost the user's email and source IP when `time` was added. Tally's own names still win when both are present. These names come from public NSS documentation and have not been checked against a real tenant export.
- List an AI agent once per device when an endpoint source reports both its process starts and a sighting of it running (for example Claude Code in a Defender network event). These were two Overview rows; they are now one, with every start and sighting kept as evidence. Agents on a workload such as n8n are not folded by name.
- List an installed AI product once per device in Overview. Device inventories (Intune, Jamf, Iru, Addigy, the local-host scan) report each app version or record separately, so a Mac that had updated Claude showed "Claude" three times; the versions are now one row whose evidence keeps every version.
- Name a device by its inventory name when it has no valid hostname. An Intune Mac named "Alice’s MacBook Pro" (spaces and an apostrophe are not allowed in a hostname) was shown as "Unresolved endpoint"; it now shows its Intune name. The name is a label only and never used to match or merge devices.
- Keep browser use of known AI products from sources that send URLs. Zscaler and Palo Alto mark every web record as checked, and a visit to chatgpt.com, claude.ai, gemini.google.com or copilot.microsoft.com that is not a model API call was discarded, so these sources showed only API traffic while a plain proxy log showed the browser use. Such a visit is now kept as network contact (never as a model request), the same as from a proxy. A checked record to a host that is not a known AI product is still discarded.
- A Microsoft Defender EDR connection that has polled for an hour (at least 12 polls) without reading a record now says so on its card and suggests checking device onboarding and the Defender for Endpoint Plan 2 licence. Advanced hunting returns no device data under Defender for Business or Plan 1, so "healthy, 0 records" no longer looks like "no AI activity".
- Recognise Fireflies.ai and Microsoft's Teams app named "Copilot" (also "Microsoft 365 Copilot") in Teams, Entra, Google Workspace and Okta application inventories. A Teams tenant with both installed had matched none of its 337 installed apps. OAuth signatures are now version 2026-11-23.2.
- Recognise Otter.ai (an AI meeting notetaker) in Entra, Google Workspace, Okta and Teams application inventories, by its exact name or the `otter.ai` domain. OAuth signatures are now version 2026-11-23.1.
- Stop showing a SaaS-inventory or OAuth connector as healthy while its source refuses access. When the latest attempt of every collected scope was refused (for example AWS AgentCore with a key that AWS rejects), the connector is in error with `source_access_denied`; when only some scopes were refused it keeps its health and the card says that part of the data is missing (`source_partial_access_denied`). The rule reads each scope's latest attempt, so the card recovers on the next complete poll, and applies to Teams, GitHub, AgentCore, Vertex Agent Engine, Entra, Google Workspace and Okta alike.
- Say why a cloud or SaaS connector failed. A failed AWS, Azure, Google Cloud or SaaS-inventory pull now stores a classified reason instead of only `cloud_*_pull_failed` / `saas_collection_failed`: `source_credentials_rejected` (for example AWS `SignatureDoesNotMatch` or Entra `AADSTS7000215`), `source_permission_denied`, `source_resource_not_found`, `source_rate_limited` or `source_unreachable`, and the connection card shows a sentence for it. The reason comes from the HTTP status or the provider's error code only; no response body, secret, token or key ID is stored or shown. Failures that cannot be classified keep their earlier code.
- Add `tally scan` (also `tallyd cli scan`) and **Scan this computer** in the console to find AI on a macOS or Linux computer without configuring a connector: AI products used in the browser over the last 90 days, installed AI apps and editor extensions, running AI agents, local model servers and model files, and MCP configuration. Browser history is read in memory and reduced on the computer to registry products and active days; no URL, title or visit time leaves the computer, and browser use is stored as inventory only, never as events. Scanning asks once for consent, `--dry-run` shows the exact upload, and a private receipt of each upload is kept locally. See `docs/local-host-privacy.md`.
- `tally scan` keeps watching after the first scan and sends only changes, with a heartbeat otherwise; `--once` exits, and `--install` / `--uninstall` manage a systemd user service or macOS LaunchAgent. Watching uses a credential bound to that computer, which can only send its scans and is revoked by **Stop scanning** in the console. **Scan this computer** keeps the server's own computer watched every minute. The console shows each scanned computer as Live or when it was last seen, and items no longer running at the latest scan as Not running now.
- Add Running, Files on disk and Browser visit evidence and a Local models surface to the AI inventory. Only what a scan saw running (a process, a model server, or a model the server reports loaded) is Running, shown with a green badge and listed first; installed apps stay Installed, and model folders and models a server only lists are Files on disk.
- List AI inventory rows with activity in the time window (running, browser use, network contact, process starts) before rows that are only installed, configured or on disk, newest first within each group. Browser use is no longer buried under a computer scan's installed apps and model files. Page cursors carry the full sort key; cursors from earlier versions are rejected as invalid.
- Add passive MCP server/tool discovery, a dated catalog covering 100 packaged servers by Docker pulls plus 77 remote servers, dedicated MCP registry controls, inherited server decisions with tool overrides, and matching Authorization Queue filters and canvas nodes. Add Cloudflare MCP Portal, Kong and MCPX log adapters plus Docker configuration projections for file and continuous collector ingestion. Preserve content-free evidence and label fixtures separately from live gateway verification.
- Fix the Tally command line and terminal UI being unable to reach a default install on macOS: the generated HTTPS certificate was valid for 10 years, which macOS's certificate verifier rejects. Generated certificates are now valid for 397 days and replaced automatically when Tally starts (30 days before they expire, or at once if an older 10-year self-signed one is found). Your browser asks you to accept the new certificate once. Certificates you supply yourself, or that your own CA issued, are never replaced.
- Remove internal operating notes from the README and the internal local-host planning document from the repository, take real names and test keys out of fixtures, and add `make scrub-check` (part of `make check`) so they stay out. Contributor test commands now live in `CONTRIBUTING.md`.
- Make `make audit` pass: update the zstd, rustix and quinn crates, document the three remaining Rust advisories in `deny.toml` and `.cargo/audit.toml` with reasons and a review date, allow BSD-2-Clause, and update the development-only minimatch dependency so `npm audit` reports nothing.
- Stop mounting the Docker socket into the default Compose stack. Upgrading to Gödel Gate from the console is now opt-in through `docker-compose.gate-upgrade.yml`, and the application container runs with a read-only root file system, no extra privileges and a minimal capability set.
- Send `Retry-After` on every sign-in 429 (the per-account pause had none), and record failed sign-ins and throttling in the audit log (`auth.sign_in_failed`, `auth.sign_in_throttled`, `auth.request_throttled`) with the client address and an email hash, never the email or a password, at most one entry per kind, address and email every five minutes.
- Page the audit log and the findings list: `GET /api/v1/tally/audit` accepts `limit`, `cursor`, `actor`, `action`, `since` and `until` and returns `next_cursor`; `GET /api/v1/tally/findings` accepts `limit` and `cursor`. The Audit page has a Load older events button.
- Replace `script-src 'unsafe-inline'` in the Content-Security-Policy with the SHA-256 hashes of the console's inline scripts, computed from the embedded export at startup.
- Keep Tally running when PostgreSQL becomes unreachable: the connector worker now logs the failure and retries with backoff (5 s doubling to 1 minute) instead of stopping the process, so the API answers 503 and recovers by itself when the database returns.
- Give an installation in a custom `TALLY_HOME` its own service name (`TALLY_SERVICE_SUFFIX`), so installing a second copy no longer stops or replaces the service of the first; the installer and uninstaller read the saved name, and an existing installation keeps its names.
- Document the loopback upgrade listener (`TALLY_UPGRADE_BIND`, default `127.0.0.1:8789`) with the other local ports, and make the startup error name the port and the setting when it cannot bind.
- Say which address to use when the console is opened at an address other than `TALLY_URL` ("Invalid request origin. Open Tally at https://localhost:2357 (this page is at ...)") instead of a bare "Invalid request origin".
- Say that saved email settings cannot be decrypted when `TALLY_SECRET_KEY` has changed, and that a database written by a newer Tally needs that newer version, instead of generic errors.
- Replace the outdated "no tagged releases" statement in `SECURITY.md` with a supported-versions table.
- Make the database-backed tests runnable and gated: `make test-integration` runs the 54 runnable ignored tests against disposable PostgreSQL 18 and ClickHouse 26.9 containers, two stale assertions were repaired, the ClickHouse database variable of the software-inventory test is split (`TALLY_SOFTWARE_TEST_CLICKHOUSE_DATABASE`), and a GitHub Actions workflow (`.github/workflows/ci.yml`, actions pinned to commit SHAs) runs format, lint, tests, integration tests, the scrub check, deployment tests, the dependency audit and the secret scan.
- Console accessibility: a "Skip to main content" link is the first tab stop, text colours of the violet, green and red tokens and the white-on-violet buttons and chips were darkened to meet 4.5:1 contrast, the in-text "What is read and sent" link is underlined, a failed sign-in moves focus to the error message, and members no longer see the invitation form on Users or the Upgrade item in the navigation.
- Refuse invitation and sign-in email addresses that contain markup or characters outside the usual address set (for example `<script>@example.test`), and set the password-reset link expiry with the database clock that also checks it.
- Print only a page's content: the sidebar, header, navigation and buttons are hidden and the page is no longer clipped to the window when printing.
- Document the `/api/v1/tally/metrics` endpoint and its current limits in the README.
- An import whose connector is deleted while it commits now answers 409 `import_target_deleted` (retryable) instead of 503 `dependency_unavailable`.
- Imports clamp observation times more than 10 minutes in the future to the import time, so a log line dated years ahead can no longer pin "last used" or outlive retention, and reject observation times before 2000 with `import_time_out_of_range`.
- Update Next.js and eslint-config-next to 16.4.6, which fixes a published information-disclosure advisory (GHSA-mfr8-8qww) that made `npm audit` fail again and that the Next.js build reported.

## [0.1.6] - 2026-10-27

- Continue Tally-to-Gate upgrades across newer, older, equal, and unknown database schema versions. Initialize Gate's own schema, transfer compatible data, and report skipped records and incomplete account or registry transfers without blocking cutover. Retain source data and the full backup; registration, credentials, TLS, and service health checks remain required.
- Use clear data-transfer notices and progress messages throughout the upgrade UI and logs.
- Add SCIM directory provisioning and resource identity associations for supported endpoint, cloud, and SaaS sources, with scoped evidence and migration coverage.
- Improve installation startup and runtime downloads, account forms, provider icons, and Overview navigation.
- Withdraw Native Scanner from Connectors and remove its Rust execution engine, scan APIs, startup recovery, and evaluation-data generation pending a redesign. Preserve historical evidence and database migrations; retire unfinished legacy jobs during upgrade.
- Colour application log levels and add `TALLY_LOG_COLOR=auto|always|never`, respecting `NO_COLOR`. Containers default to coloured text even without a terminal; `TALLY_LOG_FORMAT=json` retains structured output without colour codes. Document native systemd viewing with `journalctl -o cat`.

## [0.1.5] - 2026-10-25

- Add source-reported activity attribution and identity correlation for supported endpoint, gateway, and managed-device sources, with migration and replay coverage.
- Update the embedded registry to 2026.10.1 and simplify the console around Overview findings, removing the separate inventory API and screen.
- Support UI-driven container upgrades to Gödel Gate with Docker CLI/Compose and PostgreSQL clients in a slim Debian application image.
- Validate normalized sign-in return URLs so tabs, newlines and backslashes cannot redirect to another site.
- Handle expired sessions consistently on account reads and mutations, retaining the full return URL. Incorrect current-password submissions now return HTTP 400 rather than the HTTP 401 reserved for an expired or missing session on protected account routes.
- Retry temporary current-user lookup failures and recover admin navigation without a reload.
- Enforce the throttle's 50,000-entry limit, preserve existing failure pauses, and bound cleanup frequency. At capacity, refuse new clients and pause clients whose failed attempts cannot be tracked.
- Repair the scheduler integration fixture and replace the obsolete entity-graph integration test with current finding-attribution replay, source-context and rollback coverage.
- Throttle sign-in per client address instead of locking accounts after five failures. Five failed attempts for one email pause that address/email pair, and 30 failures across emails pause the address. Failure windows last 15 minutes from the first failure. Credential endpoints share a burst budget of 20 requests per address, replenished at 20 per minute. Users behind a reverse proxy or shared NAT share these limits. The account-wide lock remains as a backstop after 50 consecutive failures.
- Make every sign-in attempt cost one password verification, so response time no longer reveals whether an account exists or is locked.
- Refuse passwords made of fewer than four distinct characters, common passwords, and passwords containing the account's email address. Length limits count characters, as the message says.
- Invitations choose a role, Member or Administrator, and administrators can change a user's role. Tally refuses to demote or disable the last enabled administrator. Administrators can list pending invitations and revoke them, and re-inviting an address revokes its earlier link.
- Record the signed-in user as the actor on audit entries instead of `local_operator`. Sign-ins, account lockouts, registrations, invitations, role, name, password and reset-link changes, user enable and disable, email settings and data deletions are now audited. Deleting audit logs leaves a record of the deletion.
- Check the session and role on account routes before reading the request body, so anonymous callers no longer see request formats.
- Send `Content-Security-Policy`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` and `Cross-Origin-Opener-Policy` on every response, and HSTS for HTTPS origins with a real host name.
- Refuse connector URLs that point at link-local or instance-metadata addresses. Private and loopback addresses remain allowed for self-hosted sources.
- Serve the console's "page not found" page for unknown URLs instead of an empty response.
- Return to sign-in when a session ends while the console is open, then back to the same page. Pages a member cannot open say that administrator access is required instead of suggesting a connection problem.
- Fix updating a running macOS installation: the installer now waits for launchd to remove the previous service before starting the new one, instead of leaving Tally stopped.
- Stop ClickHouse logging DNS errors when the machine's host name does not resolve; existing installations are updated on the next installer run.
- Return `422 import_empty` for an empty import instead of `413`.
- Accessibility: name the Registry selection checkboxes, return focus to the control that opened a dialog, raise the active Connectors badge contrast to WCAG AA, fix the Connectors heading order, label the invitation email field, and use 12px minimum text in the Overview diagram.
- Say in standalone Registry copy that decisions are recorded, not enforced. Return the current session (or null) in the uncached public authentication status response, removing the sign-in page's expected anonymous `/me` error. Stop polling after status loads; retain retries during outages.
- Fix Registry badge contrast in both themes and dialog focus restoration on repeated openings. Reserve the Overview loading message's space, enlarge remaining graph detail labels to 12px, and keep long invitation emails within the mobile Users layout.
- Add isolated browser accessibility and account-flow regressions, a real ClickHouse DNS-cache smoke test, and installer restart/configuration regression checks. Repair the web dependency lockfile for clean installs.
- Update Next.js to 16.4.2, `ctutils` to 0.4.5 (RUSTSEC-2026-0385), and Tokio to 1.53.3 (RUSTSEC-2026-0386).

## [0.1.4] - 2026-10-23

- Run the Tally image from `scratch` with a static musl binary and a CA bundle. Certificate generation, supplied-certificate validation, privilege dropping, and readiness checks are built into `tallyd`; no shell, curl, or OpenSSL is needed in the image. Existing data volumes and certificates are reused.
- Probe the internal HTTPS listener directly, independently of proxy settings, public DNS, and published ports, while still verifying the configured hostname and certificate. Report connection, TLS, timeout, and unhealthy-dependency errors in Docker health output. Allow an 8-second probe within a 10-second Docker timeout and a 30-second startup grace period.
- Keep container-to-database traffic out of HTTP proxies, preserving operator-supplied proxy exclusions for other destinations.
- Log startup progress through PostgreSQL migrations, registry loading, ClickHouse migrations, authentication setup, and listener startup. Use `docker compose exec tallyd /usr/local/bin/tallyd healthcheck` to diagnose readiness.

- Change the default HTTPS port from 8443 to 2357 for the installer, `make run`, Docker Compose, and Apple container deployments. Existing installations keep their saved port; Compose and Apple container deployments without `TALLY_URL` and `TALLY_PUBLISH_BIND` in `.env` move to 2357.

## [0.1.3] - 2026-10-22

- Deploy Tally fully in containers from the published `quay.io/godellabs-ai/godel-tally` image: download `docker-compose.yml`, create `.env`, and run `docker compose up`, with no Tally binary or source checkout. All settings, including generated secrets, live in `.env`.
- Run the same deployment with Apple container using `deploy/apple/tally-container.sh` and the same `.env`.
- Create a self-signed certificate in the container's data volume on first start, or use `tally.crt` and `tally.key` from the `tls` folder; the container drops root before starting Tally.
- Publish the linux/amd64 and linux/arm64 image with `make push-image`, packaging the cross-compiled release binary so no Rust code is compiled under emulation.
- `make docker-up` builds the image from a source checkout through `docker-compose.build.yml` and keeps its existing state directory.
- Publish a GitHub release with `make publish-release`: it builds or reuses verified archives for the current commit, tags it, uploads the four platform archives and `SHA256SUMS`, and checks the published files.

## [0.1.2] - 2026-10-22

- Resume interrupted PostgreSQL and ClickHouse downloads instead of restarting them. Each attempt continues from the data already received, a stalled connection is reopened, and rerunning the installer after a failure or Ctrl+C resumes the partial download.
- Download ClickHouse for Linux from ClickHouse's official package repository, `packages.clickhouse.com`, and fall back to the GitHub release. Every source must match the pinned SHA-256 checksum.
- Show how much of each database has downloaded and the current speed every 10 seconds.
- Stop in-progress database transfers when setup is cancelled, so a rerun never shares a partial download with a leftover transfer.
- Wait for the macOS service to finish stopping its databases before uninstall cleanup, instead of reporting that Tally is still running.
- Reject occupied private database ports when another service listens on all IPv4 addresses, including macOS where a loopback bind alone can miss that listener. Report the affected database and port before starting either database.

## [0.1.1] - 2026-10-21

- Keep fresh installations under `~/.godel-tally`, including configuration, scripts, application and database binaries, persistent data, logs, and certificates. Set `TALLY_HOME` to choose another root.
- Download pinned PostgreSQL and ClickHouse runtimes concurrently, verify SHA-256 checksums, and reuse cached runtimes. Default setup no longer needs Homebrew, apt/yum, Python, or sudo.
- Start private databases before Tally, wait for authenticated readiness, and stop the application and databases together. Detect crashed or unresponsive databases and let the user service restart the stack.
- Keep private databases stopped with `--no-start` and `--no-service`; support manual startup and Ctrl+C shutdown.
- Show seven colored setup stages with plain-language errors and recovery instructions; respect `NO_COLOR` and plain captured output.
- Preserve settings and data on reinstall, migrate owned legacy database service definitions, and refuse unsupported PostgreSQL major-version upgrades before changing the application.
- Retain downloaded runtimes on normal uninstall; remove owned runtimes and database data only with `--remove-databases`.

Private PostgreSQL downloads require macOS 15+ or Linux with glibc 2.36+ (for example Debian 12 or Ubuntu 24.04). Docker, Apple containers, and existing database modes remain available.

## [0.1.0] - 2026-10-21

Initial public release of Gödel Tally, the open-source AI discovery, inventory, and governance application.

- One executable with the HTTPS web console, authentication, API, connector worker, and registry embedded.
- Linux and macOS binaries for amd64 and arm64, with a checksum-verified installer and user services.
- Native PostgreSQL and ClickHouse by default; Docker, Apple containers, and existing databases are optional.
- Selectable HTTPS port, visible installation progress, and start/stop/restart instructions.
- Data-preserving uninstall, with optional removal of installer-owned databases, packages, and data.
- AI source connectors, individual activity findings, inventory relationships, provider/model governance, and evaluation data.
- Local accounts, invitations, password recovery, and configurable email delivery.
- Metadata-only discovery with encrypted credentials and configurable AI-log retention.
- Native Rust and Next.js development with live reload.
- Guided upgrade to Gödel Gate; Gate and its embedded Tally deployment require Docker.

Tally is alpha software. APIs, schemas, and operational behavior may change before 1.0.

[0.1.0]: https://github.com/godellabs-ai/godel-tally/releases/tag/v0.1.0

[0.1.1]: https://github.com/godellabs-ai/godel-tally/releases/tag/v0.1.1

[0.1.2]: https://github.com/godellabs-ai/godel-tally/releases/tag/v0.1.2

[0.1.3]: https://github.com/godellabs-ai/godel-tally/releases/tag/v0.1.3

[0.1.4]: https://github.com/godellabs-ai/godel-tally/releases/tag/v0.1.4

[0.1.5]: https://github.com/godellabs-ai/godel-tally/releases/tag/v0.1.5

[0.1.6]: https://github.com/godellabs-ai/godel-tally/releases/tag/v0.1.6
- A rejected import now says why: the 422 `import_invalid` response carries a `detail` such as "DNS import record 3 is malformed" (row or field only, never the content), and `docs/passive-network.md` states that the web import takes JSON or NDJSON records (not CSV) with `timestamp`, `producer` and `event_id`.
- Command line: a mistyped command or option now exits with status 2 and clap's own message (no doubled "Error: error:"), usage shows `tallyd cli`, every subcommand has help text, `decide provider|model` accepts a registry key or name (for example `openai`) as well as a UUID and shows the name in its confirmation, and common API codes such as `mcp_entity_not_discovered` read as a sentence that says what to run next. Output is always JSON; the default `--url` stays https://localhost:2357, the default install port.
- Keep the Findings payload proportional to what the page shows: `GET /api/v1/tally/findings` returns at most the first 25 endpoints, destinations, users, connectors, clients and workloads per finding with exact counts in `endpoints_total`, `users_total` and so on (a finding seen on 5,000 hosts used to add megabytes), and the new `GET /api/v1/tally/findings/{finding_id}` returns one finding with every row. The console loads the complete finding when its detail panel opens.
- Make event lookups by observation id cheap on large installations: a ClickHouse migration (`0004_event_lookup_index`) adds a bloom-filter skip index on `tally_ai_events.observation_id`, so each lookup reads a few granules instead of the whole installation. Existing data is indexed by a background mutation after the upgrade.
- Show evaluation data (and imports, scans and deletions) on the Overview at once: the grouped AI inventory is rebuilt on the next read after the estate changes instead of being served for up to five minutes, and the status chips add "+ N inventory only" for items no authorization decision applies to, so Sanctioned + Unsanctioned + Awaiting decision plus that note equal All.
- Start page: setup progress now comes from Tally's own state (a connected discovery source, a scanned computer, AI in the inventory, a sanctioned or unsanctioned decision) instead of links you clicked in this browser; step 2 is "Scan this computer" and opens that card on Connectors; members only see the steps they can act on; the first administrator lands on Start after creating the account.
- Fix the AI inventory and map failing with 503 "ClickHouse response limit exceeded" on very large estates: the estate is read in pages of 10,000 records along the table's sort key instead of one aggregation returned in a single response.
- Shed load instead of collapsing: at most four large reads (inventory, estate, activity, event stream) run at once; further requests wait up to three seconds and then answer `503 reads_busy` with `Retry-After`, so the cheap pages (overview, audit, connectors) stay fast while operators refresh heavy views. Estate reads also run with a bounded thread count in ClickHouse.
- Complete `specs/openapi.json`: it now lists the sign-in, account, invitation, email and scanned-computer routes, the upgrade proxy and `/api/v1/tally/metrics` (74 paths instead of 53), and every operation states the problem responses it can return (400, 401, 403, 404, 413, 415, 422, 429, 503) with the `ProblemDetails` body. Free-form request bodies are still described only as JSON objects.
- Stop the Settings and Connectors pages from jumping while they load: Settings fetches the directory and email settings together with the page data so the three cards render at their final size, and Connectors reserves the height of the scan card until it has loaded. Measured in Chrome: layout shift on Settings fell from up to 0.30 (desktop) and 0.59 (mobile) to 0.001 and 0, and on Connectors from up to 0.31 to at most 0.014.
- Make the API's rejections match its OpenAPI contract: a malformed path, query or JSON body, a wrong content type or an oversized body now answers with the same `application/json` problem body as every other error (with a `detail` naming the field) instead of axum's plain text; account routes document both that body and their own `{"error": ...}`; deletions are documented as 204; the credential list is documented as an array; account request bodies carry their real fields, UUID path parameters and name and role limits; an empty `cursor=` means no cursor on the audit log and findings.
