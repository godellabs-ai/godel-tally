# Passive MCP discovery and governance

Tally reads existing connector telemetry. It does not probe MCP servers, call `tools/list`,
install workstation agents, or collect tool arguments, results, schemas or credentials.

## Evidence and identification

| Evidence | What it establishes | What it does not establish |
| --- | --- | --- |
| Catalog contact | DNS/SNI or HTTP contact with a reviewed endpoint | MCP negotiation, a tool call, or a model |
| Path heuristic | A connector reported an MCP-shaped URL | Confirmed MCP |
| Configuration | A server or tool was declared in an existing source | Execution or a request actor |
| Process signature | EDR reported an exact catalog container image or bounded MCP process signature | Tool invocation, success, or contents |
| Protocol | Source reports an MCP method | A particular tool if its name is absent |
| Tool call | Source reports a `tools/call` and tool identifier | Successful completion or the operation's contents |
| Tool denied | Source reports a tool request denied before dispatch | Execution |

`registry-data/mcp-catalog.json` is a dated snapshot of Docker's published MCP catalog.
It includes the top 100 packaged servers by the catalog's Docker image pulls, plus 77
published remote servers. Pulls are an adoption proxy, not a global MCP popularity ranking.
Each entry records a source URL, exact images/endpoints and its metric where available;
the snapshot records the upstream SHA-256. Reproduce it with
`python3 scripts/update-mcp-catalog.py /path/to/catalog.yaml YYYY-MM-DD` (PyYAML required).
Review the diff before accepting an updated snapshot.

DNS/SNI recognition is restricted to exact, dedicated MCP hostnames. HTTP matching uses
the reviewed host and path boundary. `allowHosts` is never imported as MCP endpoints:
an MCP server's call to `api.github.com` does not turn GitHub's REST API into an MCP server.
Unknown servers remain discoverable through explicit protocol, configuration or EDR
evidence; they do not need a catalog entry. Local `stdio` tools require EDR/configuration
or gateway telemetry and cannot be inferred from ordinary encrypted network traffic.

## Registry and canvas

Open **AI Registry → MCP** (`/registry?tab=mcp`). The server list includes catalog entries
and uncatalogued discoveries; **Discovered only** restricts it to retained observations.
**Reported tools** shows tool identifiers supplied by telemetry. The catalog is never
expanded into an invented list of tools installed in an organization.

MCP starts in **Authorization Queue**. An admin can sanction or unsanction a server;
tools inherit that decision. An explicit tool override wins in either direction,
including approval on an unsanctioned server. Clear the override with **Inherit server**.
Decisions are installation-scoped, survive restarts, update current and historical
event statuses immediately, and are audited. Authorization Queue, sanctioned and
unsanctioned filters use the same rules in PostgreSQL, memory and ClickHouse.
Tally records governance; the existing gateway or security system enforces access.

The overview expands into MCP server → reported tool nodes beneath the existing caller
and device evidence. Click a node to inspect source evidence, or open an event to review
its server/tool decision. Missing users and callers remain unknown. A consumer group or
MCPX consumer tag is not treated as a human identity.

## Sources and fit

| Source | Tally intake | Infrastructure fit and limits |
| --- | --- | --- |
| Existing DNS, proxy, EDR, Cato and Kubernetes connectors | Reviewed remote endpoints; existing process/configuration signals; exact catalog images | Broad existing coverage. Network contact alone cannot reveal tools or local stdio traffic. |
| Cloudflare MCP Portal logs | Native JSON/NDJSON `Datetime`, `ServerID`, `ServerURL`, `Method`, `ToolCallName`, `UserEmail` | Cloudflare One / remote MCP. Portal Logpush is plan dependent. Separate from AI Gateway's LLM model logs. |
| Kong MCP audit logs | Native File/HTTP Log `ai.mcp.rpc` and denied `ai.mcp.audit` tool entries | On-premises, VPC or Kubernetes. Enable statistics/audits; payload logging is unnecessary. Server ID or service ID is required when no upstream identity is exported. |
| Lunar.dev MCPX audit logs | Native JSONL `tool_used` and `target_server_added` | Docker/Kubernetes MCP proxy. Arguments are discarded. Consumer tags are recognized client hints only. Aggregate Prometheus counters cannot identify individual calls or users. |
| Docker MCP Gateway | `docker_mcp_inventory_v1` metadata projection of existing configuration | Workstations and containers. This is configuration import, not an undocumented native audit-log adapter or a tool execution detector. |

All four adapters have fixture coverage. [Local gateway verification](mcp-local-verification.md)
also exercised MCPX 0.4.55 native audit ingestion and Docker MCP Gateway's remote-server
mode with configuration projections. Kong 3.14.0.16 passed ordinary proxy traffic, but
its native MCP plugin requires an AI license and remains unverified. Cloudflare MCP
Portal still needs a real account/export. Version-specific fields outside these
contracts are discarded, not guessed.

Primary references:

- [Cloudflare MCP Portal Logpush fields](https://developers.cloudflare.com/changelog/post/2026-02-27-mcp-portal-logpush/)
- [Cloudflare's protocol detection and network coverage limits](https://blog.cloudflare.com/mcp-security-updates/)
- [Kong MCP audit log reference](https://developer.konghq.com/ai-gateway/ai-audit-log-reference/)
- [MCPX audit events](https://docs.lunar.dev/mcpx/audit_logs)
- [MCPX metrics](https://docs.lunar.dev/next/mcpx/metrics/)
- [Docker MCP catalog entry specification](https://github.com/docker/mcp-gateway/blob/main/docs/server-entry-spec.md)

## Import and continuous collection

In **Connectors → MCP servers & gateways**, choose the appropriate MCP source and import
an authorized JSON/NDJSON export. Fixture examples are in `testing/fixtures/mcp/`.
For a Docker configuration projection, emit one JSON line per configured server:

```json
{"schema_version":"docker_mcp_inventory_v1","observed_at":"2026-10-26T10:00:00Z","server":"playwright","image":"mcp/playwright:latest","tools":["browser_navigate"]}
```

For continuous delivery, use the existing authenticated collector receiver and log
forwarder. Supported adapters are `cloudflare-mcp`, `kong-mcp`, `mcpx`, `docker-mcp`.
Use `tallyd collector receive --help` for the installation ID, connector ID,
pseudonymization key, API destination and authorization environment references.
The receiver's `/ingest` accepts bounded JSON/NDJSON, supports gzip, requires
authorization, and validates the export before forwarding it to Tally's existing import
boundary. Both stages normalize in memory; only content-free observations are persisted.
Source forwarding is configured in the existing telemetry system. Tally does not assume
an undocumented gateway pull API or write gateway policies.

MCP policies are included in registry-decision counts, deletion and upgrade/adoption
fingerprints. Deleting telemetry does not silently revoke a saved policy: unobserved
policy entries remain visible in the registry until an admin clears them.
