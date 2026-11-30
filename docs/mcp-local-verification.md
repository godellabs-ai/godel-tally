# Local MCP gateway verification — 27 October 2026

This run installed actual gateway software and invoked a locally hosted MCP server.
The input to the MCPX connector came from the gateway's own audit files. Docker's
input was a configuration projection, as required by its existing Tally adapter.

## Tested software and scope

| Component | Version or immutable image digest | Result |
| --- | --- | --- |
| Lunar MCPX | `0.4.55`; image `us-central1-docker.pkg.dev/prj-common-442813/mcpx/mcpx@sha256:0740ab6dc7c1a8df3fa68d8dc084278e0916ab1f43721bd9be82318aa1800386` | Passed real tool calls, native audit ingestion, incremental delivery and governance checks. |
| Docker MCP Gateway | Image `docker/mcp-gateway@sha256:f5a679a05fc39022a046167bef92aeeb01bcd59485ad27843ae5227db7950688`; its version command reports `HEAD` | Passed remote-server/static mode, real tool calls and configuration-projection ingestion. Container lifecycle management was not exercised. |
| Kong Gateway | `3.14.0.16`; image `kong/kong-gateway@sha256:00f2657cac78891325496b53e188ea69bbaacca5f517038634ba58afdb4f2045` | Ordinary HTTP proxy passed MCP traffic. Native MCP observability could not run without the AI license. |
| Cloudflare MCP Portal | Hosted service | Remains fixture-tested. This component cannot be installed locally, and no account/export was available. |
| MCP test server and client | Official Python SDK `mcp==2.3.0` | A containerized server exposed `add`, `echo` and `fail`; clients invoked these through the gateways. |
| Host runtime | Linux, Docker Engine `29.5.3` | Gateway listeners published only on loopback ports. Existing Tally services remained available. |

Kong's actual startup error when its MCP plugin was enabled was:

```text
in 'name': 'ai-mcp-proxy' is an enterprise only plugin
```

This matches the [Kong AI MCP Proxy licensing requirement](https://developer.konghq.com/plugins/ai-mcp-proxy/).
After preserving that failure, the test disabled the unavailable plugin and verified
ordinary proxying with File Log enabled. Those access logs contained no `ai.mcp` data.
They were acknowledged by the MCP receiver and produced **zero MCP observations**.
This verifies rejection of unrelated access logs; it does not validate Kong's native
MCP audit fields, access-control denials or licensed tool conversion.

## Real protocol checks

The server implemented three local tools with deterministic behavior:

- `add(19, 23)` returned `42`, including repeated calls with identical arguments.
- `echo` returned a synthetic payload marker.
- `fail` returned an MCP tool error containing that marker.

All three workflows passed directly, through MCPX, through Docker MCP Gateway and
through Kong's ordinary HTTP proxy. The initial clients used the SDK's legacy MCP
mode; a later MCPX call also passed with the SDK's default protocol negotiation.
No LLM provider or external tool service was involved.

Docker's [remote gateway example](https://github.com/docker/mcp-gateway/tree/main/examples/remote_mcp)
and documented `--static` mode allowed the test to use an already-running MCP server.
The local HTTP upstream required Docker's development-only
`DOCKER_MCP_ALLOW_INSECURE_REMOTE_URLS=1` setting. The gateway received no host Docker
socket. Automatic approval had rejected the original socket mount because it would
grant the third-party gateway control of the host Docker daemon. Consequently, image
pulling and container startup performed by the gateway remain unverified.

## Native telemetry through Tally

The pipeline exercised was:

```text
MCP client → actual gateway → local MCP server
                    ↓
          gateway audit/configuration metadata
                    ↓
       authenticated Tally collector /ingest
                    ↓
         Tally import preview and commit
                    ↓
       ClickHouse, MCP registry and canvas
```

- MCPX's own JSONL audit files supplied **six tool-call observations**. A tool error
  was still a `tool_used` event in MCPX's export. Tally retained call evidence without
  inventing a successful outcome or a human identity.
- Docker's configured server and three tool names supplied **four configuration
  observations**. Tool names were checked against the running gateway. These records
  do not claim Docker tool execution or constitute a Docker audit-log adapter.
- Each of the three local receivers rejected missing authorization with HTTP `401`.
- Authorized plain and gzip deliveries returned HTTP `204`.
- Replaying the same batch retained no additional events. Different repeated calls
  remained distinct.
- A subsequent real MCPX call was flushed to its native audit file and delivered as a
  new batch. Replaying the older batch afterward left the event count unchanged.
- ClickHouse's serialized event payloads were inspected directly: **ten records,
  zero payload-marker matches and zero argument fields**.
- Sanctioning the MCPX server classified its retained calls as sanctioned. An
  unsanctioned `echo` override changed only matching calls. Prior decisions were
  restored at the end of the check.

The collector still forwards the native export to Tally's import boundary. This test
establishes that argument content is discarded from normalized and persisted records;
it does not establish that raw vendor payloads never transit collector-to-API HTTP.

## Browser verification

The deployed Tally preview showed:

- Two discovered `tally-live-lab` server records, each with three reported tools.
- Six tool entries in the registry and matching server/tool nodes in the canvas.
- No document overflow at a 390-pixel mobile viewport and no browser page errors.

The server is uncatalogued, so MCPX and Docker retain distinct source-scoped identities.
The two records are expected; this run does not establish cross-source identity merging.
Search for `tally-live-lab` in **AI Registry → MCP** to inspect the retained evidence.

## Artifacts and remaining validation

The machine-local lab lives under `.local/mcp-live-lab/`. It contains the Compose
configuration, SDK server/client, `verify-ingestion.py`, `check-storage.py`, browser
check, native audit captures, image digests, JSON result reports and screenshots.
Credentials and runtime environment files were not copied into this report.
The four lab containers were stopped after verification. Test receiver processes were
also stopped; no continuous log forwarder was left running. Tally and its databases
remained running, and the retained test observations remain available in its UI.

Remaining coverage includes licensed Kong MCP operation, Cloudflare Portal exports
from a real account, Docker-managed container lifecycle, long-running log forwarding,
load/soak testing, and other vendor versions or deployment configurations. Successful
collector delivery alone does not establish that a source contains MCP observations.
