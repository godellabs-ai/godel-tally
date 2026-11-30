# Enterprise evaluation estate

A deterministic, generated estate for a fictional ~5,000-person company ("Halcyon
Freight", reserved `halcyon.example` domain), shaped like what each connector
reports in a large enterprise. Nothing here comes from a real network or tenant.

`generate.py` models people, departments, sites and devices, then writes one
export per source in the format Tally's own importer for that source accepts.
`load.py` sends each export through the server's import preview and commit API,
so normalization, identity resolution and the estate projection are the product's
own.

| Source (adapter) | What it carries |
| --- | --- |
| Intune (`intune_inventory`), Jamf Pro (`jamf_inventory`) | ~5,000 Windows and Mac devices, primary users, installed desktop AI (ChatGPT, Copilot, Claude, Cursor, Windsurf, Ollama, LM Studio, Grammarly, Otter, Notion, Fireflies, Perplexity, Warp) |
| Zscaler ZIA (`zscaler`), Palo Alto NGFW (`palo_alto`) | Web contact with catalogued AI destinations by site; DeepSeek and Z.ai blocked by policy |
| Route 53 Resolver (`route53_resolver`) | Production EC2 workloads resolving model APIs |
| Entra ID, Okta, Google Workspace (`*_oauth`) | AI app registrations and up to 500 delegated grants per app (one page per scope) |
| Microsoft Teams (`teams_inventory`) | Team and personal AI app installations |
| GitHub (`github_inventory`) | AI GitHub Apps and up to 500 Copilot seats |
| AgentCore, Vertex AI Agent Engine | Managed agent runtimes |
| Bedrock, Azure OpenAI, Vertex AI (`*_managed_ai`, `azure_openai`, `gcp_vertex_ai`) | Models, deployments, endpoints and Bedrock agents |
| Microsoft Defender for Endpoint (`microsoft_defender_api`) | Process starts of coding agents and MCP servers on Windows |
| Copilot Studio, ServiceNow, OpenAI, Anthropic (`*_agents`) | Configured agents and assistants |
| Kong AI Gateway (`kong_mcp`) | Remote MCP server tool calls |
| LiteLLM, EKS (`litellm`, `kubernetes_api`) | Gateway model groups and AI serving workloads |

Each source becomes a connector named after the system it imitates, so the
console's source names read like a real deployment. Batches stay under the
import limits (10,000 observations; 500 records per snapshot page; 32 pages per
run), which is why OAuth grants and Copilot seats are capped at 500 per scope.

## Use

```bash
python3 testing/enterprise-estate/generate.py /tmp/estate          # writes exports + manifest.json
python3 testing/enterprise-estate/load.py /tmp/estate --env path/to/tally.env           # server-side preview only
python3 testing/enterprise-estate/load.py /tmp/estate --env path/to/tally.env --commit  # write
```

`load.py` talks only to a loopback API (`--api`, default `https://127.0.0.1:2357`)
and derives the collector import credential from `TALLY_SECRET_KEY` in the env
file at run time; it never prints or stores it. Re-running with a later `--now`
adds a newer snapshot rather than duplicating rows. Load it only into an
evaluation installation, never one that holds customer evidence.
