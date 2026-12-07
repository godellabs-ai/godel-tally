# Tally documentation

Hosted documentation: [godel-labs.ai/docs/tally](https://godel-labs.ai/docs/tally). The pages below
live in this repository and ship with the source.
To find your way around the source, start with [apps](../apps/README.md) and
[crates](../crates/README.md).

<details>
<summary>Table of contents</summary>

- [Install and operate](#install-and-operate)
- [Using Tally](#using-tally)
- [Connectors and discovery](#connectors-and-discovery)
- [Data, identity and privacy](#data-identity-and-privacy)
- [Upgrading and embedding](#upgrading-and-embedding)
- [Elsewhere in the repository](#elsewhere-in-the-repository)

</details>

## Install and operate

| Page | What it covers |
| --- | --- |
| [Installing Tally](installation.md) | Native installer, containers, Apple container, setup progress, evaluation data |
| [Operating Tally](operations.md) | Start, stop and restart, logs, uninstall, administrator recovery, metrics |
| [Directory provisioning with SCIM](scim.md) | Enrich observed users with departments and groups |

## Using Tally

| Page | What it covers |
| --- | --- |
| [Terminal operation](terminal.md) | The `tally` command line and the `tally tui` terminal console |
| [AI inventory overview](ai-inventory.md) | What is present or observed, where, on what evidence |
| [Passive MCP discovery and governance](mcp-discovery.md) | How MCP servers are identified from existing telemetry, and server decisions |

## Connectors and discovery

| Page | What it covers |
| --- | --- |
| [Continuous security telemetry](security-telemetry.md) | Zscaler ZIA and Palo Alto Strata log receiver, delivered through the collector |
| [Passive DNS and proxy discovery](passive-network.md) | DNS and proxy log connectors that read existing logs; no scanning |
| [Agentless OAuth discovery](oauth-discovery.md) | Scheduled, agentless discovery of OAuth-granted AI applications |
| [SaaS inventory metadata](saas-inventory.md) | Application installations, seat assignments and managed agents from an imported metadata projection |
| [GitHub Apps and Copilot seat inventory](github-inventory.md) | GitHub evidence |
| [Microsoft Teams app inventory](teams-inventory.md) | Teams apps |
| [AWS AgentCore runtime inventory](agentcore-inventory.md) | Bedrock AgentCore |
| [Google Vertex Agent Engine runtime inventory](vertex-agent-inventory.md) | Vertex Agent Engine |
| [MDM software evidence](mdm-software.md) | Device and software evidence from MDM sources |
| [Local MCP gateway verification](mcp-local-verification.md) | A verification run against locally installed gateway software |

## Data, identity and privacy

| Page | What it covers |
| --- | --- |
| [Data, privacy and access](data-and-privacy.md) | What is kept, retention, sign-in rules and limits, audit log |
| [Local-host scanning](local-host-privacy.md) | What Tally reads, sends and stores when scanning a computer |
| [Activity attribution and local identity inventory](activity-attribution.md) | How users, devices and processes are attached to findings |
| [Cloud and SaaS identity correlation](identity-correlation.md) | How identities from different sources are matched |

## Upgrading and embedding

| Page | What it covers |
| --- | --- |
| [Gate upgrade deployment contract](gate-upgrade.md) | Upgrading a Compose installation to Gödel Gate from the console |
| [Gate compatibility for Tally enhancements](gate-embedding.md) | Where Tally enhancements are implemented and how Gate is used for compatibility checks |

## Elsewhere in the repository

- [Contributing](../CONTRIBUTING.md), [security policy](../SECURITY.md), [FAQ](../FAQ.md) and [changelog](../CHANGELOG.md)
- [OpenAPI](../specs/openapi.json) and [JSON schemas](../specs)
- [Connector fixtures](../testdata/connectors)
