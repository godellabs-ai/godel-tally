# SaaS inventory metadata

P1 adds typed application installations, seat assignments and managed-agent resources to Tally's existing observation, PostgreSQL inventory, correlation and map pipeline. This connector imports an authorized metadata projection. [Native Microsoft Teams acquisition](teams-inventory.md) and [GitHub Apps/Copilot seats](github-inventory.md) have their own connectors. A Slack-specific export adapter remains follow-up work; selecting the generic connector does not call vendors.

Use **Connectors → AI agents & platforms → SaaS inventory metadata** to preview and import a JSON file. After successful commit the browser downloads the continuation checkpoint. API clients use `POST /api/v1/tally/imports/preview` followed by `POST /api/v1/tally/imports` with the preview's `confirm_canonical_digest`. Use adapter `generic_saas_inventory`, a stable `connector_instance_id`, a distinct ingestion `checkpoint` for each step, and the JSON document encoded in `data`. Existing authentication, administration permissions and import bounds apply. CLI: `tallyd collector run-file --help`; adapter `generic-saas-inventory` uses the same normalization and admission pipeline. TUI can inspect its source, evidence and inventory through the existing API; it does not run a vendor crawler.

Only recognized AI application names or domain signatures are retained. Identification is a candidate match, not proof of publisher authenticity, enabled AI features, execution or MCP invocation. App installation, assignment and configuration never increment AI request counts or set a request actor. Source users are scoped associations; matching emails alone do not join different exporters. No repository scanning, messages, prompts, credentials or raw provider records are accepted. Unknown JSON fields are rejected.

## Single-step example

Replace the timestamps and run UUID for each new collection. All examples are synthetic. `source_page_key` is a lowercase SHA-256 digest of a stable source page identifier; never send a credential-bearing pagination URL.

```json
{
  "provider": "generic",
  "tenant_id": "corporate-it",
  "observed_at": "2026-10-28T20:00:00Z",
  "run_id": "82c3dfbb-f606-4113-aace-b82602d283f7",
  "sequence": 0,
  "previous_digest": null,
  "status": "complete",
  "completed_traversals": [],
  "pages": [{
    "dataset": "seats",
    "scope_kind": "tenant",
    "scope_id": "tenant",
    "page_number": 0,
    "previous_digest": null,
    "source_page_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "final_page": true,
    "status": "complete",
    "examined": 1,
    "records": [{
      "type": "seat_assignment",
      "id": "seat-123",
      "app": {"id": "copilot", "name": "GitHub Copilot", "domains": []},
      "subject": {"kind": "user", "id": "native-user-123", "email": "person@example.test"},
      "plan": "business",
      "status": "assigned",
      "pending_cancellation_date": null
    }]
  }]
}
```

A step contains at most 32 distinct scopes, each with at most 500 records; the whole import remains subject to the existing 64 MiB and 10,000-observation bounds (including page/progress records). Use smaller steps when combining many scopes. `examined` counts records examined at the source, including unrelated apps that the matcher will discard. Keep provider, tenant, run UUID and observed timestamp fixed for every step in one collection. Scopes are keyed by dataset, scope kind and source scope ID. Generic scope kinds are `tenant`, `group`, `user` and `application`.

For multiple pages, set run `status` to `running` until the final step, and each scope's `final_page` to false until its last page. After commit, use `saas_checkpoint.next_sequence` and `saas_checkpoint.previous_digest` as the next step's sequence and previous digest. Use the matching scope checkpoint's `next_page` and `previous_digest` for that scope's next page. Keep checkpoints for scopes not included in the latest step. Preview computes these values but does not commit them. Resend the exact step after interruption; never rebuild a different page under the same chain position. A closed or expired run needs a new UUID and a complete new traversal. Runs expire after 72 hours.

`complete` with an empty final snapshot means the source reported no matching records. `access_denied`, `incomplete`, `unsupported` and `not_collected` require an empty final page and preserve the previous complete inventory. Partial pages remain visible as collection in progress but cannot retire the prior membership. Failure of durable event storage rolls back membership publication. A later complete snapshot can mark a prior entity **no longer reported**, without inventing revocation or uninstallation. Inventory older than seven days is stale. Source deletion and disabled acquisition are explicit states.

## Record contracts

All IDs must be bounded source identifiers, not URLs. Application metadata is `{id, name, publisher?, version?, domains?}`. Subjects are `{kind, id, email?, label?}`; kinds are `user`, `group`, `service_principal`. Group subjects do not carry email identities.

| Dataset | Record type | Required fields beyond `id` and `app` | Optional metadata |
| --- | --- | --- | --- |
| `applications` | `application_installation` | `status`: `installed`, `suspended`, `disabled` or `removed` | `subject`, `created_at`, `updated_at` |
| `seats` | `seat_assignment` | `subject`, `status`: `assigned`, `suspended`, `disabled` or `removed` | `plan`, `assigned_at`, `pending_cancellation_date` |
| `managed_agents` | `managed_agent` | `name`, `kind`, `status`: `configured`, `suspended`, `disabled` or `removed` | `configured_model`, `updated_at` |

An application installation scoped to a group/user requires that exact group/user as its subject. Tenant/application-scoped installations omit the subject. Managed kinds are `agent`, `assistant`, `workflow`, `agent_runtime`. Configured models describe configuration, not inference. Pending cancellation dates describe planned cancellation, not current removal. Generic exports cannot claim a completed tenant-wide group/user traversal: `completed_traversals` must be empty.

The source inventory model is `1.0.0-alpha.11`; PostgreSQL migration 23 adds scoped membership and collection progress. It shares status, manifest and page-chain helpers with OAuth. Existing Gate embedding continues to use the same admission API and migrations; no Gate deployment or submodule pointer change is part of this feature.

AWS AgentCore runtime collection uses this same approved managed-agent snapshot pipeline. See [AgentCore setup and evidence limits](agentcore-inventory.md); it does not collect runtime sessions or imply invocation.

Google Vertex Agent Engine runtime collection also uses this pipeline. See [Vertex setup and evidence limits](vertex-agent-inventory.md); project/region identity and configured presence remain separate from usage.
