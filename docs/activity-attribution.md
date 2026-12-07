# Activity attribution and local identity inventory

See also [Cloud and SaaS identity correlation](identity-correlation.md) and
[MDM software evidence](mdm-software.md).

The finding drawer keeps each event's user, device, process, agent signature, client hint and model together, with source receipts and per-field provenance. Missing fields stay unavailable. Independent finding summaries are never combined into invented request chains. Later source revisions can fill missing context; conflicting values remain reviewable.

**Connector identity correlation** records minimal identity facts before AI admission, including non-AI endpoint evidence. Inventory does not require MDM and does not add AI usage. It preserves typed user roles, scoped device identifiers, IPv4/IPv6 address roles, source report times, snapshot times and history. Native IDs are scoped to installation, connector and tenant. Explicit matching Entra tenant/device IDs can reconcile Defender and Intune. Hostnames, serials, public IPs and differently hashed source IDs never cause automatic merges. IP-only candidates remain ambiguous, even if the local inventory contains one matching device. Process enrichment requires the same scoped endpoint and native process ID, or PID with exact start time; an owner is never promoted to request actor.

For **Microsoft Defender on macOS**, successful Graph authentication alone does not establish
endpoint readiness. Approve the Endpoint Security and Network extensions and Full Disk Access,
then verify `mdatp health` reports healthy. Enable Network Protection in audit or block mode to
collect destination-domain telemetry; see [Microsoft's deployment guidance](https://learn.microsoft.com/en-us/defender-endpoint/network-protection-macos).
Network connections can establish the contacted AI service and source process, but not the model
used. Unspecified addresses and unavailable native process IDs are omitted from attribution;
PID plus creation time identifies the process when a native ID is unavailable.

Defender history is read in windows of up to one day, with five minutes reserved for source
settling. Windows exceeding the configured row limit are bisected and retried before the cursor
advances. The connector shows the history boundary even when a window contains no events.
The connector job's `backfill/preview` and `backfill` APIs support a 60–604800 second replay,
preserving existing evidence. Replaying source records can restore executable names discarded
by an older parser; the migration alone cannot reconstruct fields that were never retained.

Source facts remain intact. Historical re-enrichment uses durable, bounded generations and does not increment usage. Disabled or removed sources stop contributing derived context. Existing aggregate findings retain their labels; their original event associations cannot be reconstructed retroactively.

Read-only MDM sources are available in the connector catalog:

| Source | Collection and permissions | Boundary |
| --- | --- | --- |
| Iru | Tenant Kandji US/EU API, device list and detail read; assigned-user metadata | Device-family fields vary; no device secrets or management actions |
| Addigy | API v2 organization device search, `x-api-key`, selected facts, complete pagination | Read-only POST search; local/current and IdP-associated account facts are distinct from request actors |
| Intune | Microsoft Graph v1.0 managedDevices, application `DeviceManagementManagedDevices.Read.All`, licensed tenant | Associated user is not assumed primary/active; no beta hardware/current-IP dependency |
| Jamf | Regional Jamf Platform `/pro/v4/computers-inventory`, `X-Tenant-Id`, `devices:read` | v4 computer inventory only; Classic/on-prem endpoints are not enabled |

All four sources use sealed credentials, scheduled full snapshots, bounded retries and strict projections. Failed/partial snapshots do not retire missing devices. A successful empty snapshot retires only that source's presence. Source device check-in is distinct from collection time; absent check-in stays unknown. Credential rotation uses the existing connector edit flow. LiteLLM can persist explicit device/hostname fields under `metadata.spend_logs_metadata`; a request body/header field that the gateway does not log remains unavailable in Tally.

[Connector capabilities](../specs/connector-capabilities.json) maps every catalog entry, transport and additional import surface to implementation paths and evidence boundaries. `GET /api/v1/tally/connectors/capabilities` adds observed field coverage for this installation. Static and fixture coverage does not certify a live vendor deployment.

Identity history defaults to 365 days (`TALLY_IDENTITY_HISTORY_RETENTION_DAYS`); the latest durable source fact is retained. Activity/process history defaults to 90 days (`TALLY_AI_LOG_RETENTION_DAYS`). Inventory deletion removes source facts, aliases, relationships, corrections and derived context; AI-log deletion removes event associations, revisions and process history while retaining the durable inventory. Retention never deletes source data in a vendor system.
