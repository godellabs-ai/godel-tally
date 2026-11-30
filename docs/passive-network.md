# Passive DNS and proxy discovery

These Rust connectors read existing logs. They install nothing on employee devices,
perform no scanning and require no packet-capture tool. All three use the shared
preview/import/admission, identity/correlation, history and estate map pipeline.
The GUI provides upload/preview/commit; continuous delivery uses the existing
bounded, authenticated HTTP receiver on Tally infrastructure.

| Connector | Adapter (API / receiver CLI) | Evidence |
| --- | --- | --- |
| Route 53 Resolver | `route53_resolver` / `route53-resolver` | Source-reported DNS query |
| Corporate DNS | `generic_dns` / `generic-dns` | Source-reported DNS query |
| Corporate proxy | `generic_proxy` / `generic-proxy` | HTTP destination contact, including blocked contact |

DNS and host contact do not establish an AI inference request, exact model,
process, agent or MCP invocation. There is no inferred request count. Existing
AI destination signatures determine retention and map display. Non-AI destinations
are discarded by the common AI admission filter. New HTTP ingestion classifies
host contact as network activity; existing stored findings are not backfilled.
The source-scoped device map rules apply to these three new adapters and do not
rekey historical map nodes. Root/service-label DNS queries
are included in receipt accounting but cannot become destination hostnames.

## Route 53 Resolver

Use existing **Resolver query log format 1.1** JSON arrays, single JSON records or
NDJSON. Authoritative public hosted-zone query logs are a different contract and
are not supported here. Read existing exports from CloudWatch Logs, S3 or your
log delivery destination, or configure an existing forwarder to send the individual
Resolver records to the receiver. The connector does not configure AWS logging,
provision a Lambda/Firehose destination or poll CloudWatch/S3 in this slice.

Required fields: `version`, `account_id`, `region`, exactly one of `vpc_id` or
`resource_id`, `query_timestamp`, `query_name`, `query_type`, `query_class`, `rcode`,
`srcaddr`, `srcport` and `transport` (`UDP` or `TCP`). Optional
`srcids.instance` supplies an account/region-scoped source device identifier;
`firewall_rule_action` supplies the source-reported decision. DNS answers,
resolver routing identifiers, firewall rule/list identifiers and additional
vendor fields are discarded. No DNS answer is treated as an address mapping.

Account, VPC/profile and device identifiers are installation-key HMACs. A known
VPC uses the existing AWS flow network-key domain. Profile-based records without
`vpc_id` retain profile context but have **no network key**: the same private IP
across member VPCs cannot identify one device. Resolver endpoint IDs do not become
client identities, and an EC2 instance ID does not become an employee. An address-only
record without a network scope creates no device node; its IP remains visible in
the event evidence. Source-native keys take precedence over duplicate hostnames.

Resolver logs omit cache hits. They cannot measure all DNS activity or all AI
usage, and a query may be blocked or never followed by a connection. Resolver
records have no unique event ID, so canonical metadata supplies replay identity.
Identical records collapse; query type/class, source port, protocol and source
scope distinguish records. Delivery time and discarded answer data do not change
identity. Delivery retries must retain the same Tally source UUID and lineage.

Primary sources:
[fields and profile scoping](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-query-logs-format.html),
[query logging and cache limits](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-query-logs.html),
[existing log destinations](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-query-logs-choosing-target-resource.html).

## Corporate metadata contracts

Project existing logs into these contracts with your existing forwarder/exporter.
This is not an arbitrary parser/template execution facility. Unknown fields fail
closed. Each record requires an RFC3339 `timestamp`, a stable `producer` label and
an original stable `event_id`. Do not replace event IDs or timestamps on retries.
The console and API import take JSON or NDJSON records, not CSV. A rejected file returns
`422 import_invalid` with a `detail` naming the first failing record, for example
`record 1 is malformed`; fix that record and upload again.
Producer/event/device/scope IDs are bounded identifiers (letters, digits and
`-_.:/`); raw identifiers are not retained. Equal event IDs from different
producers remain separate. Device IDs are likewise scoped by producer.

DNS example:

```json
{"timestamp":"2026-10-28T17:00:00Z","producer":"resolver-office-a","event_id":"event-123","query":"api.openai.com","query_type":"A","client_ip":"10.10.1.15","response_code":"NOERROR","network_scope":"office-a","device_id":"source-device-42","hostname":"laptop.example.test"}
```

`query` is required. Optional fields are `query_type`, `client_ip`,
`response_code`, `action`, `network_scope`, `device_id` and `hostname`.
Only include a device ID/hostname if the source actually reports it. DNS input
does not accept a user identity. The existing minimal five-column SDK DNS file
import is separate from this producer-aware forwarding contract.

Proxy example:

```json
{"timestamp":"2026-10-28T17:00:00Z","producer":"proxy-office-a","event_id":"request-123","host":"api.anthropic.com","destination_port":443,"client_ip":"10.10.1.15","status_code":403,"action":"blocked","authenticated_user_email":"operator@example.test","network_scope":"office-a"}
```

`host` is required and must be a hostname, never a URL. Optional fields are
`destination_port`, `client_ip`, `status_code`, `action`, `network_scope`,
`device_id`, `hostname`, `authenticated_user_email`, `bytes_sent`, `bytes_received`.
The optional email must come from the proxy's authenticated user field; do not
copy an assigned owner or infer it from an IP. Paths, query strings, bodies,
headers/cookies and arbitrary enrichment are not accepted. The connector cannot
classify protocol-level model requests or MCP negotiation from hostname alone.

## Continuous delivery

Use the same secret and source configuration described in
[security telemetry](security-telemetry.md#start-a-feed).
For example, after configuring the native collector environment and a fixed source:

```sh
tallyd collector receive --adapter route53-resolver \
  --connector-instance-id SOURCE_UUID \
  --source-lineage-id authorized_resolver_feed \
  --authorization-env TALLY_RESOLVER_AUTH
```

`TALLY_RESOLVER_AUTH` contains the complete expected Authorization header value.
Use the corresponding `generic-dns` or `generic-proxy` adapter for corporate logs.
The receiver binds loopback by default; put it behind your existing authenticated
HTTPS ingress on Tally infrastructure. Forward records to `/ingest`. The receiver
never requires employee-device access. Gzip, JSON arrays, NDJSON and concatenated
JSON objects are bounded by existing intake limits. Malformed trailing data rejects
the entire batch. `204` acknowledges committed evidence (or an empty probe), `400`
means invalid input, and `503` with `Retry-After` means retry. Keep source UUIDs and
lineage stable across listener restarts and retain the forwarder's durable retry
queue. An HTTP listener is not an S3 or CloudWatch subscription endpoint by itself.

In the GUI choose **Internet access & security**, then the connector. Upload a
metadata JSON file, review the normalization preview and commit it. In the TUI,
Connectors and Events expose the same source health, history and retained evidence;
filter Events by source with the JSON CLI's `events --connector SOURCE_UUID`.

## Verification

Parser tests cover producer/event collisions, scope isolation, profile ambiguity,
source-only identity, DNS root/service records, replay, unknown-field rejection,
malformed tails and privacy. The ignored collector test
`passive_network_native_receiver_restart_replay_and_evidence` runs actual HTTP
receiver restarts against an authorized native HTTPS API, PostgreSQL and ClickHouse.
The corresponding browser test is `tests/e2e/passive-network-live.spec.ts`.
Fixtures do not certify a customer's AWS logging configuration or corporate feed.
Customer-live forwarding and permissions require an authorized environment.
