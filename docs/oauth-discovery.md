# Agentless OAuth discovery

OAuth discovery uses Tally's existing scheduled Rust collector, encrypted connector
credentials, preview/commit receipts, observation log, PostgreSQL identity pipeline,
and map. It installs nothing on employee devices. Gate remains an embedding consumer.

## Evidence contract

Schema `1.0.0-alpha.6` adds optional `oauth` evidence. Application inventory, grants,
sign-ins, and dataset snapshots are distinct typed variants. A grant identifies its
subject (user, service principal, or tenant-wide consent); that subject is never
copied into a request actor. A sign-in has its own source principal and outcome, but
neither a successful nor failed sign-in proves AI inference. These records do not
create AI usage findings, models, MCP invocations, or authorization decisions.

Provider/tenant/client IDs determine application correlation keys. Display names,
shared domains, and IPs do not join applications or people. Entra directory IDs use
the same tenant/object pseudonym namespaces as existing identity evidence. Resource
identity enrichment exposes exact grant subjects as associations, never inferred
request actors. Multiple subjects remain ambiguous. Gate's directory adapter stays
authoritative for its directory profiles.

`registry-data/oauth-signatures.json` identifies candidate applications using
specific domain boundaries or exact application names. The domain matcher adapts
Gate's most-specific suffix rule. Broad Microsoft, Google and GitHub domains are
not AI proof. Source names and domains do not verify publisher authenticity, enabled
AI features, installed software, or use. Unmatched app metadata, URLs, arbitrary
configuration, token values and credentials are discarded before admission.

## Completeness and lifecycle

Migration 21 stores snapshots independently by installation, connector, provider/
tenant/dataset scope and source time. Each dataset reports `complete`, `access_denied`,
`incomplete`, `not_collected`, or `unsupported`. Complete empty collections establish
absence. Failed reads preserve the last complete membership and do not refresh it.
Evidence older than seven days is stale. Absence is “no longer reported”; only an
explicit revocation field establishes revocation.

Application-scoped grants also depend on the parent's complete membership. Removed
applications cannot leave old grants active. Disabled/deleted sources are explicit.
Same-time conflicting snapshots fail; deterministic IDs and receipts support replay.
Membership is published after observation admission. Failed log writes
cannot retire existing grants. Retention preserves the latest attempt and latest
complete membership. Typed estate metadata survives log TTL; source/data deletion
includes snapshots and correlation facts. Snapshot changes request identity replay,
including complete-empty collections.

Sign-in snapshots describe a bounded source-time window, not current inventory.
Historical sign-in outcomes remain historical facts even after they leave a later
query window. Source state and collection coverage accompany them separately.

## Microsoft Entra

In Connectors, select **Microsoft Entra OAuth discovery**. Provide tenant ID, client
ID and client secret. Tally seals credentials through the existing installation key.
Secrets do not return in connector configuration responses. Sign-ins are opt-in;
the default lookback is one day, configurable from five minutes to seven days.

| Dataset | Graph v1.0 API | Application permission |
| --- | --- | --- |
| Application registrations | `/applications` | `Application.Read.All` |
| Service principals | `/servicePrincipals` | `Application.Read.All` |
| Delegated consent | `/oauth2PermissionGrants`, filtered by **service principal object ID** | `Directory.Read.All` |
| App-only roles | `/servicePrincipals/{id}/appRoleAssignments` | `Application.Read.All` |
| Optional user sign-ins | `/auditLogs/signIns`, bounded by time and client ID | `AuditLog.Read.All` and eligible tenant licensing |

Each dataset has independent coverage. Role IDs resolve to source-provided role
names when available; otherwise the authoritative role ID remains. Tenant consent
has no invented human subject. Sign-in queries use supported filters; they do not
request an unsupported `$select`. Service-principal sign-ins are explicitly
unsupported by this connector. Agent ID/Agent 365 and national Graph clouds are
not claimed as supported.

Acquisition permits only the fixed Microsoft login/Graph origins. Pagination must
remain on the original origin and dataset path; loops and request/byte/row limits
fail the dataset without publishing partial membership. Transient failures have
bounded retries. Collection currently has a 1,000-request budget, 64 MiB per-dataset
byte bound, 100,000 examined-row bound, 2,000-scope import bound, and the shared
10,000-observation batch limit. Exceeding a bound is explicit incomplete/error
coverage, never a successful partial scan.

The scheduled source contract is `source_kind: entra_oauth`. Metadata import uses
`adapter: entra_oauth`; the collector CLI spelling is `--adapter entra-oauth`.
The normalized import format is defined by `tally_connectors::oauth::Collection`.
It accepts bounded typed metadata, not arbitrary Graph response exports.

Primary source contracts:

- [Application listing](https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0)
- [Service principal listing](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0)
- [Delegated grants](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-list?view=graph-rest-1.0)
- [App-role assignments](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments?view=graph-rest-1.0)
- [User sign-ins](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0)

## Verification and remaining phase work

Normalizer tests cover tenant separation, scope mismatches, forbidden metadata,
domain lookalikes, typed subjects, bounded sign-ins and source-event replay. Local
HTTP fixtures exercise Graph pagination, later-page failures, denied grants,
opt-out, unsupported datasets, role mapping, and privacy canaries. Real PostgreSQL
and ClickHouse acceptance verifies admission, replay, zero usage, exact correlation,
complete-empty grant retirement, parent removal, failed log writes and deletion.
Browser checks exercise the production UI with both API fixtures and an authenticated
native deployment fed by the HTTP collector fixture. These are not live Microsoft
tenant tests; customer-tenant permission and license validation remains necessary.

Google Workspace and Okta acquisition are the next P0-B increments; the shared
provider types alone do not make those connectors available. Network scanning and
TUI remain later phases in issue #6. Code scanning remains after launch.

Entra checkpoint validation on 28 October 2026: 548 Rust tests passed (32 ignored),
strict workspace Clippy and formatting passed, generated schemas and registry
validation passed. The separately executed PostgreSQL/ClickHouse lifecycle test
also verifies retention of the last complete membership behind failed reads.
Migration 20 → 21 and the sample-workspace round trip passed against disposable
databases. The sample round trip requires a fresh database: a reused fixture
contained an older baseline event which its deliberate cutoff deletion removed;
the unchanged assertions passed with isolated fresh PostgreSQL and ClickHouse.
The UI's 61 unit tests, types and build passed; lint has two existing image warnings.
See `gate-embedding.md` for the separate host compatibility checks.
