# Agentless OAuth discovery

OAuth discovery uses Tally's existing scheduled Rust collector, encrypted connector
credentials, preview/commit receipts, observation log, PostgreSQL identity pipeline,
and map. It installs nothing on employee devices. Gate remains an embedding consumer.

## Evidence contract

Schema `1.0.0-alpha.10` carries optional `oauth` evidence. Application inventory, grants,
sign-ins, snapshot pages, and collection progress are distinct typed variants. A grant identifies its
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

Migrations 21–22 store snapshots independently by installation, connector, provider/
tenant/dataset scope and source time. Each scope reports `collecting`, `complete`, `access_denied`,
`incomplete`, `not_collected`, or `unsupported`. Complete empty collections establish
absence. Failed reads preserve the last complete membership and do not refresh it.
Evidence older than seven days is stale. Absence is “no longer reported”; only an
explicit revocation field establishes revocation.

Application-scoped grants also depend on the parent's complete membership. Removed
applications cannot leave old grants active. Disabled/deleted sources are explicit.
Conflicting page/run manifests and same-time snapshots fail; deterministic IDs and receipts support replay.
Membership is published after observation admission. Failed log writes
cannot retire existing grants. Retention preserves the latest attempt and latest
complete membership. Typed estate metadata survives log TTL; source/data deletion
includes snapshots and correlation facts. Snapshot changes request identity replay,
including complete-empty collections.

Sign-in snapshots describe a bounded source-time window, not current inventory.
Historical sign-in outcomes remain historical facts even after they leave a later
query window. Source state and collection coverage accompany them separately.

## Paged collection and recovery

The only connector import contract is `PagedCollection`. It contains provider,
tenant, run UUID, fixed collection-start time, step sequence, previous step digest,
run status, explicit completed traversals, and up to 32 `ScopePage` values. Each
scope page contains its role (tenant/application/principal/placeholder), contiguous
page number, hashed source-page identity, previous scope digest, final-page marker,
and a bounded typed dataset. A small export can use `PagedCollection::single` to
construct this same contract. The old unpaged JSON import shape is rejected.
Retained older observations remain readable; their source meaning is preserved.

The shared normalizer hashes exact record revisions and membership into a page
manifest and binds those page digests into the step manifest. PostgreSQL checks
sequence, provider/tenant/source isolation, repeated pages, immutable scope metadata,
conflicting duplicate entities, membership and finalization in the existing identity
transaction. The native API validates before writing immutable events and commits
membership only after observation append succeeds. Staged records remain visible
as collection evidence; incomplete scopes do not become current inventory.

Indexed membership replaces growing arrays. A final complete page publishes the
whole scope; an incomplete/denied page preserves the previous complete membership.
A complete root traversal can mark absent application/principal scopes as no longer
reported. It cannot claim revocation. Superseded `unqueried` placeholders disappear
from current coverage, while real denied scopes remain visible. Removed empty
scopes do not leave stale coverage warnings. Historical snapshots without recoverable
provider/tenant provenance remain historical evidence; no hash is guessed.

The existing leased job commits one step through the authenticated preview/import
API, then schedules prompt continuation, including after an exact replay. One-shot
OAuth jobs continue through the final page before pausing. One projected AI page is persisted in an
outbox before submission, allowing exact replay after acquisition, HTTP failure or
restart. Checkpoints are limited to 64 KiB and contain only a bounded AI app queue,
source position and opaque pagination handles. Outbox pages are at most 16 MiB;
credential/bearer-token values, raw responses and unrelated directory data are absent.
Provider responses are limited to 16 MiB; pages contain at most 500 records, and the
shared 10,000-observation admission limit still applies. Scope and run ceilings are
100,000 pages and one million steps. Reaching a ceiling ends collection incompletely.

Runs expire after 72 hours; acquisition older than 71 hours restarts. Pausing the
existing connector schedule cancels its unfinished collection and clears pending
acquisition; resuming starts a fresh run. A currently leased step must finish before
the existing schedule API permits editing/pausing. Complete inventory survives.
Retention removes expired staging payloads while preserving the latest attempt and
last complete membership; source deletion and inventory reset include the new tables.
A missing/deleted run checkpoint starts fresh acquisition instead of resuming
a deleted manifest. New paged configuration can correlate only with activity at or after scope completion,
so later-acquired metadata is not backdated to the collection's start. Sign-ins keep
their own historical source timestamps.

The current map's **Data freshness** panel reports run state, page/scope counts,
examined/matching records, last attempt and last complete time. Evidence drawers
show partial collection separately from presence. Collection-control records do not
create map applications, actors, AI requests, models, sanctions or MCP invocations.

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

Each dataset has independent coverage. App-role permissions retain the source-reported role ID; no tenant-wide role catalog is collected. Tenant consent
has no invented human subject. Sign-in queries use supported filters; they do not
request an unsupported `$select`. Service-principal sign-ins are explicitly
unsupported by this connector. Agent ID/Agent 365 and national Graph clouds are
not claimed as supported.

Acquisition permits only the fixed Microsoft login/Graph origins. Pagination must
remain on the original origin and dataset path; loops and request/byte/row limits
fail the dataset without publishing partial membership. Transient failures have
bounded retries. Each collection step reads a bounded vendor page and uses the shared
paged admission contract above. Exceeding a bound produces incomplete coverage,
never a successful partial scan.

The scheduled source contract is `source_kind: entra_oauth`. Metadata import uses
`adapter: entra_oauth`; the collector CLI spelling is `--adapter entra-oauth`.
The normalized import format is defined by `tally_connectors::oauth::PagedCollection`.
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

Google Workspace and Okta are described below. Active network scanning is deferred
by user decision until the other work is complete. P0 security telemetry is implemented; the TUI
remains P1 in issue #6; code scanning remains after launch.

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

## Google Workspace

Select **Google Workspace OAuth discovery**, enter the explicit customer ID (`C…`),
the delegated administrator email, and a service-account key JSON document. Enable
domain-wide delegation for that service account and authorize these scopes:

- `https://www.googleapis.com/auth/admin.directory.user.readonly`
- `https://www.googleapis.com/auth/admin.directory.user.security`

The second scope has broader vendor capabilities, but this collector only issues
GET requests. It does not revoke tokens, manage users or collect token values.
Service-account credentials use the existing sealed job storage. The token endpoint
must be Google's fixed `https://oauth2.googleapis.com/token`; external-account
credential configurations and operator-supplied token origins are rejected.

The collector pages through the customer's users and verifies each returned
`customerId`. It then reads each user's token metadata by native user ID. Per-user
`user_grants` snapshots are independent. `client_applications` aggregates matching
clients across those grants only when all users were read successfully. Conflicting
names for one client make the aggregate incomplete while preserving independent
grant evidence. Applications are identified from exact source names; this API does
not provide a verified publisher or application domain. The `nativeApp` flag does
not establish installation on a specific device and is not converted to software
inventory. Sign-ins remain explicitly unsupported.

A complete directory census can establish that a previously reported AI grant's
user is no longer returned. Previously known subjects are read from existing,
tenant/source-scoped correlation facts with current membership; no separate user
directory is retained. If those facts have already expired during a long outage,
old evidence remains stale rather than inventing a removal. Directory failures do
not publish empty user membership; they preserve prior grants. Grant absence is
not proof of explicit revocation.

The collector traverses up to one million users in bounded steps, with at most 500
users transiently loaded and 25 users processed per step. The checkpoint contains
an opaque page token, position and consistency digest, not a directory census.
Google token listing has no pagination parameters: a bounded 16 MiB response is
projected transiently and admitted in chunks of at most 500 AI grants. A changed
response during continuation makes that scope incomplete. Client aggregation uses
indexed PostgreSQL membership with keyset pages, not an in-memory tenant catalog.
Pagination cycles, malformed responses, wrong-user grants and foreign-customer
users fail closed. Vendor page tokens expire after three days; Tally restarts
unfinished acquisition before that limit without retiring prior inventory.

Source kind/import adapter: `google_workspace_oauth`; CLI adapter:
`google-workspace-oauth`. Schema `1.0.0-alpha.7` adds the client aggregation dataset
and allows an absent resource ID when the source does not report one. Existing
Entra resource IDs remain required; old alpha.6 evidence remains readable. Paged collection uses migration 22; no host-directory change is required.

Primary contracts: [users.list](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/list),
[tokens.list](https://developers.google.com/workspace/admin/directory/reference/rest/v1/tokens/list),
and [token metadata](https://developers.google.com/workspace/admin/directory/reference/rest/v1/tokens).
Local HTTP contract tests do not verify domain-wide delegation against a live
Workspace tenant; that requires authorized customer credentials.

Google checkpoint validation on 28 October 2026: 557 workspace Rust tests passed
(35 ignored), followed by three focused HTTP tests including quota-versus-permission
failure handling. Strict workspace Clippy and a focused collector recheck passed.
Real PostgreSQL/ClickHouse acceptance verified native user-scope isolation, exact
resource correlation, failed-read preservation and complete-empty retirement.
The fresh sample-workspace lifecycle and capability-manifest test passed. UI unit
tests (61), types, lint (two existing warnings) and production build passed.
The HTTP collector fixture was admitted through the deployed native API; public
HTTPS browser checks for both Workspace and Entra passed. Gate's API/worker compile,
web type check and lint passed (67 existing host warnings). No live vendor tenant
or Gate cutover is claimed.


## Okta application discovery

Select **Okta application discovery** and enter the canonical Okta org URL, service
app client ID, registered signing key ID (`kid`), and an RSA private key PEM file.
The key uses the existing encrypted credential store and is not returned to the UI.
Blank key fields on edits retain the existing key. Authentication uses RS256
`private_key_jwt` with a five-minute assertion and the org `/oauth2/v1/token`
endpoint. The service app needs `okta.apps.read`, `okta.appGrants.read` and admin
resource roles covering the applications to collect. No endpoint software is installed.

Supported API origins are organization domains on `okta.com`, `oktapreview.com`, and
`okta-emea.com`. Custom and government domains are not supported by this version.
A dataset is complete only within the service app's visible resource permissions;
this is not a claim to see hidden applications or user assignments.

`GET /api/v1/apps?limit=200&includeNonDeleted=true` supplies application metadata.
Tally retains matching AI candidates for OIDC, SAML 1.1/2.0, bookmarks, auto-login,
basic auth, browser plugins, secure-password-store and WS-Federation integrations.
Schema `1.0.0-alpha.8` records the actual protocol and a nullable OAuth client ID.
Apps without a client ID use provider + tenant + native app ID in a distinct HMAC
namespace. They never join an OAuth client through a name, domain, or coincident ID.
Existing Entra and Google client keys retain their meaning. PostgreSQL migration 21
is unchanged; these typed fields use the existing observation/snapshot pipeline.

For OIDC applications, `/api/v1/apps/{id}/grants` collects consent separately from
`/api/v1/apps/{id}/tokens` refresh-token metadata. `END_USER` consent uses the native
user subject; `ADMIN` consent is associated with the application principal, not the
administrator who changed it. Explicit ACTIVE/REVOKED status is retained without
inventing a revocation timestamp from `lastUpdated`. Token metadata has its own
record and dataset, native user subject, issuer, scopes, created time and expiry.
Token values, embedded arbitrary objects and application credentials are discarded.
Token expiry bounds correlation and appears as expired in the drawer. Grant/token
subjects never become request actors; application presence, consent and tokens do
not count as AI requests or Tally sanctions. Sign-in datasets are explicitly unsupported.
SAML/bookmark apps report OAuth grant/token datasets as unsupported.

Pagination follows only the original origin and exact dataset path, detects cycles,
and bounds bytes, rows, requests and retries. Each failed dataset discards its partial
records and reports denied/incomplete coverage while preserving prior membership.
Complete-empty results retire membership; removing an app retires its child evidence.
Applications are acquired 20 at a time; grants and tokens are then collected for
that bounded app queue. The previous total limits of 500 AI apps and 8,000 metadata
records are removed. App-grant listing has no documented pagination parameters;
Tally splits a bounded response into 500-record admission pages and checks its
digest when resuming. Application/token pagination follows same-origin, same-path
Link headers. An omitted next link ends the vendor traversal; Tally cannot detect
records the vendor itself fails to report. Raw responses never enter the outbox.

Source kind/import adapter: `okta_oauth`; CLI adapter: `okta-oauth`.
The existing map, events, coverage, source configuration and shared Gate inventory
components consume the same typed records. Native app nodes show their protocol;
refresh-token nodes and drawers remain distinct from consent.

Primary contracts: [Okta service app OAuth](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/),
[Applications](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/application/),
[Application grants](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationgrants/),
[Application tokens](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationtokens/).
The official SDK's [application-grant listing](https://github.com/okta/okta-sdk-python/blob/master/okta/api/application_grants_api.py)
has no `after` or `limit` parameters; its [application-token listing](https://github.com/okta/okta-sdk-python/blob/master/okta/api/application_tokens_api.py)
does. The collector and scale fixtures preserve that distinction.
Automated fixtures do not validate a live customer's Okta scopes or resource roles.

Okta validation on 28 October 2026: `make check` passed with 566 Rust tests
(38 ignored), strict all-feature Clippy, formatting, schemas/registry validation,
62 UI tests, types, lint (two existing image warnings) and production build. A final
optional-IPv6-URL guard passed the four focused Okta collector tests and collector
Clippy. Real PostgreSQL/ClickHouse lifecycle tests passed serially for all three
providers; the fresh migration-upgrade and sample-workspace tests also passed.
The HTTP collector fixture to authenticated native API passed, followed by three
public-browser checks for Entra, Workspace and Okta, including protocol labels,
absent client IDs and distinct token subjects. The final preview redeployment was
2026-10-28T12:53:22Z. Gitleaks passed against history and working files; its new
allowlist is restricted to the exact deliberately public RSA test key. See
`gate-embedding.md` for independent consumer checks. Live customer permissions,
licenses and Okta resource roles remain unverified without authorized tenants.

## P0-E acceptance, 28 October 2026

The final workspace run passed 572 Rust tests with 73 explicitly ignored tests;
integration tests requiring databases, HTTP fixtures or a deployed API were run
separately as listed below. `make check` passed formatting, strict all-feature
Clippy, schema/registry validation, 65 UI tests, lint, types and the production
build. A final workspace test/Clippy run and schema/type checks also passed after
the one-shot scheduling and deleted-run recovery changes. Lint retained the two
existing image warnings. History and working-tree secret scans passed.

- Twelve collector HTTP/PostgreSQL tests passed. Scale cases include 2,001 Google
  users, 8,101 grants for one Google user, 8,101 Google client aggregates, 501 Okta
  AI apps and 8,101 Okta grants returned in one non-paginated response. Each admitted
  step is replayed against PostgreSQL, with serialized checkpoints between steps.
- Three paged-store integration tests passed, including 1,001 applications across
  pages, conflicting/repeated manifests, incomplete-scope preservation, disappeared
  scopes, placeholder retirement, expiry, cancellation, retention, deleted-run
  recovery and one-shot continuation after exact replay.
- Five OAuth API/PostgreSQL/ClickHouse tests passed: all three provider lifecycles,
  populated migration 20 → 21 → 22, and paged admission/finalization. Invalid pages
  cannot enter the immutable event log, failed appends do not publish membership,
  and later acquisition cannot backdate configuration correlation.
- The shared identity and process PostgreSQL tests passed, covering NAT/shared IP,
  reused DHCP addresses, overlapping networks, host aliases, multiple users,
  source/time isolation, replay and deletion. The sample-workspace round trip also
  passed on fresh PostgreSQL and ClickHouse databases.
- Four native HTTPS intake tests passed for Entra, Google, Okta and multi-step
  outbox recovery. Five public-browser tests passed across actual native imports
  and explicit API fixtures, including collection progress and partial evidence.
  The fixture tests authenticate against the native preview before intercepting
  their dataset responses; a fake browser cookie alone is not accepted.

Reproduction entry points are `cargo test --workspace --all-features`,
`cargo test -p tally-collector --lib -- --ignored --test-threads=1 oauth`,
`cargo test -p tally-store-postgres --test oauth_pages -- --ignored --test-threads=1`
and the OAuth API tests in `crates/tally-api/src/oauth_tests.rs`. Set the documented
test environment variables in those files to disposable databases and an authorized
native API. Browser specs in `apps/web/tests/e2e` are `oauth.spec.ts`,
`oauth-live.spec.ts`, `google-oauth-live.spec.ts` and `okta-oauth-live.spec.ts`. Here, “live” means
the running native Tally service fed by HTTP fixtures, not a vendor-live tenant.

Gate embedding checks are recorded in `gate-embedding.md`. No live vendor tenant,
full Gate SSO, deployment image or active network scanner was tested. P0-A/B/C/E
are implemented; active network P0-D remains deferred, TUI/additional connectors
remain P1, and code scanning remains after launch.
