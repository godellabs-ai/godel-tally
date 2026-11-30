# MDM software evidence

Work is tracked in [issue #6](https://github.com/godellabs-ai/godel-tally/issues/6).
The typed snapshot design was approved before implementation. Work belongs on
`enhancements`, based on `mcp`; reviews target `mcp`.

## Intune collection

The existing Intune job now reads Graph v1.0 `deviceManagement/detectedApps`,
identifies AI-capable applications, and follows each matching application's
`managedDevices` relationship. Device counts do not identify devices. The job
retains bounded identifiers, names, versions, publishers and matching evidence;
unrelated applications are discarded before the collector's import payload.

The existing application permission `DeviceManagementManagedDevices.Read.All`
and an active Intune license are required. No additional endpoint software or
management command is involved. Graph does not supply a software report timestamp
in this dataset; device check-in time is never substituted for it. Unmanaged app
visibility is limited to corporate-owned devices. A successful poll therefore
means complete collection of this API dataset, not visibility into every local
package, browser extension, container, virtual environment or stdio MCP server.

Primary contracts:

- [List detectedApps](https://learn.microsoft.com/en-us/graph/api/intune-devices-detectedapp-list?view=graph-rest-1.0)
- [detectedApp fields and device relationship](https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-detectedapp?view=graph-rest-1.0)

Pagination is restricted to the same origin and dataset, with cycle, page, row
and request limits. Permission failures and interrupted/inconsistent collections
produce explicit coverage states. They do not publish partial application sets.
Device identity collection can still succeed when software collection fails.

## Iru, Jamf Platform and Addigy

Iru uses `GET /api/v1/devices/{device_id}/apps` with the existing bearer token
and device-app read permission. Its documented Apple, Windows and Android
response variants are projected explicitly. Pagination requires a consistent
`X-Total-Count`; missing counts, repeated rows and device mismatches are incomplete.
See [Iru API documentation](https://api-docs.iru.com).

Jamf uses the existing regional Platform API, tenant header and `devices:read`
permission. `APPLICATIONS` is requested alongside device identity sections in
`GET /pro/v4/computers-inventory`. The application contract includes `name`,
`version`, `bundleId` and `path`; paths are hashed for source identifiers and
never retained. Missing/null sections mean not collected; an explicit empty array
means complete empty. This does not add Classic or tenant-hosted Jamf Pro support.
See the [Platform endpoint](https://developer.jamf.com/platform-api/reference/get_v4-computers-inventory-1)
and [vendor's inventory types](https://github.com/jamf/jamfplatform-go-sdk/blob/main/jamfplatform/pro/types.go).
Only API field contracts are used; the collector is Rust.

Addigy uses the current API v2 `x-api-key` authentication contract and read access
to `/oa/installed-apps/agent/query` and `/oa/installed-apps/mdm/query`. These query
inventory already held by Addigy; they do not install software or trigger device
commands. Each query is filtered to a device from the configured organization's
inventory, and every returned device/org ID is checked. Agent and MDM records
retain separate source IDs. Both paginated datasets must complete before their
union replaces previous membership; denied or unavailable datasets preserve it.
See the [current Swagger contract](https://api.addigy.com/api/v2/documentation/godoc_swagger.json).

Collectors bound software requests, pages, rows and retained matches. Individual
application source times remain unset where the contract does not establish a
software-report timestamp; generic modification times and device check-in times
are not substituted. Visibility remains limited to each vendor's reported data.

## Evidence and lifecycle

`SoftwareInventory` observations contain typed `software` metadata, separate from
agent/process, model, network and MCP observations. They do not create usage
findings or increment AI request counts. The map places software under the
resolved device. Related users retain their MDM relationship roles and do not
become request actors.
Installation records have a neutral evidence label and are excluded from
authorization-only filters: they have no linked provider/model or MCP decision to
review. They remain visible in the all-events view and software event filter.

Device snapshots carry independently typed software membership and coverage.
Absent software fields in older imports mean **not collected**. An explicitly
complete empty software set means the source no longer reports previous matching
applications. A complete empty device snapshot now carries a completion marker
instead of becoming an empty poll.

The normal observation import/admission path writes immutable AI evidence to
ClickHouse before committing device identity and software membership together
in PostgreSQL. Migration 0020 adds source-scoped software snapshots. An append
failure cannot retire devices or software. A later database failure leaves the
receipt retryable; replay uses stable observation IDs and membership keys. There
is no distributed transaction between the two stores.

Current context uses the latest complete software snapshot independently of the
latest collection attempt. Older/replayed snapshots cannot replace newer state.
Version changes preserve historical evidence and retire the previous version
from the current reported set. “No longer reported” is not a claim of confirmed
uninstallation. Disabled/deleted sources and retired devices are explicit states.
Membership older than seven days is stale; it is not silently treated as absent.
If a later catalog version no longer identifies an application, its historical
evidence says `identification_changed`, not “no longer reported.” Durable estate
records retain source/device references so membership still resolves after the
original event leaves the log.

Connector status exposes software coverage even with zero AI matches. The map's
Data freshness panel shows complete, denied, incomplete, unavailable and stale
device counts. The evidence drawer shows version, identification rule, source ID,
freshness and collection status. The event stream returns software context keyed
by observation ID without altering the historical observation.

Old stored observations remain readable. New normalized observations use schema
`1.0.0-alpha.5`; consumers must support `software_inventory` before processing new
installation records. Inventory deletion and source deletion include software
membership. Routine history retention preserves the latest attempt and latest
complete set per source/device.
Embedding hosts must apply PostgreSQL migration 0020 and support the new
observation variant. The existing upgrade preflight rejects targets whose schema
head is too old; this change does not bypass that check.

## Identification data and limits

`registry-data/software-signatures.json` records the source repository, revision,
path and local rule-set version. The initial 14 desktop application rules use
signature data from Shadow AI Guard; matching and collection are implemented in
Rust. No external scanner code or runtime is invoked. Exact bundle/name matching
and an explicitly reported version suffix avoid prefix matches such as “Cursor
2024 Backup Utility.” An application with optional AI features is labelled
AI-capable; installation does not establish that those features are enabled.

The common import contract and collection implementations cover all four existing
MDM providers. This is discovery of applications exposed by those APIs; arbitrary
local packages and stdio MCP configuration cannot be claimed from this data.

## Verification

The focused tests cover source isolation, AI-only projection, multiple owners,
legacy/missing datasets, pagination and permission failures. The ignored API
acceptance test requires disposable PostgreSQL and ClickHouse and exercises
preview/commit, durable reads after restart, replay, failed append, removal,
upgrade, source deletion, identity context and zero request counts:

```sh
cargo test -p tally-connectors --test mdm_software
cargo test -p tally-collector mdm --lib
# Set TALLY_DISPOSABLE_POSTGRES_URL, TALLY_TEST_CLICKHOUSE_URL and
# TALLY_TEST_CLICKHOUSE_DATABASE to dedicated test stores first.
cargo test -p tally-api software_inventory_durable_admission_lifecycle_and_api --lib -- --ignored
```

Browser verification is in `apps/web/tests/e2e/mdm-software.spec.ts`; it tests the
rendered UI with API fixtures. The Rust acceptance test uses real databases and
the collector tests use local HTTP services. None constitutes live vendor-tenant
certification. Record actual command outcomes in issue #6 before marking a slice
complete.

For the complete HTTP-collection-to-browser check, start a fresh disposable native
HTTPS Tally instance with dedicated PostgreSQL/ClickHouse databases and its normal
authentication. Set `TALLY_MDM_E2E_API_URL` and `TALLY_WEB_URL` to that loopback HTTPS
origin, `TALLY_SECRET_KEY` to its fixture key, and `TALLY_MDM_E2E_SOURCE` to one UUID
shared by both commands:

```sh
cargo test -p tally-collector mdm_http_collection_to_authenticated_native_api --lib -- --ignored
cd apps/web
CI=1 TALLY_E2E_IGNORE_HTTPS_ERRORS=1 TALLY_E2E_MDM_LIVE=1 \
  npx playwright test tests/e2e/mdm-software-live.spec.ts --retries=0
```

The Rust test collects devices/apps from local Graph HTTP fixtures, projects the
real collector payload and submits it using normal collector authentication. The
browser registers the first account, reads those persisted events without API
mocks, and verifies installed/denied/no-longer-reported states in the map/drawer.
This tests the entire local path; the upstream vendor is still a fixture.

## Gate embedding

The same collector and evidence pipeline are consumed by Gate. Compatibility checks,
shared UI behavior and runnable host fixtures are documented in
[Gate embedding](gate-embedding.md). All feature implementation remains in Tally.
