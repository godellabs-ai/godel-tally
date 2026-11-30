# Gate compatibility for Tally enhancements

Implementation belongs in **Tally**, on `enhancements` based on `mcp`. Gate is an
embedding consumer and a reference for reusable implementations. An isolated Gate
checkout is used for compatibility checks; it is not the implementation repository.
Do not update Gate's published submodule pointer as part of these checks.

## Contracts to preserve

- Dependencies point from Gate to Tally. Reuse suitable Gate code by adapting it
  into Tally; never add a dependency on Gate IAM, its runtime or its endpoint agents.
- Gate's worker calls `tally_collector::run_due_connector_jobs`. Fetching,
  normalization, encrypted credentials, admission and connector state stay in Tally.
- Gate and Tally share the host PostgreSQL pool. Run Tally migrations before Gate
  migrations, and preserve both migration ledgers. Do not create a second directory:
  Gate supplies `ggate_tally_identity::store` and its authoritative directory lookup.
- Gate mounts `tally_api::routes` behind its own authentication and RBAC. Gate owns
  its existing MCP registry routes and decision tables. Standalone Tally uses
  `tally_api::router`, which additionally mounts Tally's MCP registry routes.
  Registering the MCP registry GET handler in both routers causes an Axum startup
  panic. Mounting a second sanctions endpoint would also introduce two decision
  authorities in the host.
- Shared UI components resolve `@/components/ui/*` and `@/lib/utils` from the host.
  Test with Gate's actual React/Next versions as well as standalone Tally's versions.
- Installation evidence remains distinct from request actors, usage and sanctions.
  Gate's shared discovery table shows software lifecycle and collection freshness;
  software alone does not synthesize a runtime event-flow path.

## Reproduce the checks

Use a disposable Gate checkout with its submodules initialized and the intended
Tally revision checked out under `plugins/godel-tally`. Record both commit hashes
and any local Tally diff. Install the Gate web lockfile dependencies with `npm ci`
in `console/ggate-web`. No Docker image build is required.

From the Gate root:

```sh
make -C plugins/godel-tally registry-build
cargo check -p ggate-api --features postgres -p ggate-worker --all-targets
# Fresh checkouts need Next's generated image/route declarations before tsc.
(cd console/ggate-web && npm exec -- next typegen)
make static-checks-console-web
npm --prefix console/ggate-web run build
```

`next build` deliberately skips TypeScript validation in Gate; a successful build
does not replace the separate type check. Gate's existing lint warnings should be
reported separately from errors.

The following fixture is tracked in Tally but compiled inside Gate so it exercises
the actual host API, permissions, directory adapter and migration runners. Copy it
only into the disposable checkout, without overwriting an existing file:

```sh
cp -n plugins/godel-tally/tests/embedding/gate_software.rs \
  console/ggate-worker/tests/tally_enhancements_software.rs
# Set GGATE_MIGRATION_TEST_POSTGRES to a disposable PostgreSQL URL first.
cargo test -p ggate-worker --test directory_profiles --test tally_identity \
  --test tally_enhancements_software -- --ignored --test-threads=1
cargo test -p ggate-worker --test seed_estate
cargo test -p ggate-api --features postgres --lib tally_
```

The database tests create and remove unique schemas. The software test admits MDM
snapshots through Gate's real protected router, checks denied/read/write access,
replay, source removal and failure, directory ownership, and no usage attribution.
It injects Gate's authenticated `AuthUser` boundary; it does not exercise SSO login.
Its observation buffer is in memory and its inventory/identity persistence is real
PostgreSQL. Standalone PostgreSQL/ClickHouse acceptance remains a separate check.

For browser verification, copy the API-fixture test into the same disposable host:

```sh
cp -n plugins/godel-tally/tests/embedding/gate-software.spec.ts \
  console/ggate-web/tests/e2e/tally-enhancements-software.spec.ts
cd console/ggate-web
npm exec -- playwright install chromium --only-shell
# In another terminal, from this directory:
# npm exec -- next start -H 127.0.0.1 -p 18054
CI=1 GGATE_WEB_URL=http://127.0.0.1:18054 npm exec -- playwright test \
  tests/e2e/tally-enhancements-software.spec.ts --retries=0
```

This browser check uses Gate's production UI with explicit API fixtures. It checks
software lifecycle, status filtering, collection failures, metadata, absent
sanction controls and no invented runtime flow. Do not describe it as live vendor
collection or as a browser connected to the database test.

Remove the copied test files after the check. Neither the Gate checkout nor a Gate
submodule-pointer update needs to be committed to develop these features in Tally.

## Reuse reference

Reviewed Gate `94703230605055c5cef29dc95ed709c052752a9e`:

- `console/ggate-worker/src/tasks.rs`: scheduling of Tally's shared collector.
- `shared/ggate-tally-identity`: exact, tenant-bound directory profile lookup.
- `shared/ggate-core/src/services.rs`: domain matching and boundary/lookalike tests.
- `shared/ggate-mcp` and `shared/ggate-tally-mcp`: protocol and identity helpers.

The Entra, Google and OIDC modules under Gate's IAM package implement console SSO.
They do not implement bulk OAuth application/grant inventory. P0-B collectors
still belong in Tally under the approved typed OAuth evidence design.

## Verification on 28 October 2026

Against that Gate revision with the Tally compatibility changes in this branch:

- Gate API/worker `cargo check --all-targets`: passed.
- Gate PostgreSQL directory-profile, populated identity-upgrade and software-host
  acceptance tests: three passed. The software test also verifies Gate's MCP
  registry response and absence of a competing Tally sanctions endpoint.
- Gate demo connector normalization: one passed. Focused Gate API/RBAC/MCP tests:
  three passed.
- Gate web lint: zero errors, 67 existing warnings. Type checking after Next type
  generation and production build: passed.
- New Gate software browser fixture: one passed.
- Unmodified Gate overview/MCP browser suite: **21 passed, two failed** because
  selectors still expect `Review`. The `mcp` base already displays `Authorization
  Queue`. Both failing interactions passed after changing only those two test
  selectors in the disposable checkout; the original test file was then restored.
  Update those selectors when Gate adopts the new Tally revision. This is not an
  unmodified 23-test pass.
- Standalone Tally API unit tests: 72 passed, seven ignored; the separately executed
  MCP PostgreSQL governance lifecycle test passed through the standalone HTTP router.
  Strict API Clippy and formatting passed.
- Standalone UI: 59 unit tests, types and production build passed; lint had zero
  errors and the two existing image warnings.

No live MDM tenant, full SSO login, deployment image or live Gate cutover was tested.
The existing P0-A PostgreSQL/ClickHouse and collector-to-browser acceptance is
recorded separately in issue #6.

### Entra OAuth increment

The same isolated Gate revision was checked with the typed OAuth implementation
and migration 21. API/worker all-target compilation, the three PostgreSQL host
integration tests, web type checking and production build passed. The new
`tests/embedding/gate-oauth.spec.ts` browser fixture passed against Gate's production
UI: grant subjects, permissions, collection failure, current/removed lifecycle,
no sanction controls and no invented runtime flow. Run it using the same copy/start
procedure as the software fixture. It uses API fixtures, not a live Entra tenant.

No Gate product files, deployment or published submodule pointer were changed.


### Okta application increment

Against the same isolated Gate revision, API/worker all-target checks, web type
checking, lint (67 existing warnings) and production build passed. The expanded
OAuth browser fixture passed with non-OAuth SAML inventory and refresh-token
metadata as well as consent. It verifies protocol labels, absent client IDs,
expiry, token subjects and absent sanction controls in Gate's actual shared UI.
These are API fixtures, not a live Okta tenant. No Gate product deployment or
published submodule pointer changed.

### Paged OAuth and combined P0 acceptance

The same isolated Gate revision was checked with migration 22 and the final paged
OAuth implementation. API/worker all-target compilation passed. The three real
PostgreSQL host integration tests passed: directory profiles, populated identity
upgrade, and the expanded software/OAuth admission fixture. That fixture admits
pages through Gate's protected router and verifies permission denial, replay,
partial/complete membership, authoritative directory ownership and Gate's MCP
registry routes. It injects the authenticated host boundary; it is not a full SSO
test. The host observation buffer is in memory, while persistence uses PostgreSQL.

Gate web lint (67 existing warnings), separate type checking and production build
passed. The expanded OAuth browser fixture passed against the freshly started
production UI, including collecting status, page counts, scope metadata and token
subjects. It uses explicit API fixtures. An earlier browser attempt reached an old
local server; the documented pass used the current build on a fresh port.

The test fixtures remain tracked in Tally for reproducibility; temporary copies
are removed from the disposable Gate host after validation. No Gate product
deployment or published submodule pointer changed. The standalone public Tally
preview, native PostgreSQL/ClickHouse intake and browser checks are separate from
these embedding checks.

### P1 terminal and passive DNS/proxy intake

The isolated Gate consumer at the same revision passes API/worker all-target
compilation and the three PostgreSQL host tests with the terminal controls and
Route 53 Resolver, corporate DNS and corporate proxy adapters. The expanded
`gate_software.rs` fixture checks protected import/preview, inventory-read access,
network-activity findings and the absence of invented actors or inference.
Gate's directory and MCP routes retain their existing ownership. Web type
checking, lint (67 existing warnings) and production build also passed.

These host tests inject Gate's authenticated boundary and use its in-memory
observation buffer with real PostgreSQL; they do not certify SSO or live vendor
feeds. Standalone receiver/ClickHouse and public-browser checks are recorded
separately in issue #6. No Gate deployment or published submodule pointer changed.

### P1 SaaS inventory foundation

The isolated Gate consumer at the same revision passes API/worker all-target
compilation and all three real PostgreSQL host tests with migration 23. The
expanded `gate_software.rs` fixture checks SaaS preview/commit authorization,
checkpoint responses, published membership and inventory-read permissions.
Seat assignments remain associations and do not increment usage or become actors.
Directory ownership and MCP routes remain with Gate. Web type checking, lint
(67 existing warnings) and production build passed.

The host tests inject authentication and use the in-memory host observation
buffer with real PostgreSQL. They do not certify SSO or vendor access. Standalone
PostgreSQL/ClickHouse and public-browser acceptance are recorded in issue #6.
The temporary host fixture was removed after validation; the reproducible source
remains in Tally. No Gate product deployment or submodule pointer changed.

### Native Teams inventory

The isolated Gate consumer passes API/worker all-target compilation and the same
three real PostgreSQL host integration tests with the Teams acquisition increment.
The shared admission fixture now also imports a Teams personal installation through
Gate's protected router, checks write permission denial and inventory-read access,
and verifies current membership without usage or a request actor. Web lint (67
existing warnings), type checking and production build passed with the Teams form.
No Gate product deployment or published submodule pointer changed. Vendor access
and full SSO remain outside these fixture-based checks.

### Native GitHub inventory and capability declarations

For this increment, the disposable Gate consumer was refreshed from a SHA-256
manifest of Tally source files before validation. API/worker all-target compilation,
three real PostgreSQL host tests, and web lint/types/build passed (67 existing lint
warnings). The shared admission test now covers GitHub seat snapshots as well as
Teams and generic inventory. A further host test with the final capability catalog
passed, checking that inventory-only readers receive 403 on connector capabilities
and `connectors:read` can see all three SaaS declarations. Gate's permissions were
preserved; an initial test used the wrong permission and was corrected.

A follow-up audit found that the last Teams host rerun still had an earlier copied
Tally snapshot. Its results cover Teams before the final typed job-reference
validation fix, not that fix. The refreshed GitHub consumer checks include the fix.
The issue evidence was corrected explicitly. The temporary host fixture is removed
after each check. No Gate product deployment or published submodule pointer changed;
full Gate SSO and live vendor access remain unverified.

### AWS AgentCore runtime inventory

The disposable Gate consumer was refreshed from a 610-file SHA-256 manifest of
this Tally feature tree. The runtime/source manifest was compared with the current
workspace before acceptance. API/worker all-target compilation, web lint/types and
production build passed; Gate retains 67 existing web lint warnings. All three
PostgreSQL host tests passed. The admission fixture includes AgentCore runtime
snapshots, preserved host write/read permissions and capability catalog RBAC,
neutral configuration evidence, and current membership without inferred usage.
Existing directory and identity migration checks also passed.

These checks use Gate's authenticated test boundary and its in-memory observation
buffer with real PostgreSQL. Standalone native HTTPS/PostgreSQL/ClickHouse and
public-browser acceptance are recorded separately in issue #6. No live AWS access,
full Gate SSO or deployment image verification is claimed. The temporary worker
fixture was removed, and no Gate deployment or published submodule pointer changed.

### Google Vertex Agent Engine runtime inventory

The disposable Gate consumer was refreshed from a 614-file SHA-256 manifest of
this Tally feature tree. The copied files matched the working tree before later
documentation-only citation and verification updates. API/worker all-target
compilation, web lint/types/build and all three PostgreSQL host tests passed. The
shared admission fixture now covers Vertex runtime metadata, host write/read
permissions and catalog RBAC, current membership and absence of inferred usage.
Directory profiles and the populated identity migration lifecycle also passed.
Gate retains 67 existing web lint warnings.

The temporary worker fixture was removed. These tests use Gate's authenticated
test boundary and real PostgreSQL; standalone HTTPS/ClickHouse/browser checks
are recorded in issue #6. No live Google Cloud credentials, full Gate SSO or
deployment-image verification is claimed. Gate's product deployment and published
submodule pointer were not changed.
