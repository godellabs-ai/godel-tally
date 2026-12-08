# AI inventory overview

The overview answers three questions without reading a graph or raw events:

1. **Which AI, and where?** A recognised product or resource on a device, workload,
   SaaS/identity tenant, cloud account, or source address.
2. **On what evidence?** A concise state and a sentence naming the reporting source
   and only what it established.
3. **Which identity, and on what basis?** A person or service identity with its
   relationship (owner, grant subject, process account, request user, …), or an
   explicit unknown, ambiguous or expired state.

Grouping, search, filters, totals and paging happen in the backend
(`tally-api`'s `ai_inventory` module), so the GUI and the TUI/CLI see the same rows.
Nothing is merged in the browser.

## API

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/tally/ai-inventory` | One page of rows. Query: `q`, `surface`, `evidence` (comma lists), `review` (`sanctioned`, `unsanctioned`, `authorization_queue`, `unreviewed`, `flagged`), `window_days` (1–365, default 30), `limit` (≤100), `cursor`, `fresh`. Returns `total` (exact for the query), `facets` (surface, evidence and review counts), `scope`, `next_cursor`, `scan_limited` and `limits`. |
| `GET /api/v1/tally/ai-inventory/{key}/identities` | Every identity sources reported for one row (grant subjects, seat assignees, reported users), searched (`q`, `role`) and paged (`offset`, `limit` ≤200) on the server. Rows and the drawer carry a 12-identity preview with `total` and counts by role. |
| `GET /api/v1/tally/ai-inventory/{key}` | Drawer context: supporting evidence grouped by kind and source (one entry with a `count`, e.g. 500 users' grants to one app), a plain-language `meaning` for easily misread rows, role-labelled identity associations and their basis, enriched estate records (lifecycle and governance), creator (or "Not reported"), related items at the same location and timeline notes. |
| `GET /api/v1/tally/ai-inventory/graph` | Top-down tree (estate → surface → location → item) for the same filters. Counts are exact; branches carry their unsanctioned and awaiting-decision counts and items their decision. Children are bounded (40 locations per surface, 20 items per location) and long branches link to the list. |

Rows are read with the same permission as `/estate`. Review actions keep their
existing endpoints and authorities: provider/model decisions in the AI registry,
MCP server/tool decisions in the MCP registry, and per-resource estate reviews.
Installed software, OAuth and SaaS inventory remain neutral (flag only).

Each row's `review.status` is one of:

- `sanctioned` / `unsanctioned`: the owning authority has a decision.
- `authorization_queue`: the item takes a decision (registry provider or model,
  MCP server or tool, agent, workflow, workload or endpoint) and either has none
  yet or is **flagged for review**. A flagged item waits here whatever it was
  decided as (a provider sanctioned by default, say); `review.sanctioned` still
  holds that decision. Deciding the item, or removing the flag, takes it out.
- `not_applicable`: neutral inventory. It is never shown as unsanctioned or queued.

## Grouping rules

The unit is an AI item at a location, built from the existing `tally_estate`
projection at query time. No second inventory store exists.

- Device and workload evidence (`has installed`, `reported start`, `runs`,
  `declares`, `connects to`, `hosts`) groups by (location record, AI record).
- Network evidence (`queried`, `observed connection`, `calls`) groups by
  (origin record, registry provider), falling back to the destination. Every
  destination stays listed on the row.
- Repeated process starts of one reviewed process signature on one device record
  are one row; every process instance stays inspectable.
- Tenant applications, managed agents and cloud resources are one row per record.
  Seats, grants and refresh-token metadata attach to their application
  (connector-scoped application key) as associations, never as separate AI items.
- Collection pages, progress and snapshot controls never become rows.
- **Cross-evidence folding** (for example Jamf "installed" plus Defender "process
  start" for one product) happens only when a reviewed product mapping matches
  (currently Cursor and Claude Desktop; `claude.exe` is ambiguous and excluded) and
  the existing resolver places both rows' newest evidence on the same device
  entity. Hostname equality only nominates a candidate.
- Names, emails, shared/NAT addresses, provider or model names never join rows.
  A device keyed by a hostname from a non-inventory source is labelled as such.

## Evidence states

A row shows its strongest in-scope state and keeps the others:

`Request observed` > `Network contact` > `DNS lookup` > `Activity reported` >
`Process start reported` > `Configured` > `Installed` > `Seat assigned` >
`Access granted` > `Reported`.

- Activity states use the selected window; inventory states use current source
  membership and are never removed by the window.
- No state means "running". Installed reads "Installed; execution unknown"; a past
  request is "not proof it is running now".
- Lifecycle (`Currently reported`, `Stale`, `No longer reported`, `Identification
  changed`, `Incomplete coverage`) comes from the existing software/OAuth/SaaS
  contexts. "No longer reported" never means uninstalled.
- Blocked or denied outcomes are kept: new estate records carry the source's latest
  action, and MCP `tool_denied` reads "Denied". Records projected before this field
  existed show no outcome in the row; the drawer links to their events.

## Identity

Identity is resolved only for the rows a response returns, from the newest
supporting observations (5 per row, 20 in the drawer), using the existing
`activity_identity_context` (device resolution, time-valid device links, process
accounts, resource associations and directory enrichment) plus identities the
source reported inside the evidence (seat/grant subjects, request users).

- Every association keeps its role and basis. A single identity reads, for
  example, "Bob · Assigned device owner, not a proven user · Intune".
- Several identities are summarised without choosing one; ambiguous, unresolved
  and expired associations stay explicit. `request_actor_inferred` is always false.
- IAM/service principals are labelled service identities, never people.

## Bounds and limitations

- Rows are rebuilt from the estate in one read. A snapshot younger than 10 seconds
  is reused; one up to 5 minutes old is served while a single background rebuild
  replaces it; older snapshots are rebuilt before answering. `fresh=true` rebuilds,
  and concurrent fresh reads share one rebuild. A review decision refreshes only
  review state on the next read; the grouped rows are reused. Every response
  carries `as_of`. The drawer enriches the primary record, one example of each
  other record kind and up to 25 related records; `records_total` counts them all. A read stops at
  200,000 estate records and then reports `scan_limited` instead of a partial total.
- Search covers AI names, locations, providers, products, related destinations,
  source names and types, and identities reported with the evidence. Identities
  correlated later (for example device owners) are shown but not searched.
- Inventory lifecycle is shown per row but is not a filter.
- Retention and source deletion follow the estate projection; when a row's
  supporting events have expired, the drawer says their identity context is
  unavailable.

## Views

Above every view, four counts (All AI, Sanctioned, Unsanctioned, Authorization
queue) filter the map and list by decision.

- **Map** (default): the simplified top-down estate tree from `/ai-inventory/graph`.
  AI nodes carry a decision dot; branches show how many items under them are
  unsanctioned or awaiting a decision.
- **List** (`?layout=list`): search, surface chips, and a compact Filters control for
  evidence, review status and activity window. Active filters are chips and are kept
  in the URL.
- **Events**: the retained event stream with event-level authorization review.
  `#findings` opens it; `/?view=authorization` (and `sanctioned`/`unsanctioned`)
  filter the inventory by decision, and open the event stream with that status when
  combined with `#findings`.
