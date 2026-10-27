# Agent estate map

The standalone overview uses the Agent view from the supplied AI estate map design:
expandable organisation and Corp IT / Cloud / SaaS branches, people or platforms,
devices or workloads, agents and their connections. The findings table stays below
it. There is no content view or separate inventory page.

The map is built from retained, source-associated events, not the user, device, and
model lists aggregated on findings. Each displayed path can be opened to inspect
its exact source events or pivot to an event in the findings table.

- Devices use the existing event-time identity resolver. Source-native device IDs
  remain connector/account scoped; canonical directory identities permit joins
  across sources. Hostname/IP-only endpoints remain explicitly unresolved and do
  not count as identified devices.
- Source users, process accounts, MDM primary users, and assigned owners keep
  their evidence roles. A single unambiguous owner can organise a branch, with a
  dashed association labelled "not request actor". Conflicting owners remain in
  the evidence drawer. No owner is written into the event's actor.
- Recognised agents, observed processes, source-reported client hints, and unknown
  agents are distinct. Source-reported parent/MCP relationships are preserved.
  DNS or network destinations do not imply a particular client binary or model.
- Cloud resources and SaaS capabilities remain configuration/discovery evidence.
  The drawer labels configured models separately from reported models.
- Cloud and SaaS platform nodes group all connectors by platform type: for example,
  one AWS node across AWS sources and accounts. Application/resource branches keep
  their source, account, and tenant identities; platform details include the
  original evidence from every contributing connector.
- Authorization filters describe provider/model decisions in AI Registry.
  Amber **Authorization Queue** badges open pending activity in the findings table; red
  badges mark unsanctioned events. They are not agent approval or content exposure decisions.

## Freshness, collection, and review

The canvas fills the available workspace from the top. **Data freshness** is a compact
overlay in its top-right corner, showing the latest source-observed activity and
the refresh controls. Expand it for the most recent successful connector sync,
snapshot cutoff, timezone, and source-management link. Dates read **27'th Oct 2026**,
with the time retained where relevant. A recent
snapshot does not mean old source activity has become current, and the most recent
successful sync does not imply every connector is healthy; **Manage sources**
identifies sources reporting delayed/error health.

**Reload view** fetches saved results. **Refresh data** queues collection for enabled
scheduled sources, reports sources already running or paused, and automatically
checks saved results for the next minute. It does not restart a network scan or
reimport a file. Longer runs can be followed from **Manage sources** or checked
again with Reload view. Failed requests remain visible and do not claim success.

**Authorization Queue** uses the same label in the map, filters, and event badges. Clicking
the map filter or an amber badge jumps to the findings table and clears earlier
table filters. A source-reported person’s badge also searches for that person;
correlated owners are not treated as request actors. Other badges open all pending
activity. Badge counts cover loaded map events; the table pages through all retained
matching events, including events without a linked provider/model decision.

Open a row’s **Review** action to inspect its evidence and mark an undecided provider
or model sanctioned or unsanctioned. The controls state that each decision applies
to that provider/model across Tally. When both need a decision, finish the remaining
decision in the same drawer. Saved decisions refresh both the map and the findings.
Events without a linked provider/model explain the missing identification and link
to AI Registry rather than offering an unsupported decision.

## Loading and inspection

The map requests `/api/v1/tally/event-stream?include_identity=true&page_size=200`.
The optional `identities` object is keyed by observation ID and contains the existing
correlation context plus a source user ID. Related users include their identity
labels from the same source observation that established the relationship.
Ordinary event table requests omit identity resolution and retain the existing
response shape. Enriched requests accept at most 200 events per page and run at
most eight identity lookups concurrently. No schema migration is needed.

The map and findings table share a receipt-time snapshot. Load more uses the cutoff
from the first page. Refresh reloads the
previously loaded extent against a new snapshot. The footer always identifies the
loaded and total event counts; search and summary counts cover loaded evidence.
Filters, search, freshness, and map controls sit inside the canvas. The first node
selection anchors the canvas just below the header. Later selections retain its height and
do not scroll the workspace again; resizing the window adjusts the canvas height.
Expanding, collapsing, or showing more children preserves the zoom and anchors
the clicked node in place. Drag the canvas to explore; use Fit map explicitly to
fit the full visible tree. Search and Center selection also preserve the zoom.
Wide branches initially show twelve children and offer more. Search reveals the
ancestors of matching evidence. Map search is independent of the findings search;
"Show in findings" uses the selected observation ID.

Counts represent distinct identities within loaded evidence, not a full fleet
inventory or deduplicated request volume across sensors. MDM inventory alone does
not create AI activity. Brand assets are shared with connector views under `apps/web/public/logos`;
additional agent and service marks come from the supplied design; the design's synthetic data and content/protection
metrics are not included.
