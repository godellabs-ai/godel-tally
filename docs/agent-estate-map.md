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
- Authorization filters and amber badges describe provider/model decisions in
  AI Registry. They are not agent approval or content exposure decisions.

## Loading and inspection

The map requests `/api/v1/tally/event-stream?include_identity=true&page_size=200`.
The optional `identities` object is keyed by observation ID and contains the existing
correlation context plus a source user ID. Related users include their identity
labels from the same source observation that established the relationship.
Ordinary event table requests omit identity resolution and retain the existing
response shape. Enriched requests accept at most 200 events per page and run at
most eight identity lookups concurrently. No schema migration is needed.

Load more uses the receipt-time snapshot from the first page. Refresh reloads the
previously loaded extent against a new snapshot. The footer always identifies the
loaded and total event counts; search and summary counts cover loaded evidence.
The first node selection expands the canvas to the available workspace height and
scrolls it into view below the header. Later selections retain that height and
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
