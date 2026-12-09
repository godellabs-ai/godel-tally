//! AI inventory read model shared by the GUI and the TUI.
//!
//! Rows are grouped in the backend from the complete estate projection, so every client gets the
//! same search, filters, exact totals and stable pages. Identity is resolved only for the rows a
//! response returns, using the existing activity and resource identity resolver.

pub(crate) mod model;
pub(crate) mod text;

use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration as StdDuration, Instant},
};

use axum::extract::{Path, Query, State};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tally_observation_buffer::estate::EstateRecord;
use tokio::sync::Mutex;
use utoipa::IntoParams;
use uuid::Uuid;

use model::{Category, EvidenceState, Row, Surface};
use text::Association;

use super::{ApiError, AppState, Json, StatusCode};

const MAX_ESTATE_RECORDS: u32 = 200_000;
const MAX_FOLD_CANDIDATES: usize = 2_000;
const IDENTITY_CONCURRENCY: usize = 10;
const IDENTITY_PREVIEW: usize = 12;
/// Records the drawer enriches: the primary record, one example of each other kind, related items.
const DETAIL_RECORD_KINDS: usize = 6;
const DETAIL_RELATED_RECORDS: usize = 25;
const CACHE_TTL: StdDuration = StdDuration::from_secs(10);
/// Older rows are rebuilt before they are served; younger expired rows are served while they refresh.
const STALE_LIMIT: StdDuration = StdDuration::from_secs(300);
const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 100;
const ROW_OBSERVATIONS: usize = 5;
const DETAIL_OBSERVATIONS: usize = 20;
const GRAPH_LOCATIONS: usize = 40;
const GRAPH_ITEMS: usize = 20;
const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Clone, Copy, Default, Serialize)]
struct Review {
    sanctioned: Option<bool>,
    flagged: bool,
    /// The item takes a sanction decision: a registry provider or model, MCP server or tool,
    /// agent, workflow, workload or endpoint. Installed software, `OAuth` and `SaaS` inventory do not.
    decidable: bool,
    status: ReviewStatus,
    /// `default` while the decision is still Tally's built-in one, `you` once a person made or
    /// changed it. Absent when there is no decision.
    source: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReviewStatus {
    Sanctioned,
    Unsanctioned,
    /// Decidable, and either without a decision yet or flagged for review.
    AuthorizationQueue,
    /// Neutral inventory: no sanction decision applies.
    #[default]
    NotApplicable,
}

impl ReviewStatus {
    const ALL: [Self; 3] = [
        Self::Sanctioned,
        Self::Unsanctioned,
        Self::AuthorizationQueue,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Sanctioned => "sanctioned",
            Self::Unsanctioned => "unsanctioned",
            Self::AuthorizationQueue => "authorization_queue",
            Self::NotApplicable => "not_applicable",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Sanctioned => "Sanctioned",
            Self::Unsanctioned => "Unsanctioned",
            Self::AuthorizationQueue => "Authorization queue",
            Self::NotApplicable => "No decision applies",
        }
    }
}

impl Review {
    /// Mirrors the console's review options for an enriched estate record.
    fn of(value: &Value) -> Self {
        let kind = value["detail"]["kind"].as_str().unwrap_or("");
        let decidable = value["detail"]["saas_inventory"].is_null()
            && value["detail"]["oauth"].is_null()
            && !kind.starts_with("oauth_")
            && kind != "software"
            && value["decision_managed"] != true
            && (matches!(
                kind,
                "agent"
                    | "workflow"
                    | "mcp_server"
                    | "mcp_tool"
                    | "mcp_config"
                    | "endpoint"
                    | "workload"
            ) || !value["registry_id"].is_null());
        let sanctioned = value["sanctioned"].as_bool();
        let flagged = value["flagged"].as_bool().unwrap_or(false);
        Self {
            sanctioned,
            flagged,
            decidable,
            source: match value["sanction_source"].as_str() {
                Some("default") => Some("default"),
                Some("you") => Some("you"),
                _ => None,
            },
            status: match sanctioned {
                // Flagging asks for a second look, so a flagged item waits in the queue whatever
                // it was decided as (including a provider's built-in default) until the flag is
                // cleared or the decision is changed. `sanctioned` still says what it is today.
                _ if flagged && decidable => ReviewStatus::AuthorizationQueue,
                Some(true) => ReviewStatus::Sanctioned,
                Some(false) => ReviewStatus::Unsanctioned,
                None if decidable => ReviewStatus::AuthorizationQueue,
                None => ReviewStatus::NotApplicable,
            },
        }
    }
}

struct Snapshot {
    // A weak reference reserves the cache key's address while the entry exists, even after
    // a hosting runtime is evicted and its observation buffer is dropped.
    source: Weak<tally_observation_buffer::ObservationBuffer>,
    built: Instant,
    as_of: i64,
    installation: Uuid,
    /// Shared with snapshots that only refresh review state.
    rows: Arc<Vec<Row>>,
    records: Arc<HashMap<Uuid, EstateRecord>>,
    review: HashMap<String, Review>,
    /// The decision generation `review` reflects.
    review_generation: u64,
    /// The estate generation the rows were grouped under.
    estate_generation: u64,
    scan_limited: bool,
}

type Cache = HashMap<usize, Arc<Snapshot>>;
static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
/// Bumped by every review decision; a snapshot whose review is older refreshes it on next read.
static GENERATION: AtomicU64 = AtomicU64::new(0);
static REFRESHING: AtomicBool = AtomicBool::new(false);
/// Bumped when the estate itself changes (sample data, imports, scans, deletions); a snapshot
/// built before the change is rebuilt on the next read instead of served until it expires.
static ESTATE_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Held by a handler that changes the estate. Dropping it, on success or on an error part-way
/// through, marks every grouped snapshot stale.
pub(crate) struct EstateChange;

impl Drop for EstateChange {
    fn drop(&mut self) {
        ESTATE_GENERATION.fetch_add(1, Ordering::SeqCst);
    }
}

/// Marks review state stale after a decision. Decisions change who is sanctioned, not what the
/// estate holds, so the next read recomputes review state and reuses the grouped rows.
pub(crate) fn invalidate() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
}

/// Review state for every row, from the primary record's current governance.
async fn reviews(
    state: &AppState,
    rows: &[Row],
    records: &HashMap<Uuid, EstateRecord>,
) -> Result<HashMap<String, Review>, ApiError> {
    let primaries: Vec<EstateRecord> = rows
        .iter()
        .filter_map(|row| records.get(&row.ai_ids[0]).cloned())
        .collect();
    let governance: HashMap<Uuid, Review> = crate::estate::enrich_records(state, primaries, false)
        .await?
        .iter()
        .filter_map(|value| {
            Some((
                value["id"].as_str()?.parse::<Uuid>().ok()?,
                Review::of(value),
            ))
        })
        .collect();
    Ok(rows
        .iter()
        .map(|row| {
            (
                row.key.clone(),
                governance.get(&row.ai_ids[0]).copied().unwrap_or_default(),
            )
        })
        .collect())
}

/// Estate records matching `keep`, from the shared snapshot rather than a fresh estate scan.
/// The flag reports whether the snapshot stopped at its read limit.
pub(crate) async fn cached_records(
    state: &AppState,
    keep: impl Fn(&EstateRecord) -> bool,
) -> Result<(Vec<EstateRecord>, bool), ApiError> {
    let snapshot = snapshot(state, false).await?;
    let mut records: Vec<EstateRecord> = snapshot
        .records
        .values()
        .filter(|r| keep(r))
        .cloned()
        .collect();
    records.sort_by_key(|r| r.id);
    Ok((records, snapshot.scan_limited))
}

async fn snapshot(state: &AppState, fresh: bool) -> Result<Arc<Snapshot>, ApiError> {
    let cache = CACHE.get_or_init(Mutex::default);
    let key = Arc::as_ptr(&state.observations) as usize;
    let requested = Instant::now();
    let mut guard = cache.lock().await;
    guard.retain(|_, snapshot| snapshot.source.strong_count() != 0);
    let generation = GENERATION.load(Ordering::SeqCst);
    // A fresh read is satisfied by a rebuild that finished after it was asked for, so the list
    // and map refreshing together share one rebuild.
    if let Some(existing) = guard.get(&key).cloned()
        && existing.estate_generation == ESTATE_GENERATION.load(Ordering::SeqCst)
        && (if fresh {
            existing.built >= requested
        } else {
            existing.built.elapsed() < STALE_LIMIT
        })
    {
        let existing = if existing.review_generation == generation {
            existing
        } else {
            let refreshed = Arc::new(Snapshot {
                source: existing.source.clone(),
                built: existing.built,
                as_of: existing.as_of,
                installation: existing.installation,
                rows: existing.rows.clone(),
                records: existing.records.clone(),
                review: reviews(state, &existing.rows, &existing.records).await?,
                review_generation: generation,
                estate_generation: existing.estate_generation,
                scan_limited: existing.scan_limited,
            });
            guard.insert(key, refreshed.clone());
            refreshed
        };
        // Expired rows are served while one background rebuild replaces them. Every response
        // carries its `as_of`, so a refreshing view never claims to be newer than it is.
        if existing.built.elapsed() >= CACHE_TTL && !REFRESHING.swap(true, Ordering::SeqCst) {
            let state = state.clone();
            tokio::spawn(async move {
                // A decision made during the rebuild leaves its review older than the
                // generation, so the next read refreshes it.
                if let Ok(built) = build(&state, generation).await {
                    let mut guard = cache.lock().await;
                    if guard
                        .get(&key)
                        .is_none_or(|current| current.as_of < built.as_of)
                    {
                        guard.insert(key, Arc::new(built));
                    }
                }
                REFRESHING.store(false, Ordering::SeqCst);
            });
        }
        return Ok(existing);
    }
    let built = Arc::new(build(state, generation).await?);
    guard.insert(key, built.clone());
    Ok(built)
}

/// Scanned computers whose latest scan read every MCP settings file.
async fn mcp_complete(
    state: &AppState,
    installation: Uuid,
) -> Result<std::collections::HashSet<Uuid>, ApiError> {
    Ok(state
        .postgres
        .local_host_coverage(installation)
        .await
        .map_err(ApiError::dependency)?
        .into_iter()
        .filter(|coverage| {
            coverage.collectors.iter().all(|c| {
                c.kind != tally_core::LocalHostCollectorKind::McpConfigs
                    || c.status == tally_core::SnapshotCollectionStatus::Complete
            })
        })
        .map(|coverage| coverage.connector_instance_id)
        .collect())
}

async fn build(state: &AppState, review_generation: u64) -> Result<Snapshot, ApiError> {
    // Read before grouping: a change during the build leaves this snapshot stale on purpose.
    let estate_generation = ESTATE_GENERATION.load(Ordering::SeqCst);
    let installation = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ApiError::dependency)?
        .installation_id;
    let as_of = Utc::now().timestamp_millis();
    let timer = Instant::now();
    // One aggregation: paging would re-aggregate the whole projection for every page.
    let mut records = state
        .observations
        .estate_scan(MAX_ESTATE_RECORDS + 1)
        .await
        .map_err(ApiError::dependency)?;
    let scan_limited = records.len() > MAX_ESTATE_RECORDS as usize;
    records.truncate(MAX_ESTATE_RECORDS as usize);
    let mut rows = model::group(&records);
    let latest_scans: HashMap<Uuid, i64> = state
        .postgres
        .local_host_liveness()
        .await
        .map_err(ApiError::dependency)?
        .into_iter()
        .filter_map(|(source, latest, _)| Some((source, latest?.timestamp_millis())))
        .collect();
    model::mark_stopped(&mut rows, &latest_scans);
    let mcp_complete = mcp_complete(state, installation).await?;
    model::drop_removed_mcp(&mut rows, &latest_scans, &mcp_complete);
    let records: HashMap<Uuid, EstateRecord> = records.into_iter().map(|r| (r.id, r)).collect();
    let pairs = model::same_device_pairs(&rows);
    let rows = model::fold(rows, &pairs);
    let mut rows = fold_confirmed(state, installation, rows).await?;
    let primaries: Vec<EstateRecord> = rows
        .iter()
        .filter_map(|row| records.get(&row.ai_ids[0]).cloned())
        .collect();
    let enriched = crate::estate::enrich_records(state, primaries, false).await?;
    let mut governance = HashMap::<Uuid, Review>::new();
    let mut names = HashMap::<Uuid, String>::new();
    for value in enriched {
        let Some(id) = value["id"].as_str().and_then(|v| v.parse::<Uuid>().ok()) else {
            continue;
        };
        governance.insert(id, Review::of(&value));
        if let Some(name) = value["detail"]["name"].as_str() {
            names.insert(id, name.to_owned());
        }
    }
    // Analysts search by the source names they configured, as well as by connector type.
    let sources = connector_names(state).await?;
    for row in &mut rows {
        let mut names: Vec<String> = row
            .evidence
            .iter()
            .filter_map(|e| sources.get(&e.connector_id).cloned())
            .collect();
        names.sort();
        names.dedup();
        row.search_terms.extend(names);
    }
    // Registry providers carry catalog IDs in the projection; show their registry names.
    for row in rows.iter_mut().filter(|row| row.ai_kind == "provider") {
        if let Some(name) = names.get(&row.ai_ids[0]).filter(|name| **name != row.name) {
            row.search_terms.push(name.clone());
            row.name.clone_from(name);
        }
    }
    tracing::debug!(records = records.len(), rows = rows.len(), elapsed = ?timer.elapsed(), "AI inventory snapshot built");
    let review = rows
        .iter()
        .map(|row| {
            (
                row.key.clone(),
                governance.get(&row.ai_ids[0]).copied().unwrap_or_default(),
            )
        })
        .collect();
    Ok(Snapshot {
        source: Arc::downgrade(&state.observations),
        built: Instant::now(),
        as_of,
        installation,
        rows: Arc::new(rows),
        records: Arc::new(records),
        review,
        review_generation,
        estate_generation,
        scan_limited,
    })
}

/// Folds the same product on the same device only when the existing resolver places both rows'
/// newest evidence on one device entity. Hostname equality only nominates a candidate.
async fn fold_confirmed(
    state: &AppState,
    installation: Uuid,
    rows: Vec<Row>,
) -> Result<Vec<Row>, ApiError> {
    let pairs = model::fold_candidates(&rows);
    if pairs.is_empty() {
        return Ok(rows);
    }
    let mut indexes: Vec<usize> = pairs.iter().flat_map(|(a, b)| [*a, *b]).collect();
    indexes.sort_unstable();
    indexes.dedup();
    indexes.truncate(MAX_FOLD_CANDIDATES);
    let mut devices = HashMap::<usize, Uuid>::new();
    for chunk in indexes.chunks(8) {
        let mut tasks = tokio::task::JoinSet::new();
        for &index in chunk {
            let Some(observation) = rows[index]
                .evidence
                .iter()
                .max_by_key(|e| e.last_seen)
                .map(|e| e.observation_id)
            else {
                continue;
            };
            let state = state.clone();
            tasks.spawn(async move {
                let Some(observation) = state
                    .observations
                    .get_observation(observation)
                    .await
                    .map_err(ApiError::dependency)?
                else {
                    return Ok(None);
                };
                let context = state
                    .postgres
                    .activity_identity_context(
                        installation,
                        &tally_core::ActivityAttribution::from(&observation),
                    )
                    .await
                    .map_err(ApiError::dependency)?;
                let device = &context["device"];
                let resolved = matches!(device["status"].as_str(), Some("observed" | "correlated"));
                Ok::<_, ApiError>(
                    resolved
                        .then(|| device["device_id"].as_str()?.parse().ok())
                        .flatten()
                        .map(|id| (index, id)),
                )
            });
        }
        while let Some(result) = tasks.join_next().await {
            if let Some((index, device)) = result.map_err(ApiError::dependency)?? {
                devices.insert(index, device);
            }
        }
    }
    let confirmed: Vec<(usize, usize)> = pairs
        .into_iter()
        .filter(|(a, b)| devices.get(a).is_some_and(|d| devices.get(b) == Some(d)))
        .collect();
    Ok(model::fold(rows, &confirmed))
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(super) struct InventoryQuery {
    /// Matches AI name, location, provider, product, related destinations, sources and
    /// source-reported identities.
    q: Option<String>,
    /// Comma-separated categories (where the AI was found): `device`, `cloud`, `browser`,
    /// `network`.
    category: Option<String>,
    /// Comma-separated surfaces (the kind of AI), e.g. `device_app,network`.
    surface: Option<String>,
    /// Comma-separated evidence states; a row matches when any in-scope evidence has the state.
    evidence: Option<String>,
    /// `sanctioned`, `unsanctioned`, `authorization_queue` (decidable, no decision yet),
    /// `unreviewed` (no decision, including neutral inventory) or `flagged`.
    review: Option<String>,
    /// Activity window in days (1-365, default 30). Inventory states are not windowed.
    window_days: Option<u16>,
    limit: Option<u16>,
    cursor: Option<String>,
    /// Rebuild instead of reusing rows grouped in the last few seconds.
    fresh: Option<bool>,
}

struct Filter {
    term: String,
    categories: Vec<Category>,
    surfaces: Vec<Surface>,
    states: Vec<EvidenceState>,
    review: Option<String>,
    since: i64,
    days: u16,
}

impl Filter {
    fn parse(query: &InventoryQuery, as_of: i64) -> Result<Self, ApiError> {
        let list = |value: &Option<String>| {
            value
                .as_deref()
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let categories = list(&query.category)
            .iter()
            .map(|v| Category::parse(v))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_category"))?;
        let surfaces = list(&query.surface)
            .iter()
            .map(|v| Surface::parse(v))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_surface"))?;
        let states = list(&query.evidence)
            .iter()
            .map(|v| EvidenceState::parse(v))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_evidence_state"))?;
        let review = query.review.clone().filter(|v| !v.is_empty());
        if review.as_deref().is_some_and(|v| {
            !matches!(
                v,
                "sanctioned" | "unsanctioned" | "authorization_queue" | "unreviewed" | "flagged"
            )
        }) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_review_filter",
            ));
        }
        let days = query.window_days.unwrap_or(30).clamp(1, 365);
        Ok(Self {
            term: query
                .q
                .as_deref()
                .unwrap_or("")
                .trim()
                .chars()
                .take(256)
                .collect::<String>()
                .to_lowercase(),
            categories,
            surfaces,
            states,
            review,
            since: as_of - i64::from(days) * DAY_MS,
            days,
        })
    }

    /// `skip` leaves one facet unfiltered so its counts show what selecting another value yields.
    fn admits(&self, row: &Row, review: Review, skip: Option<&str>) -> bool {
        let Some(_) = row.state(self.since) else {
            return false;
        };
        row.matches(&self.term)
            && (skip == Some("category")
                || self.categories.is_empty()
                || self.categories.contains(&row.category()))
            && (skip == Some("surface")
                || self.surfaces.is_empty()
                || self.surfaces.contains(&row.surface))
            && (skip == Some("evidence")
                || self.states.is_empty()
                || row
                    .scoped(self.since)
                    .any(|e| self.states.contains(&e.state)))
            && (skip == Some("review")
                || match self.review.as_deref() {
                    Some("sanctioned") => review.status == ReviewStatus::Sanctioned,
                    Some("unsanctioned") => review.status == ReviewStatus::Unsanctioned,
                    Some("authorization_queue") => {
                        review.status == ReviewStatus::AuthorizationQueue
                    }
                    Some("unreviewed") => review.sanctioned.is_none(),
                    Some("flagged") => review.flagged,
                    _ => true,
                })
    }

    fn scope(&self) -> Value {
        json!({
            "window_days": self.days,
            "since": self.since,
            "activity": format!("Activity evidence from the last {} days", self.days),
            "inventory": "Installed, configured, seat and access evidence uses current source membership; no-longer-reported items are labelled, not hidden.",
        })
    }
}

fn matching<'a>(snapshot: &'a Snapshot, filter: &Filter) -> Vec<&'a Row> {
    let mut rows: Vec<&Row> = snapshot
        .rows
        .iter()
        .filter(|row| filter.admits(row, snapshot.review[&row.key], None))
        .collect();
    rows.sort_by_cached_key(|row| (row.order(filter.since), row.key.clone()));
    rows
}

fn facets(snapshot: &Snapshot, filter: &Filter) -> Value {
    let mut categories = BTreeMap::<&str, usize>::new();
    let mut surfaces = BTreeMap::<&str, usize>::new();
    let mut states = BTreeMap::<&str, usize>::new();
    let mut reviews = BTreeMap::<&str, usize>::new();
    let (mut all, mut flagged) = (0, 0);
    for row in snapshot.rows.iter() {
        let review = snapshot.review[&row.key];
        if filter.admits(row, review, Some("review")) {
            all += 1;
            flagged += usize::from(review.flagged);
            *reviews.entry(review.status.as_str()).or_default() += 1;
        }
        if filter.admits(row, review, Some("category")) {
            *categories.entry(row.category().as_str()).or_default() += 1;
        }
        if filter.admits(row, review, Some("surface")) {
            *surfaces.entry(row.surface.as_str()).or_default() += 1;
        }
        if filter.admits(row, review, Some("evidence"))
            && let Some(state) = row.state(filter.since)
        {
            *states.entry(state.as_str()).or_default() += 1;
        }
    }
    json!({
        "category": Category::ALL.iter().map(|c| json!({"value": c.as_str(), "label": c.label(), "count": categories.get(c.as_str()).copied().unwrap_or(0)})).collect::<Vec<_>>(),
        "surface": Surface::ALL.iter().map(|s| json!({"value": s.as_str(), "label": s.label(), "count": surfaces.get(s.as_str()).copied().unwrap_or(0)})).collect::<Vec<_>>(),
        "evidence": EvidenceState::ALL.iter().map(|s| json!({"value": s.as_str(), "label": text::state_label(*s), "count": states.get(s.as_str()).copied().unwrap_or(0)})).collect::<Vec<_>>(),
        // Counts under every other filter; "all" includes neutral inventory with no decision.
        "review": std::iter::once(json!({"value": "", "label": "All AI", "count": all}))
            .chain(ReviewStatus::ALL.iter().map(|s| json!({"value": s.as_str(), "label": s.label(), "count": reviews.get(s.as_str()).copied().unwrap_or(0)})))
            .chain(std::iter::once(json!({"value": "flagged", "label": "Flagged", "count": flagged})))
            .collect::<Vec<_>>(),
    })
}

/// The full sort key of the last row on the page, so the next page starts exactly after it.
fn cursor_of(row: &Row, since: i64) -> String {
    let (inventory, Reverse(time), state) = row.order(since);
    let state = state.map_or("-", EvidenceState::as_str);
    format!("{}~{time}~{state}~{}", u8::from(inventory), row.key)
}

fn after_cursor<'a>(
    rows: Vec<&'a Row>,
    cursor: Option<&str>,
    since: i64,
) -> Result<Vec<&'a Row>, ApiError> {
    let Some(cursor) = cursor.filter(|c| !c.is_empty()) else {
        return Ok(rows);
    };
    let mut parts = cursor.splitn(4, '~');
    let (inventory, time, state, key) = (|| {
        let inventory = match parts.next()? {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        let time = parts.next()?.parse::<i64>().ok()?;
        let state = match parts.next()? {
            "-" => None,
            value => Some(EvidenceState::parse(value)?),
        };
        Some((inventory, time, state, parts.next()?))
    })()
    .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_cursor"))?;
    let after = ((inventory, Reverse(time), state), key);
    Ok(rows
        .into_iter()
        .filter(|row| (row.order(since), row.key.as_str()) > after)
        .collect())
}

/// Connector display names; source labels are untrusted text and are only ever rendered as text.
async fn connector_names(state: &AppState) -> Result<HashMap<Uuid, String>, ApiError> {
    Ok(state
        .postgres
        .list_connector_labels()
        .await
        .map_err(ApiError::dependency)?
        .into_iter()
        .map(|c| {
            let name = [c.friendly_name, c.display_name]
                .into_iter()
                .find(|n| !n.trim().is_empty())
                .unwrap_or_else(|| c.connector_type.replace('_', " "));
            (c.connector_instance_id, name)
        })
        .collect())
}

fn source_name(names: &HashMap<Uuid, String>, id: Uuid, kind: &str) -> String {
    names
        .get(&id)
        .cloned()
        .unwrap_or_else(|| kind.replace('_', " "))
}

fn identity_label(identity: &Value) -> Option<String> {
    ["email", "display_label", "source_subject"]
        .iter()
        .find_map(|k| identity[*k].as_str().filter(|v| !v.is_empty()))
        .map(str::to_owned)
}

fn directory_name(directory: &Value) -> Option<String> {
    (directory["status"] == "matched")
        .then(|| {
            directory["profile"]["display_name"]
                .as_str()
                .map(str::to_owned)
        })
        .flatten()
}

/// Turns one resolved observation into explicit, role-labelled associations.
#[allow(clippy::too_many_lines)] // Each identity source keeps its own role and basis.
fn associations_of(
    observation: &tally_core::Observation,
    context: &Value,
    state: EvidenceState,
    source: &str,
    location: Option<&str>,
    names: &HashMap<Uuid, String>,
    now: i64,
) -> Vec<Association> {
    let mut out = Vec::new();
    let place = location.unwrap_or("this location");
    if let Some(identity) = &observation.actor.identity {
        let value = serde_json::to_value(identity).unwrap_or_default();
        let role = observation
            .inventory
            .user_role
            .as_ref()
            .and_then(|r| serde_json::to_value(r).ok()?.as_str().map(str::to_owned))
            .unwrap_or_else(|| {
                if state.is_activity() {
                    "source_reported_user"
                } else {
                    "associated_user"
                }
                .into()
            });
        out.push(Association {
            label: directory_name(&context["directory"]).or_else(|| identity_label(&value)),
            basis: format!("{source} reported this identity with the evidence."),
            role,
            status: "observed".into(),
            source: Some(source.to_owned()),
            valid_until: None,
            observation_id: Some(observation.observation_id),
        });
    }
    // The subject a SaaS source names on the installation or seat itself. An association by
    // assignment, never a request actor.
    if let Some(tally_core::SaasInventoryEvidence::Record(
        tally_core::SaasInventoryRecord::ApplicationInstallation {
            subject: Some(subject),
            ..
        }
        | tally_core::SaasInventoryRecord::SeatAssignment { subject, .. },
    )) = observation.saas_inventory.as_ref().map(|s| &s.evidence)
        && let Some(identity) = &subject.identity
    {
        let value = serde_json::to_value(identity).unwrap_or_default();
        out.push(Association {
            label: identity_label(&value),
            basis: format!(
                "{source} names this user as the {} for this record.",
                if state == EvidenceState::SeatAssigned {
                    "seat assignee"
                } else {
                    "installation subject"
                }
            ),
            role: if state == EvidenceState::SeatAssigned {
                "seat_assignee"
            } else {
                "associated_user"
            }
            .into(),
            status: "observed".into(),
            source: Some(source.to_owned()),
            valid_until: None,
            observation_id: Some(observation.observation_id),
        });
    }
    let process = &context["process"];
    match process["status"].as_str() {
        Some("correlated") if process["process_account"].is_object() => out.push(Association {
            role: "process_account".into(),
            label: identity_label(&process["process_account"]),
            status: "correlated".into(),
            source: Some(source.to_owned()),
            basis: format!("The same process on {place} was reported with this account."),
            valid_until: None,
            observation_id: process["observation_id"]
                .as_str()
                .and_then(|v| v.parse().ok()),
        }),
        Some("ambiguous") => out.push(Association {
            role: "process_account".into(),
            label: None,
            status: "ambiguous".into(),
            source: Some(source.to_owned()),
            basis: "Process records for this device conflict.".into(),
            valid_until: None,
            observation_id: None,
        }),
        _ => {}
    }
    if context["device"]["status"] == "ambiguous" && observation.actor.identity.is_none() {
        out.push(Association {
            role: "device_owner".into(),
            label: None,
            status: "ambiguous".into(),
            source: Some(source.to_owned()),
            basis: context["device"]["reason"]
                .as_str()
                .unwrap_or("The device could not be resolved to one record.")
                .to_owned(),
            valid_until: None,
            observation_id: None,
        });
    }
    for user in context["related_users"].as_array().into_iter().flatten() {
        let role = user["role"]
            .as_str()
            .unwrap_or("associated_user")
            .to_owned();
        let link_source = user["connector_instance_id"]
            .as_str()
            .and_then(|v| v.parse::<Uuid>().ok())
            .map_or_else(
                || "a directory source".to_owned(),
                |id| source_name(names, id, "source"),
            );
        let valid_until = user["valid_until"].as_str().map(str::to_owned);
        let expired = valid_until
            .as_deref()
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
            .is_some_and(|v| v.timestamp_millis() < now);
        out.push(Association {
            label: directory_name(&user["directory"]).or_else(|| identity_label(&user["identity"])),
            basis: format!(
                "{} is associated with {place} as its {} according to {link_source}.",
                directory_name(&user["directory"])
                    .or_else(|| identity_label(&user["identity"]))
                    .unwrap_or_else(|| "An identity".into()),
                text::role_label(&role, None),
            ),
            role,
            status: if expired { "expired" } else { "correlated" }.into(),
            source: Some(link_source),
            valid_until,
            observation_id: user["observation_id"].as_str().and_then(|v| v.parse().ok()),
        });
    }
    let resource = &context["resource"];
    for candidate in resource["candidates"].as_array().into_iter().flatten() {
        let role = candidate["role"]
            .as_str()
            .unwrap_or("associated_user")
            .to_owned();
        let link_source = candidate["connector_instance_id"]
            .as_str()
            .and_then(|v| v.parse::<Uuid>().ok())
            .map_or_else(
                || "a source".to_owned(),
                |id| source_name(names, id, "source"),
            );
        out.push(Association {
            label: directory_name(&candidate["directory"])
                .or_else(|| identity_label(&candidate["identity"])),
            basis: format!(
                "{link_source} reports this identity as the resource's {}.",
                text::role_label(&role, Some(state))
            ),
            role,
            status: if resource["status"] == "ambiguous" {
                "ambiguous"
            } else {
                "correlated"
            }
            .into(),
            source: Some(link_source),
            valid_until: candidate["valid_until"].as_str().map(str::to_owned),
            observation_id: candidate["observation_id"]
                .as_str()
                .and_then(|v| v.parse().ok()),
        });
    }
    out
}

struct Identity {
    associations: Vec<Association>,
    truncated: bool,
    expired_evidence: usize,
    device: Option<Value>,
}

/// Grant and seat subjects keep their own role whatever the row's strongest evidence is.
fn subject_role(identity: &model::ReportedIdentity) -> String {
    match (identity.role.as_str(), identity.state) {
        ("associated_user", EvidenceState::AccessGranted) => "grant_subject".into(),
        ("associated_user", EvidenceState::SeatAssigned) => "seat_assignee".into(),
        (role, _) => role.to_owned(),
    }
}

/// Resolves identity for one row from its newest in-scope evidence observations.
async fn resolve_identity(
    state: &AppState,
    snapshot: &Snapshot,
    row: &Row,
    since: i64,
    limit: usize,
    names: &HashMap<Uuid, String>,
) -> Result<Identity, ApiError> {
    let mut evidence: Vec<&model::Evidence> = row.scoped(since).collect();
    evidence.sort_by_key(|e| std::cmp::Reverse(e.last_seen));
    let mut seen = Vec::new();
    for item in evidence {
        // A grant or seat names its subject on the record itself (`reported_identities`); the
        // resolver adds only what the source holds about the app, so the newest one per source
        // is enough. Resolving every grant would repeat that work per person.
        let subject_listed = matches!(
            item.state,
            EvidenceState::AccessGranted | EvidenceState::SeatAssigned
        ) && seen.iter().any(|(_, other): &(Uuid, &model::Evidence)| {
            other.state == item.state && other.connector_id == item.connector_id
        });
        if !subject_listed && !seen.iter().any(|(id, _)| *id == item.observation_id) {
            seen.push((item.observation_id, item));
        }
    }
    let truncated = seen.len() > limit;
    seen.truncate(limit);
    let location = row
        .location
        .as_ref()
        .map(|l| text::location_display(l.kind, &l.label));
    let now = Utc::now().timestamp_millis();
    let mut associations: Vec<Association> = row
        .reported_identities
        .iter()
        .map(|identity| Association {
            role: subject_role(identity),
            label: Some(identity.label.clone()),
            status: "observed".into(),
            source: None,
            basis: format!(
                "The source reported this identity as the {}.",
                text::role_label(&identity.role, Some(identity.state))
            ),
            valid_until: None,
            observation_id: None,
        })
        .collect();
    let mut expired_evidence = 0;
    let mut device = None;
    let mut tasks = tokio::task::JoinSet::new();
    for (observation_id, item) in seen {
        let state = state.clone();
        let installation = snapshot.installation;
        let item_state = item.state;
        let source = source_name(names, item.connector_id, &item.connector_type);
        tasks.spawn(async move {
            let Some(observation) = state
                .observations
                .get_observation(observation_id)
                .await
                .map_err(ApiError::dependency)?
            else {
                return Ok::<_, ApiError>(None);
            };
            let context = state
                .postgres
                .activity_identity_context(
                    installation,
                    &tally_core::ActivityAttribution::from(&observation),
                )
                .await
                .map_err(ApiError::dependency)?;
            Ok(Some((observation, context, item_state, source)))
        });
    }
    while let Some(result) = tasks.join_next().await {
        match result.map_err(ApiError::dependency)?? {
            None => expired_evidence += 1,
            Some((observation, context, item_state, source)) => {
                if device.is_none() && context["device"]["device_id"].is_string() {
                    device = Some(context["device"].clone());
                }
                for association in associations_of(
                    &observation,
                    &context,
                    item_state,
                    &source,
                    location.as_deref(),
                    names,
                    now,
                ) {
                    if !associations.iter().any(|a| {
                        a.label == association.label
                            && a.role == association.role
                            && a.status == association.status
                    }) {
                        associations.push(association);
                    }
                }
            }
        }
    }
    Ok(Identity {
        associations,
        truncated,
        expired_evidence,
        device,
    })
}

fn role_counts(associations: &[Association], state: EvidenceState) -> Vec<Value> {
    let mut counts = BTreeMap::<&str, usize>::new();
    for a in associations.iter().filter(|a| a.label.is_some()) {
        *counts.entry(a.role.as_str()).or_default() += 1;
    }
    counts
        .into_iter()
        .map(|(role, count)| {
            let label = text::role_label(role, Some(state));
            json!({"role": role, "role_label": if count == 1 { label.clone() } else { text::plural(&label) }, "count": count})
        })
        .collect()
}

fn row_view(
    row: &Row,
    snapshot: &Snapshot,
    since: i64,
    enriched: Option<&Value>,
    identity: &Identity,
    names: &HashMap<Uuid, String>,
) -> Value {
    let state = row.state(since).unwrap_or(EvidenceState::Reported);
    let inventory_state = enriched.and_then(|value| {
        [
            "software_context",
            "oauth_context",
            "saas_inventory_context",
        ]
        .iter()
        .find_map(|k| value[*k]["state"].as_str())
    });
    // Activity-only rows have no inventory membership to report.
    let lifecycle = if inventory_state.is_none() && row.scoped(since).all(|e| e.state.is_activity())
    {
        "not_applicable"
    } else {
        text::lifecycle(inventory_state)
    };
    let lead = row.scoped(since).find(|e| e.state == state);
    let location = row
        .location
        .as_ref()
        .map(|l| text::location_display(l.kind, &l.label));
    let mut sources: Vec<Value> = Vec::new();
    for item in row.scoped(since) {
        let name = source_name(names, item.connector_id, &item.connector_type);
        match sources.iter_mut().find(|s| s["connector_id"] == json!(item.connector_id)) {
            Some(source) => {
                let states = source["states"].as_array_mut().expect("states");
                if !states.contains(&json!(item.state.as_str())) {
                    states.push(json!(item.state.as_str()));
                }
            }
            None => sources.push(json!({"connector_id": item.connector_id, "connector_type": item.connector_type, "name": name, "states": [item.state.as_str()]})),
        }
    }
    let mut states: Vec<EvidenceState> = row.scoped(since).map(|e| e.state).collect();
    states.sort();
    states.dedup();
    let summary = text::identity_summary(&identity.associations, Some(state), identity.truncated);
    let review = snapshot.review.get(&row.key).copied().unwrap_or_default();
    json!({
        "key": row.key,
        "name": row.name,
        "ai_kind": row.ai_kind,
        "ai_ids": row.ai_ids,
        "product": row.product,
        "category": {"value": row.category().as_str(), "label": row.category().label()},
        "surface": {"value": row.surface.as_str(), "label": row.surface.label()},
        "location": row.location.as_ref().map(|l| json!({"id": l.id, "kind": l.kind, "label": l.label, "display": text::location_display(l.kind, &l.label), "full": text::location_full(l.kind, &l.label), "note": text::location_note(l.kind), "hostname_keyed": l.hostname_keyed})),
        "state": {"value": state.as_str(), "label": text::state_label(state), "summary": text::evidence_summary(state, lifecycle), "activity": state.is_activity()},
        "states": states.iter().map(|s| json!({"value": s.as_str(), "label": text::state_label(*s)})).collect::<Vec<_>>(),
        "lifecycle": {"value": lifecycle, "label": text::lifecycle_label(lifecycle), "source_state": inventory_state},
        "evidence_sentence": lead.map(|e| text::evidence_sentence(e.state, &source_name(names, e.connector_id, &e.connector_type), location.as_deref(), e.outcome.as_deref())),
        "outcome": lead.and_then(|e| e.outcome.clone()),
        "sources": sources,
        "evidence_count": row.scoped(since).count(),
        "related_count": row.related_ids.len(),
        // A preview: grants and seats can name thousands of people. The full list is paged
        // by `/ai-inventory/{key}/identities`.
        "identity": {"summary": summary, "associations": identity.associations.iter().take(IDENTITY_PREVIEW).map(|a| {
            let mut value = json!(a);
            value["role_label"] = json!(text::role_label(&a.role, Some(state)));
            value
        }).collect::<Vec<_>>(), "total": identity.associations.len(), "roles": role_counts(&identity.associations, state),
            "truncated": identity.truncated, "expired_evidence": identity.expired_evidence, "device": identity.device, "request_actor_inferred": false},
        "review": review,
        "first_seen": row.first_seen,
        "last_seen": row.last_seen,
        "last_activity": row.last_activity(since),
    })
}

async fn page_views(
    state: &AppState,
    snapshot: &Arc<Snapshot>,
    rows: &[&Row],
    since: i64,
    limit: usize,
    names: &HashMap<Uuid, String>,
) -> Result<Vec<Value>, ApiError> {
    let primaries: Vec<EstateRecord> = rows
        .iter()
        .filter_map(|row| snapshot.records.get(&row.ai_ids[0]).cloned())
        .collect();
    let enriched: HashMap<String, Value> = crate::estate::enrich_records(state, primaries, true)
        .await?
        .into_iter()
        .filter_map(|v| Some((v["id"].as_str()?.to_owned(), v)))
        .collect();
    // Rows resolve concurrently, a bounded batch at a time; the page keeps its order.
    let mut identities = Vec::with_capacity(rows.len());
    for batch in rows.chunks(IDENTITY_CONCURRENCY) {
        let mut tasks = tokio::task::JoinSet::new();
        for (offset, row) in batch.iter().enumerate() {
            let (state, snapshot, row, names) = (
                state.clone(),
                snapshot.clone(),
                (*row).clone(),
                names.clone(),
            );
            tasks.spawn(async move {
                resolve_identity(&state, &snapshot, &row, since, limit, &names)
                    .await
                    .map(|identity| (offset, identity))
            });
        }
        let mut resolved = Vec::with_capacity(batch.len());
        while let Some(result) = tasks.join_next().await {
            resolved.push(result.map_err(ApiError::dependency)??);
        }
        resolved.sort_by_key(|(offset, _)| *offset);
        identities.extend(resolved.into_iter().map(|(_, identity)| identity));
    }
    Ok(rows
        .iter()
        .zip(&identities)
        .map(|(row, identity)| {
            row_view(
                row,
                snapshot,
                since,
                enriched.get(&row.ai_ids[0].to_string()),
                identity,
                names,
            )
        })
        .collect())
}

/// Paged AI inventory: one row per AI item and location, grouped in the backend.
#[utoipa::path(get, path = "/api/v1/tally/ai-inventory", operation_id = "ai_inventory", params(InventoryQuery), responses((status = 200, body = serde_json::Value), (status = 400, description = "Invalid filter or cursor")))]
pub(super) async fn list(
    State(state): State<AppState>,
    Query(query): Query<InventoryQuery>,
) -> Result<Json<Value>, ApiError> {
    let snapshot = snapshot(&state, query.fresh.unwrap_or(false)).await?;
    let filter = Filter::parse(&query, snapshot.as_of)?;
    let rows = matching(&snapshot, &filter);
    let total = rows.len();
    let limit = query
        .limit
        .map_or(DEFAULT_PAGE, usize::from)
        .clamp(1, MAX_PAGE);
    let remaining = after_cursor(rows, query.cursor.as_deref(), filter.since)?;
    let page: Vec<&Row> = remaining.iter().take(limit).copied().collect();
    let next_cursor = (remaining.len() > page.len())
        .then(|| page.last().map(|row| cursor_of(row, filter.since)))
        .flatten();
    let names = connector_names(&state).await?;
    let items = page_views(
        &state,
        &snapshot,
        &page,
        filter.since,
        ROW_OBSERVATIONS,
        &names,
    )
    .await?;
    Ok(Json(json!({
        "as_of": snapshot.as_of,
        "total": total,
        "items": items,
        "next_cursor": next_cursor,
        "facets": facets(&snapshot, &filter),
        "scope": filter.scope(),
        "scan_limited": snapshot.scan_limited,
        "limits": [
            "Search covers AI names, locations, providers, related destinations, sources and identities reported with the evidence. Identities correlated later (for example device owners) appear in rows but are not searched.",
            "Inventory lifecycle is shown per row and is not a filter.",
        ],
    })))
}

/// The full investigation context for one inventory row.
#[utoipa::path(get, path = "/api/v1/tally/ai-inventory/{key}", operation_id = "ai_inventory_item", params(("key" = String, Path), InventoryQuery), responses((status = 200, body = serde_json::Value), (status = 404, description = "Row not found")))]
#[allow(clippy::too_many_lines)] // One response assembles the drawer's progressive sections.
pub(super) async fn item(
    State(state): State<AppState>,
    Path(key): Path<String>,
    Query(query): Query<InventoryQuery>,
) -> Result<Json<Value>, ApiError> {
    let snapshot = snapshot(&state, query.fresh.unwrap_or(false)).await?;
    let filter = Filter::parse(&query, snapshot.as_of)?;
    let row = snapshot
        .rows
        .iter()
        .find(|row| row.key == key)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "inventory_item_not_found"))?;
    let names = connector_names(&state).await?;
    let view = page_views(
        &state,
        &snapshot,
        &[row],
        filter.since,
        DETAIL_OBSERVATIONS,
        &names,
    )
    .await?
    .pop()
    .unwrap_or_default();
    let location = row
        .location
        .as_ref()
        .map(|l| text::location_display(l.kind, &l.label));
    // Records of one kind from one source are one entry: 500 users' grants to one app are one
    // piece of evidence with a count, not 500 entries. The newest record speaks for the group.
    let mut groups: Vec<(&model::Evidence, usize, i64, i64, bool)> = Vec::new();
    for e in &row.evidence {
        let in_scope = !e.state.is_activity() || e.last_seen >= filter.since;
        match groups.iter_mut().find(|(g, ..)| {
            g.state == e.state
                && g.connector_id == e.connector_id
                && g.relationship == e.relationship
                && g.outcome == e.outcome
        }) {
            Some((lead, count, first, last, scoped)) => {
                *count += 1;
                *first = (*first).min(e.first_seen);
                *last = (*last).max(e.last_seen);
                *scoped |= in_scope;
                if e.last_seen > lead.last_seen {
                    *lead = e;
                }
            }
            None => groups.push((e, 1, e.first_seen, e.last_seen, in_scope)),
        }
    }
    let evidence: Vec<Value> = groups
        .iter()
        .map(|(e, count, first, last, in_scope)| {
            let source = source_name(&names, e.connector_id, &e.connector_type);
            json!({
                "state": {"value": e.state.as_str(), "label": text::state_label(e.state)},
                "in_scope": in_scope,
                "count": count,
                "sentence": if *count > 1 {
                    text::evidence_group_sentence(e.state, &source, location.as_deref(), *count)
                } else {
                    text::evidence_sentence(e.state, &source, location.as_deref(), e.outcome.as_deref())
                },
                "source": source,
                "connector_id": e.connector_id,
                "connector_type": e.connector_type,
                "relationship": e.relationship,
                "observation_id": e.observation_id,
                "record_id": e.record_id,
                "related": e.related_id.and_then(|id| snapshot.records.get(&id)).map(|r| json!({"id": r.id, "kind": r.detail.kind, "name": r.detail.name})),
                "first_seen": first,
                "last_seen": last,
                "outcome": e.outcome,
                "mcp_evidence": e.mcp,
            })
        })
        .collect();
    // Enrich only what the drawer shows: the primary record, one example of each other kind
    // and a bounded set of related records.
    let mut ids: Vec<Uuid> = Vec::new();
    let mut kinds = Vec::new();
    for id in &row.ai_ids {
        let kind = snapshot.records.get(id).map(|r| {
            (
                r.detail.kind.clone(),
                r.detail.oauth.as_ref().map(|o| o.dataset),
            )
        });
        if ids.is_empty() || (!kinds.contains(&kind) && ids.len() < DETAIL_RECORD_KINDS) {
            kinds.push(kind);
            ids.push(*id);
        }
    }
    ids.extend(row.related_ids.iter().take(DETAIL_RELATED_RECORDS).copied());
    let records: Vec<EstateRecord> = ids
        .iter()
        .filter_map(|id| snapshot.records.get(id).cloned())
        .collect();
    let records = crate::estate::enrich_records(&state, records, true).await?;
    let state_counts: Vec<(EvidenceState, usize)> =
        groups.iter().fold(Vec::new(), |mut acc, (e, count, ..)| {
            match acc.iter_mut().find(|(s, _)| *s == e.state) {
                Some((_, n)) => *n += count,
                None => acc.push((e.state, *count)),
            }
            acc
        });
    let people = view["identity"]["roles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| {
            matches!(
                r["role"].as_str(),
                Some("grant_subject" | "seat_assignee" | "associated_user")
            )
        })
        .filter_map(|r| r["count"].as_u64())
        .max()
        .unwrap_or(0);
    let related: Vec<Value> = row
        .location
        .as_ref()
        .and_then(|l| l.id)
        .map(|location| {
            let mut others: Vec<(EvidenceState, &Row)> = snapshot
                .rows
                .iter()
                .filter(|other| {
                    other.key != row.key
                        && other.location.as_ref().and_then(|l| l.id) == Some(location)
                })
                .map(|other| {
                    (
                        other.state(filter.since).unwrap_or(EvidenceState::Reported),
                        other,
                    )
                })
                .collect();
            // Running items first, so they are never cut off by installed or on-disk ones.
            others.sort_by(|(a, x), (b, y)| a.cmp(b).then_with(|| x.name.cmp(&y.name)));
            others
                .into_iter()
                .take(25)
                .map(|(state, other)| {
                    json!({"key": other.key, "name": other.name, "surface": other.surface.label(), "state": text::state_label(state), "state_value": state.as_str(), "same_product": other.product.is_some() && other.product == row.product})
                })
                .collect()
        })
        .unwrap_or_default();
    let creators: Vec<&Value> = view["identity"]["associations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["role"] == "creator")
        .collect();
    Ok(Json(json!({
        "as_of": snapshot.as_of,
        "item": view,
        "evidence": evidence,
        "evidence_total": row.evidence.len(),
        "meaning": text::meaning(&row.name, location.as_deref(), &state_counts, usize::try_from(people).unwrap_or(usize::MAX)),
        "records": records,
        "records_total": row.ai_ids.len() + row.related_ids.len(),
        "related_items": related,
        "creator": if creators.is_empty() { json!({"reported": false, "label": "Not reported"}) } else { json!({"reported": true, "associations": creators}) },
        "timeline": {
            "first_observed": row.first_seen,
            "last_observed": row.last_seen,
            "last_activity_in_scope": row.last_activity(filter.since),
            "notes": [
                "First observed is the earliest retained evidence, not the creation time.",
                "Inventory refresh times are not usage times.",
            ],
        },
        "scope": filter.scope(),
    })))
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(super) struct IdentityQuery {
    /// Matches the reported label (for example an email address).
    q: Option<String>,
    /// Filter by role, e.g. `grant_subject`.
    role: Option<String>,
    offset: Option<usize>,
    limit: Option<u16>,
}

/// Every identity sources reported for one row (grant subjects, seat assignees, reported users),
/// paged and searchable. Served from the snapshot: no per-person resolution.
#[utoipa::path(get, path = "/api/v1/tally/ai-inventory/{key}/identities", operation_id = "ai_inventory_identities", params(("key" = String, Path, description = "Inventory row key"), IdentityQuery), responses((status = 200, body = serde_json::Value), (status = 404, description = "Unknown row")))]
pub(super) async fn identities(
    State(state): State<AppState>,
    Path(key): Path<String>,
    Query(query): Query<IdentityQuery>,
) -> Result<Json<Value>, ApiError> {
    let snapshot = snapshot(&state, false).await?;
    let row = snapshot
        .rows
        .iter()
        .find(|row| row.key == key)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "inventory_item_not_found"))?;
    let term = query.q.as_deref().unwrap_or("").trim().to_lowercase();
    let mut matching: Vec<&model::ReportedIdentity> = row
        .reported_identities
        .iter()
        .filter(|i| term.is_empty() || i.label.to_lowercase().contains(&term))
        .filter(|i| {
            query
                .role
                .as_deref()
                .is_none_or(|role| subject_role(i) == role)
        })
        .collect();
    matching.sort_by(|a, b| a.label.cmp(&b.label));
    let offset = query.offset.unwrap_or(0);
    let limit = usize::from(query.limit.unwrap_or(50).clamp(1, 200));
    let items: Vec<Value> = matching
        .iter()
        .skip(offset)
        .take(limit)
        .map(|i| {
            let role = subject_role(i);
            json!({"label": i.label, "role": role, "role_label": text::role_label(&role, Some(i.state)), "evidence": text::state_label(i.state)})
        })
        .collect();
    Ok(Json(json!({
        "total": matching.len(),
        "items": items,
        "next_offset": (offset + limit < matching.len()).then_some(offset + limit),
    })))
}

/// Decision counts let the map show where unsanctioned and undecided AI sits.
fn decision_counts<'a>(snapshot: &Snapshot, rows: impl IntoIterator<Item = &'a &'a Row>) -> Value {
    let mut counts = BTreeMap::<&str, usize>::new();
    for row in rows {
        let status = snapshot
            .review
            .get(&row.key)
            .copied()
            .unwrap_or_default()
            .status;
        *counts.entry(status.as_str()).or_default() += 1;
    }
    json!(counts)
}

type Locations<'a> = BTreeMap<String, (Value, Vec<&'a Row>)>;

fn location_node(
    snapshot: &Snapshot,
    since: i64,
    category: Category,
    key: &str,
    (location, rows): &(Value, Vec<&Row>),
) -> Value {
    json!({
        "id": format!("location:{}:{key}", category.as_str()),
        "kind": "location",
        "category": category.as_str(),
        "location_kind": location["kind"],
        "label": location["label"],
        "full": location["full"],
        "search": location["search"],
        "note": location["note"],
        "count": rows.len(),
        "review": decision_counts(snapshot, rows.iter()),
        "more": rows.len().saturating_sub(GRAPH_ITEMS),
        "children": rows.iter().take(GRAPH_ITEMS).map(|row| {
            let state = row.state(since).unwrap_or(EvidenceState::Reported);
            let review = snapshot.review.get(&row.key).copied().unwrap_or_default();
            json!({"id": format!("item:{}", row.key), "kind": "item", "key": row.key, "label": row.name, "ai_kind": row.ai_kind, "category": category.as_str(), "surface": row.surface.as_str(), "state": {"value": state.as_str(), "label": text::state_label(state)}, "sanctioned": review.sanctioned, "decision": review.status.as_str(), "children": []})
        }).collect::<Vec<_>>(),
    })
}

/// Locations of one surface, busiest first, bounded for the map.
fn surface_node(
    snapshot: &Snapshot,
    since: i64,
    category: Category,
    locations: Locations<'_>,
) -> Value {
    let count: usize = locations.values().map(|(_, rows)| rows.len()).sum();
    let review = decision_counts(
        snapshot,
        locations.values().flat_map(|(_, rows)| rows.iter()),
    );
    let mut locations: Vec<(String, (Value, Vec<&Row>))> = locations.into_iter().collect();
    locations.sort_by(|a, b| {
        let last = |rows: &Vec<&Row>| rows.iter().map(|r| r.last_activity(since)).max();
        last(&b.1.1).cmp(&last(&a.1.1)).then_with(|| a.0.cmp(&b.0))
    });
    json!({
        "id": format!("category:{}", category.as_str()),
        "kind": "category",
        "category": category.as_str(),
        "label": category.label(),
        "count": count,
        "review": review,
        "more": locations.len().saturating_sub(GRAPH_LOCATIONS),
        "children": locations.iter().take(GRAPH_LOCATIONS).map(|(key, place)| location_node(snapshot, since, category, key, place)).collect::<Vec<_>>(),
    })
}

/// Groups rows as surface (coding agents, models, browsers, framework agents, AI apps), then
/// location.
fn graph_children(snapshot: &Snapshot, filter: &Filter, rows: &[&Row]) -> Vec<Value> {
    let mut tree = BTreeMap::<Category, Locations>::new();
    for row in rows {
        let (location_key, location) = match &row.location {
            Some(l) => (
                // One computer reported by several sources has one device id per source; the map
                // shows it once, by name.
                match l.id {
                    Some(id) if l.kind != "device" => id.to_string(),
                    _ => format!("{}:{}", l.kind, l.label.to_lowercase()),
                },
                json!({
                    "kind": l.kind,
                    "label": text::map_label(l.kind, &l.label),
                    "full": text::location_full(l.kind, &l.label),
                    "search": l.label,
                    "note": text::location_note(l.kind),
                }),
            ),
            None => (
                "none".into(),
                json!({"kind": "none", "label": "Location not reported"}),
            ),
        };
        tree.entry(row.category())
            .or_default()
            .entry(location_key)
            .or_insert_with(|| (location, Vec::new()))
            .1
            .push(row);
    }
    tree.into_iter()
        .map(|(category, locations)| surface_node(snapshot, filter.since, category, locations))
        .collect()
}

/// Top-down view: estate, surface (coding agents, models, browsers, framework agents, AI apps),
/// location, AI item. Counts are exact; children are bounded.
#[utoipa::path(get, path = "/api/v1/tally/ai-inventory/graph", operation_id = "ai_inventory_graph", params(InventoryQuery), responses((status = 200, body = serde_json::Value)))]
pub(super) async fn graph(
    State(state): State<AppState>,
    Query(query): Query<InventoryQuery>,
) -> Result<Json<Value>, ApiError> {
    let snapshot = snapshot(&state, query.fresh.unwrap_or(false)).await?;
    let filter = Filter::parse(&query, snapshot.as_of)?;
    let rows = matching(&snapshot, &filter);
    let children = graph_children(&snapshot, &filter, &rows);
    Ok(Json(json!({
        "as_of": snapshot.as_of,
        "total": rows.len(),
        "scan_limited": snapshot.scan_limited,
        "scope": filter.scope(),
        "root": {"id": "estate", "kind": "estate", "label": "AI estate", "count": rows.len(), "review": decision_counts(&snapshot, rows.iter()), "more": 0, "children": children},
    })))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod http_tests;
