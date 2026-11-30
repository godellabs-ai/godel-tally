use super::{ApiError, AppState, ConnectorJobResponse, Json, Path, Query, StatusCode, Utc};
use axum::extract::State;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ScheduleState {
    paused: bool,
}

#[utoipa::path(post,path="/api/v1/tally/connectors/{connector_instance_id}/schedule-state",
    params(("connector_instance_id"=Uuid,Path)),request_body=ScheduleState,
    responses((status=200,body=ConnectorJobResponse),(status=404,body=super::ProblemDetails),(status=409,body=super::ProblemDetails)))]
pub(super) async fn schedule_state(
    State(state): State<AppState>,
    Path(connector): Path<Uuid>,
    Json(input): Json<ScheduleState>,
) -> Result<Json<ConnectorJobResponse>, ApiError> {
    if super::sample_data::connector_ids(&state)
        .await?
        .contains(&connector)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "sample_connector_read_only",
        ));
    }
    let installation = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ApiError::dependency)?
        .installation_id;
    let job = state
        .postgres
        .set_connector_paused(installation, connector, input.paused, Utc::now())
        .await
        .map_err(ApiError::from_store)?;
    Ok(Json(ConnectorJobResponse::from(job)))
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
pub(super) struct HistoryQuery {
    limit: Option<u16>,
    before: Option<Uuid>,
}

#[utoipa::path(get,path="/api/v1/tally/connectors/{connector_instance_id}/runs",params(("connector_instance_id"=Uuid,Path),HistoryQuery),responses((status=200,body=serde_json::Value),(status=400,body=super::ProblemDetails),(status=404,body=super::ProblemDetails)))]
pub(super) async fn history(
    State(state): State<AppState>,
    Path(connector): Path<Uuid>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = query.limit.unwrap_or(100);
    if !(1..=500).contains(&limit) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_run_history_limit",
        ));
    }
    let installation = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ApiError::dependency)?
        .installation_id;
    Ok(Json(
        state
            .postgres
            .connector_run_history(installation, connector, limit, query.before)
            .await
            .map_err(ApiError::from_store)?,
    ))
}
