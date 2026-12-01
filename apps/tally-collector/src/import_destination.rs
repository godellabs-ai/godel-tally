use super::{
    ApiImportCommitRequest, ApiImportPreviewRequest, ApiImportPreviewResponse, ApiImportSource,
    CloudImportSource, CommitReceipt, Context, MAX_IMPORT_BYTES, Result, Router, Serialize,
    StatusCode, ensure, safe_lineage_id,
};

pub(super) async fn commit_through_in_process_api(
    routes: &Router,
    source: &ApiImportSource<'_>,
) -> Result<CommitReceipt> {
    ensure!(
        safe_lineage_id(source.source_lineage_id),
        "unsafe source lineage ID"
    );
    let data = std::str::from_utf8(source.input).context("connector source must be UTF-8")?;
    let preview_request = ApiImportPreviewRequest {
        source_rows_ignored: source.source_rows_ignored,
        adapter: source.adapter.key(),
        connector_instance_id: source.connector_instance_id,
        source_lineage_id: source.source_lineage_id,
        checkpoint: source.checkpoint,
        observed_at: source.cloud.map(|cloud| cloud.observed_at),
        cloud_scope: source.cloud.map(CloudImportSource::api_scope),
        casb_account_id: source.casb_account_id,
        data,
    };
    let preview_response =
        in_process_json(routes, "/api/v1/tally/imports/preview", &preview_request).await?;
    ensure!(
        preview_response.status() == StatusCode::OK,
        "the in-process Tally preview rejected the connector batch"
    );
    let preview_body = axum::body::to_bytes(preview_response.into_body(), MAX_IMPORT_BYTES * 2)
        .await
        .context("read in-process Tally preview")?;
    let preview: ApiImportPreviewResponse =
        serde_json::from_slice(&preview_body).context("decode in-process Tally preview")?;
    ensure!(
        !preview.writes_data && !preview.source_bytes_retained && !preview.content_retained,
        "the in-process Tally preview violated the privacy contract"
    );
    ensure!(
        preview.canonical_digest == source.expected_canonical_digest,
        "the in-process Tally preview did not match the connector normalization"
    );

    let commit_request = ApiImportCommitRequest {
        preview: preview_request,
        confirm_canonical_digest: &preview.canonical_digest,
    };
    let commit_response = in_process_json(routes, "/api/v1/tally/imports", &commit_request).await?;
    ensure!(
        commit_response.status() == StatusCode::OK,
        "the in-process Tally API rejected the preview-bound commit"
    );
    let commit_body = axum::body::to_bytes(commit_response.into_body(), 1024 * 1024)
        .await
        .context("read in-process Tally commit receipt")?;
    let receipt: CommitReceipt =
        serde_json::from_slice(&commit_body).context("decode in-process Tally commit receipt")?;
    ensure!(
        receipt.canonical_digest == preview.canonical_digest && !receipt.content_retained,
        "the in-process Tally receipt violated the preview or privacy contract"
    );
    Ok(receipt)
}

async fn in_process_json<T: Serialize>(
    routes: &Router,
    uri: &'static str,
    value: &T,
) -> Result<axum::response::Response> {
    use tower::ServiceExt as _;

    let body = serde_json::to_vec(value).context("encode in-process Tally request")?;
    routes
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri(uri)
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body))
                .context("build in-process Tally request")?,
        )
        .await
        .context("dispatch in-process Tally request")
}
