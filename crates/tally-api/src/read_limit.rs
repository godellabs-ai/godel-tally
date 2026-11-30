//! Admission control for the expensive read endpoints (BUG-073).
//!
//! The inventory, estate, activity and event-stream reads aggregate large `ClickHouse` tables. A
//! handful of operators refreshing at once used to queue unbounded work in `ClickHouse` and make the
//! cheap pages slow too. At most [`MAX_CONCURRENT`] of them run at a time; a request that cannot
//! start within [`MAX_WAIT`] gets `503 reads_busy` with `Retry-After` instead of waiting out a
//! client timeout.
use std::{sync::Arc, time::Duration};

use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header::RETRY_AFTER},
    middleware::Next,
    response::{IntoResponse, Response},
};
use tokio::sync::Semaphore;

pub(crate) const MAX_CONCURRENT: usize = 4;
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub(crate) struct ReadLimiter {
    permits: Arc<Semaphore>,
    wait: Duration,
}

impl ReadLimiter {
    pub(crate) fn new(concurrent: usize, wait: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(concurrent)),
            wait,
        }
    }
}

/// The reads that aggregate the estate or the retained events.
pub(crate) fn is_heavy_read(method: &axum::http::Method, path: &str) -> bool {
    let read = method == axum::http::Method::GET || method == axum::http::Method::HEAD;
    let heavy = path == "/api/v1/tally/estate"
        || path.starts_with("/api/v1/tally/estate/activity")
        || path.starts_with("/api/v1/tally/ai-inventory")
        || path == "/api/v1/tally/event-stream";
    heavy && (read || path.ends_with("/activity/query"))
}

pub(crate) async fn limit(
    State(limiter): State<ReadLimiter>,
    request: Request,
    next: Next,
) -> Response {
    if !is_heavy_read(request.method(), request.uri().path()) {
        return next.run(request).await;
    }
    let permit = tokio::time::timeout(limiter.wait, limiter.permits.clone().acquire_owned()).await;
    let Ok(Ok(_permit)) = permit else {
        let mut response = (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({
                "type": "urn:godel-tally:problem:reads_busy",
                "title": "reads busy",
                "status": 503,
                "code": "reads_busy",
                "detail": "Too many large reads are running. Retry shortly.",
            })),
        )
            .into_response();
        let seconds = limiter.wait.as_secs().max(1).to_string();
        response.headers_mut().insert(
            RETRY_AFTER,
            HeaderValue::from_str(&seconds).unwrap_or(HeaderValue::from_static("3")),
        );
        return response;
    };
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, http::Request, middleware::from_fn_with_state, routing::get};
    use tower::ServiceExt;

    async fn slow() -> &'static str {
        tokio::time::sleep(Duration::from_millis(300)).await;
        "ok"
    }

    fn app(concurrent: usize) -> Router {
        Router::new()
            .route("/api/v1/tally/ai-inventory", get(slow))
            .route("/api/v1/tally/overview", get(slow))
            .layer(from_fn_with_state(
                ReadLimiter::new(concurrent, Duration::from_millis(50)),
                limit,
            ))
    }

    async fn status(app: &Router, uri: &str) -> (StatusCode, Option<String>) {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let retry = response
            .headers()
            .get(RETRY_AFTER)
            .map(|v| v.to_str().unwrap().to_owned());
        (response.status(), retry)
    }

    async fn all(
        app: &Router,
        uri: &'static str,
        count: usize,
    ) -> Vec<(StatusCode, Option<String>)> {
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..count {
            let app = app.clone();
            set.spawn(async move { status(&app, uri).await });
        }
        let mut out = Vec::new();
        while let Some(done) = set.join_next().await {
            out.push(done.unwrap());
        }
        out
    }

    #[tokio::test]
    async fn heavy_reads_beyond_the_cap_are_shed_with_retry_after_and_cheap_reads_are_not() {
        let app = app(2);
        let results = all(&app, "/api/v1/tally/ai-inventory", 5).await;
        let ok = results.iter().filter(|(s, _)| *s == StatusCode::OK).count();
        let shed: Vec<_> = results
            .iter()
            .filter(|(s, _)| *s == StatusCode::SERVICE_UNAVAILABLE)
            .collect();
        assert_eq!(ok, 2, "only the cap runs at once: {results:?}");
        assert_eq!(shed.len(), 3);
        assert!(shed.iter().all(|(_, retry)| retry.as_deref() == Some("1")));
        // Cheap pages never queue behind heavy reads.
        assert!(
            all(&app, "/api/v1/tally/overview", 5)
                .await
                .iter()
                .all(|(s, _)| *s == StatusCode::OK)
        );
        // Capacity returns once the reads finish.
        assert_eq!(
            status(&app, "/api/v1/tally/ai-inventory").await.0,
            StatusCode::OK
        );
    }

    #[test]
    fn only_expensive_reads_are_limited() {
        use axum::http::Method;
        assert!(is_heavy_read(
            &Method::GET,
            "/api/v1/tally/ai-inventory/graph"
        ));
        assert!(is_heavy_read(&Method::GET, "/api/v1/tally/estate"));
        assert!(is_heavy_read(&Method::GET, "/api/v1/tally/event-stream"));
        assert!(!is_heavy_read(&Method::GET, "/api/v1/tally/overview"));
        assert!(!is_heavy_read(&Method::GET, "/api/v1/tally/audit"));
        assert!(!is_heavy_read(&Method::POST, "/api/v1/tally/imports"));
    }
}
