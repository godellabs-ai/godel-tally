//! Turns the plain-text rejections of axum's extractors (malformed path, query or JSON body,
//! wrong content type, oversized body) into the API's `application/json` problem body, so every
//! 4xx the API sends has the documented shape (BUG-079).
use axum::{
    body::to_bytes,
    extract::Request,
    http::{StatusCode, header::CONTENT_TYPE},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::ApiError;

pub async fn as_problem(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let status = response.status();
    let plain_text = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/plain"));
    let code = match status {
        StatusCode::BAD_REQUEST => "invalid_request",
        StatusCode::PAYLOAD_TOO_LARGE => "request_too_large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
        StatusCode::UNPROCESSABLE_ENTITY => "invalid_request_body",
        _ => return response,
    };
    if !plain_text {
        return response;
    }
    let bytes = to_bytes(response.into_body(), 8 * 1024)
        .await
        .unwrap_or_default();
    // The extractor names the field and the reason, for example "missing field `email`".
    let detail: String = String::from_utf8_lossy(&bytes)
        .chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect();
    let mut problem = ApiError::new(status, code);
    problem.detail = Some(detail);
    problem.into_response()
}

#[cfg(test)]
mod tests {
    use axum::{Json, Router, body::Body, http::Request, routing::post};
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    #[derive(serde::Deserialize)]
    struct Input {
        #[allow(dead_code)]
        email: String,
    }

    async fn app_call(content_type: &str, body: &str) -> (StatusCode, String, Value) {
        let app = Router::new()
            .route("/x", post(|Json(_): Json<Input>| async { "ok" }))
            .layer(axum::middleware::from_fn(as_problem));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/x")
                    .header(CONTENT_TYPE, content_type)
                    .body(Body::from(body.to_owned()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let kind = response.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = to_bytes(response.into_body(), 1 << 16).await.unwrap();
        (
            status,
            kind,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn extractor_rejections_are_json_problems_with_the_reason() {
        let (status, kind, body) = app_call("text/plain", "{}").await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(kind.starts_with("application/json"), "{kind}");
        assert_eq!(body["code"], "unsupported_media_type");
        let (status, kind, body) = app_call("application/json", "{}").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(kind.starts_with("application/json"), "{kind}");
        assert_eq!(body["code"], "invalid_request_body");
        assert!(body["detail"].as_str().unwrap().contains("email"), "{body}");
        let (status, _, _) = app_call("application/json", r#"{"email":"a@b.test"}"#).await;
        assert_eq!(status, StatusCode::OK);
    }
}
