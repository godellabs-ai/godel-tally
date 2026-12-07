//! The production console is compiled into tallyd; no filesystem or Node server is needed.
use axum::{
    body::Body,
    http::{Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};

include!(concat!(env!("OUT_DIR"), "/ui.rs"));

pub fn router(auth: std::sync::Arc<crate::auth::AuthState>) -> axum::Router {
    axum::Router::new()
        .fallback(serve_authenticated)
        .with_state(auth)
}

async fn serve_authenticated(
    axum::extract::State(auth): axum::extract::State<std::sync::Arc<crate::auth::AuthState>>,
    method: Method,
    uri: Uri,
    headers: axum::http::HeaderMap,
) -> Response {
    let public = matches!(
        uri.path(),
        "/signin" | "/forgot-password" | "/reset-password"
    );
    if !public
        && asset(uri.path()).is_some_and(|(_, mime)| mime.starts_with("text/html"))
        && let Err((status, body)) = crate::auth::current_user(&auth, &headers).await
    {
        return if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            (
                [(header::CACHE_CONTROL, "no-store")],
                axum::response::Redirect::to(&signin_location(&uri)),
            )
                .into_response()
        } else {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::CACHE_CONTROL, "no-store")],
                body,
            )
                .into_response()
        };
    }
    serve(&method, &uri)
}

/// Where a signed-out visitor goes. Approving a terminal's sign-in comes back to that page
/// afterwards, so the person does not have to find it again; every other page starts at the
/// console as before.
fn signin_location(uri: &Uri) -> String {
    use std::fmt::Write as _;
    if uri.path() != "/connect-terminal" {
        return "/signin".to_owned();
    }
    let target = uri
        .path_and_query()
        .map_or(uri.path(), axum::http::uri::PathAndQuery::as_str);
    let mut encoded = String::from("/signin?next=");
    for byte in target.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn asset(path: &str) -> Option<(&'static [u8], &'static str)> {
    if path.starts_with("/api/") || path.split('/').any(|part| part == ".." || part == ".") {
        return None;
    }
    let path = path.trim_start_matches('/');
    let html = if path.is_empty() {
        "index.html".into()
    } else {
        format!("{}.html", path.trim_end_matches('/'))
    };
    ASSETS
        .iter()
        .find(|(name, _)| *name == path || *name == html)
        .map(|(name, bytes)| (*bytes, content_type(name)))
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

pub fn serve(method: &Method, uri: &Uri) -> Response {
    // Unregistered API routes remain missing for every method, including removed mutations.
    if uri.path().starts_with("/api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    if *method != Method::GET && *method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some((bytes, mime)) = asset(uri.path()) else {
        let page = !uri.path().starts_with("/api/")
            && !uri.path().starts_with("/_next/")
            && !uri.path().rsplit('/').next().unwrap_or("").contains('.');
        return if page {
            not_found(method)
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    };
    let cache = if uri.path().starts_with("/_next/static/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Response::builder()
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, cache)
        .header("x-content-type-options", "nosniff")
        .header(header::CONTENT_LENGTH, bytes.len())
        .body(if *method == Method::HEAD {
            Body::empty()
        } else {
            Body::from(bytes)
        })
        .unwrap()
}

/// Unknown pages get the console's own "page not found" document instead of an empty body.
/// Missing build assets and API paths keep a bare 404.
fn not_found(method: &Method) -> Response {
    let Some((bytes, mime)) = ASSETS
        .iter()
        .find(|(name, _)| *name == "404.html")
        .map(|(name, bytes)| (*bytes, content_type(name)))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONTENT_LENGTH, bytes.len())
        .body(if *method == Method::HEAD {
            Body::empty()
        } else {
            Body::from(bytes)
        })
        .unwrap()
}

#[cfg(test)]
mod location_tests {
    use super::*;

    #[test]
    fn only_the_terminal_approval_page_returns_after_sign_in() {
        let location = |uri: &str| signin_location(&uri.parse().unwrap());
        assert_eq!(
            location("/connect-terminal?code=WDJB-MJHT"),
            "/signin?next=%2Fconnect-terminal%3Fcode%3DWDJB-MJHT"
        );
        assert_eq!(
            location("/connect-terminal"),
            "/signin?next=%2Fconnect-terminal"
        );
        for other in [
            "/",
            "/settings",
            "/connect-terminal/extra",
            "/connectors?x=1",
        ] {
            assert_eq!(location(other), "/signin", "{other}");
        }
        // Whatever follows is encoded, so it can never add a second parameter or another site.
        let odd = location("/connect-terminal?code=a&next=//evil.example");
        assert!(!odd.contains('&') && !odd.contains("//evil"), "{odd}");
    }
}

#[cfg(all(test, feature = "embedded-ui"))]
mod tests {
    use super::*;
    #[tokio::test]
    async fn anonymous_pages_redirect_to_signin_and_assets_remain_public() {
        use tower::ServiceExt;
        let app = router(crate::tests::auth_state());
        for (path, status) in [
            ("/", 303),
            ("/settings", 303),
            ("/signin", 200),
            ("/favicon-dark.svg", 200),
            ("/api/missing", 404),
        ] {
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status, "{path}");
            if status == 303 {
                assert_eq!(response.headers()[header::LOCATION], "/signin");
            }
        }
    }

    #[tokio::test]
    async fn serves_pages_and_assets_without_masking_missing_api_routes() {
        for path in [
            "/",
            "/signin",
            "/connectors/",
            "/reset-password",
            "/favicon-dark.svg",
        ] {
            assert_eq!(
                serve(&Method::GET, &path.parse().unwrap()).status(),
                StatusCode::OK,
                "{path}"
            );
        }
        for path in ["/api/missing", "/missing.js", "/../index.html"] {
            assert_eq!(
                serve(&Method::GET, &path.parse().unwrap()).status(),
                StatusCode::NOT_FOUND
            );
        }
        for method in [Method::GET, Method::POST, Method::DELETE] {
            assert_eq!(
                serve(&method, &"/api/missing".parse().unwrap()).status(),
                StatusCode::NOT_FOUND
            );
        }
        let head = serve(&Method::HEAD, &"/".parse().unwrap());
        assert!(
            axum::body::to_bytes(head.into_body(), 1)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            serve(&Method::POST, &"/".parse().unwrap()).status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        let script = ASSETS
            .iter()
            .find(|(path, _)| {
                path.starts_with("_next/static/")
                    && std::path::Path::new(path)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("js"))
            })
            .unwrap();
        let response = serve(&Method::GET, &format!("/{}", script.0).parse().unwrap());
        assert!(
            response.headers()[header::CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("immutable")
        );
    }
}

/// `'sha256-...'` source expressions for every inline `<script>` in the exported console, so the
/// Content-Security-Policy can allow exactly the scripts Next.js inlined and nothing injected.
pub fn inline_script_sources() -> Vec<String> {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    let mut sources = std::collections::BTreeSet::new();
    for (name, bytes) in ASSETS {
        if !std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("html"))
        {
            continue;
        }
        let Ok(html) = std::str::from_utf8(bytes) else {
            continue;
        };
        for body in inline_scripts(html) {
            sources.insert(format!(
                "'sha256-{}'",
                base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body.as_bytes()))
            ));
        }
    }
    sources.into_iter().collect()
}

/// The text of every `<script>` element that has no `src` attribute.
fn inline_scripts(html: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<script") {
        rest = &rest[start + "<script".len()..];
        // Skip look-alikes such as `<scripts>`.
        if !rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '>') {
            continue;
        }
        let Some(open_end) = rest.find('>') else {
            break;
        };
        let attributes = &rest[..open_end];
        let Some(close) = rest[open_end + 1..].find("</script>") else {
            break;
        };
        if !attributes
            .split_ascii_whitespace()
            .any(|a| a.starts_with("src="))
        {
            found.push(&rest[open_end + 1..open_end + 1 + close]);
        }
        rest = &rest[open_end + 1 + close + "</script>".len()..];
    }
    found
}

#[cfg(test)]
mod csp_tests {
    use super::*;

    #[test]
    fn finds_only_inline_scripts() {
        let html = r#"<script src="/a.js" async></script><script>one()</script>
            <scripts>no</scripts><script id="x" type="application/json">{"a":1}</script>"#;
        assert_eq!(inline_scripts(html), vec!["one()", r#"{"a":1}"#]);
    }

    #[cfg(feature = "embedded-ui")]
    #[test]
    fn every_inline_script_of_the_embedded_console_is_allowed_by_hash() {
        let policy = crate::content_security_policy();
        assert!(
            !policy.contains("script-src 'self' 'unsafe-inline'"),
            "{policy}"
        );
        let script_src = policy
            .split(';')
            .find(|directive| directive.trim_start().starts_with("script-src"))
            .unwrap();
        assert!(!script_src.contains("unsafe-inline"), "{script_src}");
        let sources = inline_script_sources();
        assert!(!sources.is_empty(), "the export has inline scripts");
        for source in sources {
            assert!(script_src.contains(&source), "{source} missing");
        }
    }
}
