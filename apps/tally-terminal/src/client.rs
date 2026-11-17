use std::{path::Path, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Method, StatusCode, header};
use serde_json::Value;
use url::Url;

const MAX_RESPONSE: usize = 16 * 1024 * 1024;

/// A request the server answered with an error status, kept so callers can react to it.
#[derive(Debug)]
pub(crate) struct ApiStatus {
    pub status: StatusCode,
    message: String,
}

impl std::fmt::Display for ApiStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiStatus {}

/// The status of a failed request, when the server answered.
pub(crate) fn status_of(error: &anyhow::Error) -> Option<StatusCode> {
    error.downcast_ref::<ApiStatus>().map(|e| e.status)
}

/// A client for one exact origin. Credentials never follow HTTP redirects.
#[derive(Clone)]
pub(crate) struct Api {
    pub origin: Url,
    http: reqwest::Client,
    cookie: Option<header::HeaderValue>,
    /// A computer credential from `tally scan`; used instead of a login.
    credential: Option<header::HeaderValue>,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("origin", &self.origin)
            .field("authenticated", &self.cookie.is_some())
            .field("computer_credential", &self.credential.is_some())
            .finish_non_exhaustive()
    }
}

pub(crate) fn origin(value: &str) -> Result<Url> {
    let url = Url::parse(value).context("Invalid Tally URL")?;
    let loopback = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    ensure!(
        (url.scheme() == "https" || (url.scheme() == "http" && loopback))
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "Use an HTTPS origin without credentials or a path (HTTP is allowed only on loopback)"
    );
    Ok(url)
}

impl Api {
    pub fn new(origin: Url, ca: Option<&Path>) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("godel-tally-terminal/", env!("CARGO_PKG_VERSION")));
        if let Some(ca) = ca {
            let bytes = std::fs::read(ca).context("Read CA certificate")?;
            ensure!(bytes.len() <= 1_048_576, "CA certificate file is too large");
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&bytes)?);
        }
        Ok(Self {
            origin,
            http: builder.build()?,
            cookie: None,
            credential: None,
        })
    }

    pub fn set_cookie(&mut self, cookie: &str) -> Result<()> {
        let mut value = header::HeaderValue::from_str(cookie).context("Invalid session cookie")?;
        value.set_sensitive(true);
        self.cookie = Some(value);
        Ok(())
    }

    /// Authenticates as this computer instead of a person, for the scan routes only.
    pub fn set_credential(&mut self, token: &str) -> Result<()> {
        let mut value =
            header::HeaderValue::from_str(token).context("Invalid computer credential")?;
        value.set_sensitive(true);
        self.credential = Some(value);
        self.cookie = None;
        Ok(())
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value> {
        self.exchange(method, path, query, body)
            .await
            .map(|(value, _)| value)
    }

    pub async fn get(&self, path: &str, query: &[(String, String)]) -> Result<Value> {
        self.request(Method::GET, path, query, None).await
    }

    pub async fn post(&self, path: &str, body: Option<&Value>) -> Result<Value> {
        self.request(Method::POST, path, &[], body).await
    }

    pub async fn exchange(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<(Value, header::HeaderMap)> {
        ensure!(
            path.starts_with("/api/v1/")
                && !path.contains(['?', '#', '\\'])
                && !path.split('/').any(|s| s == ".."),
            "Invalid API path"
        );
        let mut target = self.origin.clone();
        target.set_path(path);
        if !query.is_empty() {
            target.query_pairs_mut().extend_pairs(query);
        }
        let mut request = self
            .http
            .request(method, target)
            .header(header::ORIGIN, self.origin.origin().ascii_serialization())
            .header(header::ACCEPT, "application/json");
        if let Some(cookie) = &self.cookie {
            request = request.header(header::COOKIE, cookie.clone());
        }
        if let Some(credential) = &self.credential {
            request = request.header("x-tally-local-host-token", credential.clone());
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let mut response = request.send().await.map_err(|error| {
            if error.is_timeout() { anyhow::anyhow!("API request timed out; a submitted change may have completed. Refresh before retrying.") }
            else { anyhow::anyhow!("Could not reach Tally; check its address, TLS certificate and connectivity") }
        })?;
        let status = response.status();
        let headers = response.headers().clone();
        if status.is_redirection() {
            bail!(
                "Tally redirected the request; use its final origin or authenticate with the host. Credentials were not forwarded."
            );
        }
        ensure!(
            response
                .content_length()
                .is_none_or(|length| length <= MAX_RESPONSE as u64),
            "API response exceeds 16 MiB"
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.context("Read API response")? {
            ensure!(
                bytes.len().saturating_add(chunk.len()) <= MAX_RESPONSE,
                "API response exceeds 16 MiB"
            );
            bytes.extend_from_slice(&chunk);
        }
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .context("Server did not return JSON; verify the Tally API origin")?
        };
        if !status.is_success() {
            let detail = value
                .get("code")
                .or_else(|| value.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("Request rejected");
            let detail = terminal_text(friendly_code(detail).unwrap_or(detail), 250);
            let hint = match status {
                StatusCode::UNAUTHORIZED if self.credential.is_some() => {
                    " This computer's scanning was stopped in Tally."
                }
                StatusCode::UNAUTHORIZED => " Sign in again with `tallyd cli login`.",
                StatusCode::FORBIDDEN => {
                    " Your account or host policy does not permit this operation."
                }
                StatusCode::CONFLICT => " Refresh the current state before retrying.",
                _ => "",
            };
            return Err(ApiStatus {
                status,
                message: format!("HTTP {}: {detail}.{hint}", status.as_u16()),
            }
            .into());
        }
        Ok((value, headers))
    }
}

/// A sentence for the API codes an operator is most likely to hit from the CLI.
fn friendly_code(code: &str) -> Option<&'static str> {
    Some(match code {
        "mcp_entity_not_discovered" => {
            "That MCP server or tool has not been discovered yet; list what Tally has seen with `tallyd cli registry mcp`"
        }
        "invalid_credentials" => "The email or password is wrong",
        "provider_not_found" | "model_not_found" => {
            "That registry entry does not exist; list entries with `tallyd cli registry providers` or `registry models`"
        }
        _ => return None,
    })
}

/// Source metadata is untrusted terminal text; never interpret escape/control sequences.
pub(crate) fn terminal_text(value: &str, limit: usize) -> String {
    value
        .chars()
        .take(limit)
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '�'
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_origins_require_tls_and_terminal_text_cannot_inject_controls() {
        for url in [
            "http://remote.example",
            "https://u:p@example.com",
            "https://example.com/path",
            "https://example.com?secret=1",
            "file:///tmp/x",
        ] {
            assert!(origin(url).is_err(), "{url}");
        }
        for url in [
            "https://example.com",
            "https://127.0.0.1:2357",
            "http://127.0.0.1:1234",
            "http://[::1]:1234",
        ] {
            assert!(origin(url).is_ok(), "{url}");
        }
        assert_eq!(
            terminal_text("name\x1b]52;clipboard\x07\u{202e}", 100),
            "name�]52;clipboard��"
        );
    }
}
