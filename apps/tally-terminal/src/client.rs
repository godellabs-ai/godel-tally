use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::{Method, StatusCode, header};
use serde_json::Value;
use url::Url;

use crate::connect::{CONNECT_TIMEOUT_SECS, REQUEST_TIMEOUT_SECS, classify};

const MAX_RESPONSE: usize = 16 * 1024 * 1024;

/// A request the server answered with an error status, kept so callers can react to it.
#[derive(Debug)]
pub(crate) struct ApiStatus {
    pub status: StatusCode,
    /// The server's machine-readable `code` (or `error`), when it sent one.
    pub code: Option<String>,
    pub(crate) message: String,
}

impl std::fmt::Display for ApiStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiStatus {}

impl ApiStatus {
    /// The same rejection with a different sentence (e.g. a failed login is not "sign in again").
    pub fn with_message(&self, message: &str) -> Self {
        Self {
            status: self.status,
            code: self.code.clone(),
            message: message.to_owned(),
        }
    }
}

/// The status of a failed request, when the server answered.
pub(crate) fn status_of(error: &anyhow::Error) -> Option<StatusCode> {
    error.downcast_ref::<ApiStatus>().map(|e| e.status)
}

/// A client for one exact origin. Credentials never follow HTTP redirects.
#[derive(Clone)]
pub(crate) struct Api {
    pub origin: Url,
    http: reqwest::Client,
    /// The `--ca-cert` the user passed, so certificate errors can name it.
    ca: Option<PathBuf>,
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
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
            .user_agent(concat!("godel-tally-terminal/", env!("CARGO_PKG_VERSION")));
        if let Some(ca) = ca {
            for certificate in load_ca(ca)? {
                builder = builder.add_root_certificate(certificate);
            }
        }
        Ok(Self {
            origin,
            http: builder.build().map_err(|error| match ca {
                Some(ca) => anyhow!(
                    "{} is not usable as a CA certificate: {error}",
                    ca.display()
                ),
                None => anyhow!(error),
            })?,
            ca: ca.map(Path::to_path_buf),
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

    /// Forgets the signed-in session, e.g. after sign-out or an expired login.
    pub fn clear_cookie(&mut self) {
        self.cookie = None;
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
        let mut response = request
            .send()
            .await
            .map_err(|error| classify(&error, &self.origin, self.ca.as_deref()))?;
        let status = response.status();
        let headers = response.headers().clone();
        let shown = format!("{}{path}", self.origin.origin().ascii_serialization());
        if status.is_redirection() {
            let location = headers
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(|value| terminal_text(value, 200));
            bail!(
                "{shown} redirected to {}; use the address Tally was configured with in --url. Credentials were not forwarded.",
                location.as_deref().unwrap_or("another address")
            );
        }
        ensure!(
            response
                .content_length()
                .is_none_or(|length| length <= MAX_RESPONSE as u64),
            "The response from {shown} is larger than 16 MiB; narrow the request with --limit or a filter"
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            anyhow!(
                "the connection to {shown} broke while reading the response: {}",
                terminal_text(&error.to_string(), 160)
            )
        })? {
            ensure!(
                bytes.len().saturating_add(chunk.len()) <= MAX_RESPONSE,
                "The response from {shown} is larger than 16 MiB; narrow the request with --limit or a filter"
            );
            bytes.extend_from_slice(&chunk);
        }
        let parsed: Option<Value> = if bytes.is_empty() {
            Some(Value::Null)
        } else {
            serde_json::from_slice(&bytes).ok()
        };
        if !status.is_success() {
            let value = parsed.unwrap_or(Value::Null);
            let code = value
                .get("code")
                .or_else(|| value.get("error"))
                .and_then(Value::as_str);
            let message = if code.is_none() && !bytes.is_empty() && value.is_null() {
                // A proxy's HTML page, or something that is not Tally at all.
                format!(
                    "HTTP {}: {shown} did not send a Tally error body; check that --url is Tally's address.",
                    status.as_u16()
                )
            } else {
                rejection(status, code, &self.origin, self.credential.is_some())
            };
            return Err(ApiStatus {
                status,
                code: machine_code(&value),
                message,
            }
            .into());
        }
        let value = parsed.with_context(|| {
            format!(
                "{shown} did not return JSON (HTTP {}); check that --url is Tally's address",
                status.as_u16()
            )
        })?;
        Ok((value, headers))
    }
}

/// How to invoke this command line in hints: `tally` for the standalone binary, `tallyd cli`
/// when it runs inside `tallyd`.
pub(crate) fn cli_name() -> &'static str {
    static NAME: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        match std::env::current_exe()
            .ok()
            .and_then(|path| path.file_stem().map(std::ffi::OsStr::to_os_string))
        {
            Some(name) if name == "tally" => "tally",
            _ => "tallyd cli",
        }
    })
}

/// The sentence shown for a rejected request: `HTTP <status>: <what happened>. <what to do>`.
fn rejection(status: StatusCode, code: Option<&str>, origin: &Url, computer: bool) -> String {
    let raw = code.unwrap_or("Request rejected");
    if status == StatusCode::FORBIDDEN && raw.starts_with("Invalid request origin") {
        // The server's wording is written for someone with the console open in a browser.
        return format!("HTTP 403: {}", origin_mismatch(raw, origin));
    }
    let friendly = friendly_code(raw);
    let detail = friendly.clone().unwrap_or_else(|| terminal_text(raw, 250));
    let hint = match status {
        StatusCode::UNAUTHORIZED if computer => {
            " This computer's scanning was stopped in Tally.".to_owned()
        }
        StatusCode::UNAUTHORIZED => format!(" Sign in again with `{} login`.", cli_name()),
        StatusCode::FORBIDDEN => {
            " Your account or host policy does not permit this operation.".to_owned()
        }
        StatusCode::CONFLICT if friendly.is_none() => {
            " Refresh the current state before retrying.".to_owned()
        }
        StatusCode::INTERNAL_SERVER_ERROR
        | StatusCode::BAD_GATEWAY
        | StatusCode::SERVICE_UNAVAILABLE
        | StatusCode::GATEWAY_TIMEOUT
            if friendly.is_none() =>
        {
            " Tally had a problem on its side; try again shortly, and check its logs if it persists."
                .to_owned()
        }
        _ => String::new(),
    };
    let stop = if detail.ends_with(['.', '!', '?']) {
        ""
    } else {
        "."
    };
    format!("HTTP {}: {detail}{stop}{hint}", status.as_u16())
}

/// The server's machine-readable code: the `code` field, or an `error` field that is itself a
/// code (`invalid_credentials`) rather than a sentence (`Session expired`).
fn machine_code(body: &Value) -> Option<String> {
    let is_code = |text: &&str| {
        !text.is_empty()
            && text.len() <= 120
            && text.starts_with(|c: char| c.is_ascii_lowercase())
            && text
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    body.get("code")
        .and_then(Value::as_str)
        .filter(is_code)
        .or_else(|| body.get("error").and_then(Value::as_str).filter(is_code))
        .map(str::to_owned)
}

/// The 403 for a request whose `Origin` is not the address Tally is configured for.
fn origin_mismatch(server_message: &str, origin: &Url) -> String {
    let ours = origin.origin().ascii_serialization();
    // "Invalid request origin. Open Tally at <expected> (this page is at <seen>), or ..."
    let expected = server_message
        .split_once("Open Tally at ")
        .and_then(|(_, rest)| rest.split([' ', '(']).next())
        .map(|value| value.trim_end_matches([',', '.']))
        .filter(|value| Url::parse(value).is_ok_and(|u| matches!(u.scheme(), "http" | "https")));
    match expected {
        Some(expected) => format!(
            "Tally expects requests for {} but --url is {ours}; use the address Tally was configured with (--url {}).",
            terminal_text(expected, 120),
            terminal_text(expected, 120)
        ),
        None => format!(
            "Tally rejected --url {ours} as the request origin; use the address Tally was configured with (its TALLY_URL)."
        ),
    }
}

/// A sentence for the API codes an operator is likely to hit from the CLI. Codes this does not
/// know are shown as the server sent them.
#[allow(clippy::too_many_lines)] // One flat table of codes.
fn friendly_code(code: &str) -> Option<String> {
    let cli = cli_name();
    Some(match code {
        "mcp_entity_not_discovered" => format!(
            "That MCP server or tool has not been discovered yet; list what Tally has seen with `{cli} registry mcp`"
        ),
        "invalid_credentials" => "The email or password is wrong".to_owned(),
        "provider_not_found" | "model_not_found" => format!(
            "That registry entry does not exist; list entries with `{cli} registry providers` or `registry models`"
        ),
        "connector_not_found" => format!(
            "That connector does not exist; list connectors with `{cli} connectors`"
        ),
        "connector_job_not_found" => format!(
            "That connector has no schedule or does not exist; list connectors with `{cli} connectors`"
        ),
        "connector_job_leased" | "connector_schedule_leased" => {
            "That connector is running right now; wait for it to finish, then try again".to_owned()
        }
        "connector_job_paused" => format!(
            "That connector's schedule is paused; resume it with `{cli} connectors resume <connector>`"
        ),
        "connector_schedule_invalid" => {
            "The connector file was not accepted; check that acknowledge_source_access is true, interval_seconds is 60 to 86400, friendly_name is plain text and the source fields are valid".to_owned()
        }
        "connector_friendly_name_invalid" => {
            "The connector name is not allowed; use a short plain-text name".to_owned()
        }
        "connector_credentials_reentry_required" => {
            "This connector's saved credentials cannot be reused; include its credentials in the file again".to_owned()
        }
        "connector_destination_forbidden" => {
            "Tally is not allowed to connect to that address; use a destination your administrator permits".to_owned()
        }
        "sample_connector_read_only" => {
            "That connector is evaluation data. It is listed for exploring Tally and cannot be changed or synced".to_owned()
        }
        "inventory_item_not_found" => format!(
            "That AI inventory item was not found; find its key with `{cli} ai`"
        ),
        "estate_entity_not_found" => format!(
            "That estate record was not found; list records with `{cli} inventory`"
        ),
        "finding_not_found" => format!(
            "That finding was not found; list findings with `{cli} findings`"
        ),
        "system_not_found" => format!(
            "That AI system was not found; list items with `{cli} ai`"
        ),
        "registry_provider_domain_missing" => {
            "That provider has no domain recorded in Tally's registry, so a decision cannot be applied to it; add a domain to the provider first".to_owned()
        }
        "registry_sanction_invalid" => format!(
            "That decision was not accepted; check the provider or model with `{cli} registry providers` or `registry models`"
        ),
        "invalid_mcp_decision" => format!(
            "That MCP decision was not accepted; name a server Tally has seen (`{cli} registry mcp`) and use allow, deny or clear"
        ),
        "use_mcp_registry_decisions" => format!("Record MCP decisions with `{cli} decide mcp <server> allow|deny|clear`"),
        "use_registry_sanctions_for_models_and_providers" => {
            format!("Record provider and model decisions with `{cli} decide`")
        }
        "invalid_cursor" | "invalid_findings_cursor" | "invalid_audit_cursor"
        | "invalid_activity_cursor" | "invalid_event_cursor" => {
            "That paging cursor is not valid or has expired; start again from the first page".to_owned()
        }
        "invalid_event_stream_query" => format!(
            "Tally did not accept those event filters; check them with `{cli} events --help`"
        ),
        "invalid_evidence_state" | "invalid_surface" | "invalid_review_filter" => format!(
            "Tally did not accept that filter value; see `{cli} ai --help`"
        ),
        "invalid_run_history_limit" => {
            "That --limit is outside what Tally accepts for history".to_owned()
        }
        "revision_conflict" => {
            "Someone changed this at the same time; refresh and try again".to_owned()
        }
        "dependency_unavailable" => {
            "Tally could not reach one of its own services (its database or analytics store); try again shortly, and check Tally's logs if it persists".to_owned()
        }
        _ => return None,
    })
}

/// A reason without Rust's `(os error N)` suffix, e.g. "No such file or directory".
pub(crate) fn io_reason(error: &std::io::Error) -> String {
    let text = error.to_string();
    text.split(" (os error ").next().unwrap_or(&text).to_owned()
}

/// Reads and checks a `--ca-cert` file: it must exist, be readable and hold at least one PEM
/// certificate. A file that fails here must never turn into a connection error later.
fn load_ca(path: &Path) -> Result<Vec<reqwest::Certificate>> {
    let shown = path.display();
    let cannot = |error: &std::io::Error| anyhow!("cannot read {shown}: {}", io_reason(error));
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| cannot(&e))?
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|e| cannot(&e))?;
    ensure!(
        bytes.len() <= 1_048_576,
        "{shown} is too large to be a CA certificate (limit 1 MiB)"
    );
    let certificates = reqwest::Certificate::from_pem_bundle(&bytes)
        .map_err(|_| anyhow!("{shown} is not a PEM certificate"))?;
    ensure!(
        !certificates.is_empty(),
        "{shown} is not a PEM certificate (no BEGIN CERTIFICATE block found)"
    );
    Ok(certificates)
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
