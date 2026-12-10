use std::{io::IsTerminal, sync::Arc};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::Request,
    http::{HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use tally_config::{LogColor, LogFormat, SecretCipher, TallyConfig};
use tally_store_postgres::PostgresStore;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

mod auth;
#[cfg(test)]
mod auth_integration;
mod container;
mod email;
mod gate_rekey;
mod host;
mod runtime_control;
mod self_watch;
mod supervisor;
mod throttle;
mod ui;

fn main() -> Result<()> {
    // Outbound SDKs enable multiple rustls providers; select one explicitly for TLS serving.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args: Vec<_> = std::env::args().skip(1).collect();
    // Drop container privileges before creating any runtime threads, then re-exec as PID 1.
    if args.first().is_some_and(|arg| arg == "container") {
        anyhow::ensure!(args.len() == 1, "container takes no arguments");
        return container::run();
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main(args))
}

async fn async_main(args: Vec<String>) -> Result<()> {
    // The installer links this program as `tally`; under that name it is the command line.
    if invoked_as_tally() {
        let terminal_args = std::iter::once("tally".to_owned()).chain(args);
        // The command line reports its own failures and picks the exit code (see docs/terminal.md).
        let code = tally_terminal::run_cli_exit(terminal_args).await;
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    if args.first().is_some_and(|arg| arg == "--version") {
        println!("tallyd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.first().is_some_and(|arg| arg == "--help") {
        println!(
            "tallyd [--version | --check-ui | container | healthcheck | supervise | check-tls-host CERT HOST | collector <command> | rekey-for-gate]\nThe Tally server: API, web console, connector worker and Gate upgrades. Configuration: TALLY_* environment variables.\nTo use Tally from a terminal, run `tally` (the installer adds it)."
        );
        return Ok(());
    }
    if args.first().is_some_and(|arg| arg == "--check-ui") {
        anyhow::ensure!(
            cfg!(feature = "embedded-ui"),
            "UI is not embedded; run make build"
        );
        println!("embedded UI is available");
        return Ok(());
    }
    if args.first().is_some_and(|arg| arg == "rekey-for-gate") {
        return gate_rekey::run().await;
    }
    if args.first().is_some_and(|arg| arg == "healthcheck") {
        anyhow::ensure!(args.len() == 1, "healthcheck takes no arguments");
        return container::healthcheck().await;
    }
    if args.first().is_some_and(|arg| arg == "check-tls-host") {
        use rustls::pki_types::pem::PemObject;
        anyhow::ensure!(args.len() == 3, "usage: tallyd check-tls-host CERT HOST");
        let certificate = rustls::pki_types::CertificateDer::from_pem_file(&args[1])?;
        let name = rustls::pki_types::ServerName::try_from(args[2].clone())?;
        webpki::EndEntityCert::try_from(&certificate)?.verify_is_valid_for_subject_name(&name)?;
        return Ok(());
    }
    if args.first().is_some_and(|arg| arg == "check-stopped") {
        anyhow::ensure!(args.len() == 2, "usage: tallyd check-stopped DATA_DIR");
        return supervisor::check_stopped(std::path::Path::new(&args[1]));
    }
    if runtime_control::marker("retired").is_file() {
        return Ok(());
    }
    if args.first().is_none_or(|arg| arg == "supervise") && held_for_newer_data() {
        return Ok(());
    }
    if args.first().is_some_and(|arg| arg == "supervise") {
        anyhow::ensure!(args.len() == 1, "supervise takes no arguments");
        return supervisor::run().await;
    }
    if args.first().is_some_and(|arg| arg == "collector") {
        return tally_collector::run_cli(
            std::iter::once("tally-collector".to_owned()).chain(args.into_iter().skip(1)),
        )
        .await;
    }
    anyhow::ensure!(args.is_empty(), "unknown argument; use --help");
    let config = TallyConfig::from_env().context("load Tally configuration")?;
    init_tracing(&config)?;

    match run(config).await {
        Err(error) if is_newer_data(&error) => hold_for_newer_data(&error),
        other => other,
    }
}

/// Whether this program was started under the name `tally` (through the installer's link).
/// The link's own name counts, not the file it points to.
fn invoked_as_tally() -> bool {
    std::env::args_os()
        .next()
        .as_deref()
        .map(std::path::Path::new)
        .and_then(std::path::Path::file_stem)
        .is_some_and(|name| name == "tally")
}

async fn run(config: TallyConfig) -> Result<()> {
    let _ = tokio::fs::remove_file(runtime_control::marker("writers-drained")).await;
    info!(
        version = env!("CARGO_PKG_VERSION"),
        "starting Tally; connecting to PostgreSQL"
    );
    let postgres = Arc::new(
        PostgresStore::connect(config.postgres_url.expose())
            .await
            .context("connect to PostgreSQL")?,
    );
    info!("applying PostgreSQL migrations");
    postgres.migrate().await.map_err(|error| {
        with_upgrade_hint(anyhow::Error::new(error).context("migrate PostgreSQL"))
    })?;
    let secret_cipher = SecretCipher::from_env().context("load TALLY_SECRET_KEY")?;
    info!("loading Tally registry and runtime");
    let state = tally_api::state_from_store(postgres.clone(), secret_cipher.clone())
        .await
        .context("initialize Tally runtime")?;
    info!("connecting to ClickHouse and applying migrations");
    let state = tally_api::with_clickhouse(
        state,
        &clickhouse_url(
            &std::env::var("TALLY_CLICKHOUSE_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8124?user=tally&password=tally-local".into()),
            std::env::var("TALLY_CLICKHOUSE_PASSWORD")
                .ok()
                .filter(|value| !value.is_empty())
                .as_deref(),
        )?,
        &std::env::var("TALLY_CLICKHOUSE_DATABASE").unwrap_or_else(|_| "tally".into()),
        std::env::var("TALLY_AI_LOG_RETENTION_DAYS")
            .unwrap_or_else(|_| "90".into())
            .parse()
            .context("invalid AI log retention")?,
        true,
    )
    .await
    .context("initialize Tally AI log storage")?;

    info!("initializing authentication and upgrade services");
    let auth_state = init_auth(config.postgres_url.expose(), secret_cipher).await?;
    let host_service = tally_upgrade::prepare()
        .await
        .context("initialize upgrade host runtime")?;
    let host_bind: std::net::SocketAddr = tally_upgrade::setting("BIND")
        .unwrap_or_else(|_| "127.0.0.1:8789".into())
        .parse()?;
    anyhow::ensure!(
        host_bind.ip().is_loopback(),
        "Upgrade service listener must use loopback"
    );
    let host_listener = TcpListener::bind(host_bind)
        .await
        .with_context(|| upgrade_listener_error(host_bind))?;
    let host_routes = host::router(auth_state.clone(), &host_service);
    let collector_state = state.clone();
    let directory = tally_api::scim::router(state.clone());
    let directory_admin = tally_api::scim::admin_routes(state.clone());
    let app = tally_api::router(state)
        .merge(directory_admin)
        .layer(axum::middleware::from_fn_with_state(
            auth_state.clone(),
            auth::require_session,
        ))
        .layer(axum::middleware::from_fn(block_tally_writes_during_upgrade))
        .merge(
            auth::router(auth_state.clone())
                .layer(axum::middleware::from_fn(block_auth_changes_during_upgrade)),
        )
        .merge(directory.layer(axum::middleware::from_fn(block_tally_writes_during_upgrade)))
        .merge(host_routes)
        .fallback_service(ui::router(auth_state.clone()))
        .layer(tower_http::compression::CompressionLayer::new());
    let app = public_origin(app, config.http_bind)?;
    run_services(
        config,
        app,
        host_listener,
        host_service.router,
        collector_state,
        auth_state,
    )
    .await
}

async fn init_auth(
    postgres_url: &str,
    secret_cipher: SecretCipher,
) -> Result<Arc<auth::AuthState>> {
    let auth_pool = sqlx::PgPool::connect(postgres_url)
        .await
        .context("connect standalone authentication database")?;
    let mut auth_migrator = sqlx::migrate!("./migrations");
    auth_migrator.dangerous_set_table_name("tally_auth_migrations");
    auth_migrator.run(&auth_pool).await.map_err(|error| {
        with_upgrade_hint(
            anyhow::Error::new(error).context("migrate standalone authentication tables"),
        )
    })?;
    Ok(Arc::new(auth::AuthState {
        pool: auth_pool,
        collector_import_token: secret_cipher.collector_import_token(),
        cipher: secret_cipher,
        http: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("create email HTTP client")?,
        throttle: Arc::default(),
    }))
}

fn public_origin(app: Router, bind: std::net::SocketAddr) -> Result<Router> {
    // A direct public listener must not trust browser-supplied forwarded headers.
    // The configured public origin also works through the development proxy or a TLS ingress.
    let public_url = std::env::var("TALLY_URL").unwrap_or_else(|_| format!("http://{bind}"));
    public_origin_at(app, &public_url)
}

fn public_origin_at(app: Router, public_url: &str) -> Result<Router> {
    let public = url::Url::parse(public_url).context("invalid TALLY_URL")?;
    anyhow::ensure!(
        matches!(public.scheme(), "http" | "https")
            && public.origin().ascii_serialization() == public_url,
        "TALLY_URL must be an HTTP(S) origin without a path"
    );
    let public_host =
        HeaderValue::from_str(&public[url::Position::BeforeHost..url::Position::AfterPort])?;
    let public_proto = HeaderValue::from_str(public.scheme())?;
    // HSTS would pin every service on a shared name such as localhost to HTTPS, so it is
    // only sent for a real host name served over HTTPS.
    let hsts = public.scheme() == "https"
        && public.domain().is_some_and(|host| {
            !host.eq_ignore_ascii_case("localhost") && !host.ends_with(".localhost")
        });
    Ok(app
        .layer(axum::middleware::from_fn(
            move |request: Request, next: Next| async move {
                let mut response = next.run(request).await;
                add_security_headers(response.headers_mut(), hsts);
                response
            },
        ))
        .layer(axum::middleware::from_fn(
            move |mut request: Request, next: Next| {
                request
                    .headers_mut()
                    .insert("x-forwarded-host", public_host.clone());
                request
                    .headers_mut()
                    .insert("x-forwarded-proto", public_proto.clone());
                async move { next.run(request).await }
            },
        )))
}

/// The console is a static export served from this origin. Next.js inlines its bootstrap
/// scripts, so each of them is allowed by its SHA-256 hash instead of 'unsafe-inline'; React sets
/// inline styles, so styles still need 'unsafe-inline'. Everything else is limited to this origin
/// and the console can never be framed.
fn content_security_policy() -> &'static str {
    static POLICY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    POLICY.get_or_init(|| {
        let hashes = ui::inline_script_sources();
        let hashes = if hashes.is_empty() {
            String::new()
        } else {
            format!(" {}", hashes.join(" "))
        };
        format!(
            "default-src 'self'; script-src 'self'{hashes}; \
            style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; \
            connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; \
            frame-ancestors 'none'"
        )
    })
}

fn add_security_headers(headers: &mut axum::http::HeaderMap, hsts: bool) {
    if !headers.contains_key("content-security-policy")
        && let Ok(policy) = HeaderValue::from_str(content_security_policy())
    {
        headers.insert("content-security-policy", policy);
    }
    let defaults = [
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
        ("cross-origin-opener-policy", "same-origin"),
    ];
    for (name, value) in defaults {
        if !headers.contains_key(name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    }
    if hsts && !headers.contains_key("strict-transport-security") {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000"),
        );
    }
}

async fn run_services(
    config: TallyConfig,
    app: Router,
    host_listener: TcpListener,
    host_router: Router,
    collector_state: tally_api::AppState,
    auth_state: std::sync::Arc<auth::AuthState>,
) -> Result<()> {
    let collector = async move {
        let owner = uuid::Uuid::now_v7();
        let mut self_watch = self_watch::SelfWatch::default();
        let mut backoff = CollectorBackoff::default();
        loop {
            if upgrade_read_only() {
                if runtime_control::writes_drained() {
                    tokio::fs::write(runtime_control::marker("writers-drained"), b"ready").await?;
                }
            } else {
                let _ = tokio::fs::remove_file(runtime_control::marker("writers-drained")).await;
                // A database outage must not take the process down (the API answers 503 and
                // recovers by itself, as it does for ClickHouse): log it and retry with backoff.
                match tally_collector::run_due_connector_jobs(&collector_state, owner, 300).await {
                    Ok(_) => {
                        backoff.succeeded();
                        self_watch.tick(&collector_state, &auth_state.pool).await;
                    }
                    Err(error) => {
                        backoff.failed();
                        tracing::warn!(
                            ?error,
                            consecutive_failures = backoff.failures(),
                            "connector jobs failed; retrying with backoff"
                        );
                    }
                }
            }
            tokio::time::sleep(backoff.delay()).await;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
        result = runtime_control::serve(config.http_bind, app) => result?,
        result = axum::serve(host_listener, host_router) => { result.context("serve upgrade host runtime")?; },
        result = collector => result?,
    }

    Ok(())
}

const NEWER_DATA_ADVICE: &str = "this database was last used by a newer version of Tally; install that version or a newer one \
     (Tally never downgrades data); nothing was changed";

/// A database written by a newer Tally has migrations this binary does not know.
fn is_newer_data(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<sqlx::migrate::MigrateError>(),
            Some(sqlx::migrate::MigrateError::VersionMissing(_))
        )
    })
}

/// Say so, instead of leaving the bare sqlx error ("migration N was previously applied but is missing").
fn with_upgrade_hint(error: anyhow::Error) -> anyhow::Error {
    if is_newer_data(&error) {
        error.context(NEWER_DATA_ADVICE)
    } else {
        error
    }
}

/// Retrying cannot fix newer data, and a service manager would restart a failing Tally every few
/// seconds forever. Record why, then end cleanly (exit 0) so the service stays stopped. The note is
/// ignored once this binary is newer than it, so installing a newer Tally just works.
fn hold_for_newer_data(error: &anyhow::Error) -> Result<()> {
    let note = format!("{error:#}");
    eprintln!("Error: {note}");
    let marker = runtime_control::marker("newer-data");
    if let Some(parent) = marker.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&marker, &note).context("record why Tally is not starting")?;
    Ok(())
}

/// True while a note from `hold_for_newer_data` applies to this binary; it prints that note.
fn held_for_newer_data() -> bool {
    let marker = runtime_control::marker("newer-data");
    let Ok(modified) = std::fs::metadata(&marker).and_then(|meta| meta.modified()) else {
        return false;
    };
    let current = std::env::current_exe()
        .and_then(std::fs::metadata)
        .and_then(|meta| meta.modified());
    if current.is_ok_and(|binary| binary > modified) {
        let _ = std::fs::remove_file(&marker);
        return false;
    }
    let note = std::fs::read_to_string(&marker).unwrap_or_default();
    eprintln!("Tally is not starting: {}", note.trim());
    true
}

#[cfg(test)]
mod migration_hint_tests {
    use super::with_upgrade_hint;

    #[test]
    fn a_database_from_a_newer_tally_gets_an_upgrade_hint() {
        let newer = anyhow::Error::new(sqlx::migrate::MigrateError::VersionMissing(25));
        let message = format!("{:#}", with_upgrade_hint(newer));
        assert!(message.contains("newer version of Tally"), "{message}");
        assert!(message.contains("25"), "{message}");
        let other = anyhow::anyhow!("connection refused");
        assert_eq!(
            format!("{:#}", with_upgrade_hint(other)),
            "connection refused"
        );
    }
}

/// Startup error when the loopback upgrade listener cannot bind: name the port and the setting.
fn upgrade_listener_error(bind: std::net::SocketAddr) -> String {
    format!(
        "bind the upgrade service listener on {bind}: the port is in use or unavailable. \
         Tally listens there on loopback for console upgrades; set TALLY_UPGRADE_BIND to \
         another free loopback address, for example 127.0.0.1:{}",
        bind.port().wrapping_add(1).max(1024)
    )
}

#[cfg(test)]
mod upgrade_listener_tests {
    #[test]
    fn the_error_names_the_port_and_the_setting() {
        let message = super::upgrade_listener_error("127.0.0.1:8789".parse().unwrap());
        assert!(message.contains("127.0.0.1:8789"), "{message}");
        assert!(message.contains("TALLY_UPGRADE_BIND"), "{message}");
        assert!(message.contains("127.0.0.1:8790"), "{message}");
    }
}

/// How long the connector worker waits between rounds: 5 s normally, doubling after each
/// consecutive failure up to one minute, back to 5 s after a success.
#[derive(Default)]
struct CollectorBackoff {
    failures: u32,
}

impl CollectorBackoff {
    const BASE: std::time::Duration = std::time::Duration::from_secs(5);
    const MAX: std::time::Duration = std::time::Duration::from_mins(1);

    fn failed(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }

    fn succeeded(&mut self) {
        self.failures = 0;
    }

    fn failures(&self) -> u32 {
        self.failures
    }

    fn delay(&self) -> std::time::Duration {
        Self::BASE
            .saturating_mul(1_u32 << self.failures.min(6))
            .min(Self::MAX)
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::CollectorBackoff;
    use std::time::Duration;

    #[test]
    fn waits_longer_after_each_failure_and_recovers_after_a_success() {
        let mut backoff = CollectorBackoff::default();
        assert_eq!(backoff.delay(), Duration::from_secs(5));
        let delays = (0..8)
            .map(|_| {
                backoff.failed();
                backoff.delay().as_secs()
            })
            .collect::<Vec<_>>();
        assert_eq!(delays, [10, 20, 40, 60, 60, 60, 60, 60]);
        backoff.succeeded();
        assert_eq!(backoff.delay(), Duration::from_secs(5));
        assert_eq!(backoff.failures(), 0);
    }
}

// Compose supplies the password separately so reserved URL characters remain valid credentials.
fn clickhouse_url(endpoint: &str, password: Option<&str>) -> Result<String> {
    let mut endpoint = url::Url::parse(endpoint).context("invalid ClickHouse URL")?;
    if let Some(password) = password {
        let pairs = endpoint
            .query_pairs()
            .filter(|(k, _)| k != "password")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect::<Vec<_>>();
        endpoint
            .set_password(None)
            .map_err(|()| anyhow::anyhow!("invalid ClickHouse URL"))?;
        endpoint.set_query(None);
        endpoint
            .query_pairs_mut()
            .extend_pairs(pairs)
            .append_pair("password", password);
    }
    Ok(endpoint.into())
}

fn upgrade_read_only() -> bool {
    runtime_control::marker("read-only").is_file()
}

fn upgrade_paused_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({"error":"Tally is read-only while Gate is staged. Complete or cancel the upgrade on the Upgrade page."})),
    ).into_response()
}

async fn block_tally_writes_during_upgrade(request: Request, next: Next) -> Response {
    let _write = (!tally_request_is_read_only(request.method(), request.uri().path()))
        .then(runtime_control::WriteGuard::new);
    let read_only = upgrade_read_only();
    if read_only && !tally_request_is_read_only(request.method(), request.uri().path()) {
        return upgrade_paused_response();
    }
    let mut response = next.run(request).await;
    if read_only {
        response.headers_mut().insert(
            "x-tally-upgrade-read-only",
            HeaderValue::from_static("true"),
        );
    }
    response
}

fn tally_request_is_read_only(method: &Method, path: &str) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        || (*method == Method::POST && path == "/api/v1/tally/estate/activity/query")
}

async fn block_auth_changes_during_upgrade(request: Request, next: Next) -> Response {
    let _write = runtime_control::WriteGuard::new();
    if upgrade_read_only()
        && !matches!(
            *request.method(),
            Method::GET | Method::HEAD | Method::OPTIONS
        )
        && !matches!(
            request.uri().path(),
            "/api/v1/auth/login" | "/api/v1/auth/logout"
        )
    {
        return upgrade_paused_response();
    }
    next.run(request).await
}

fn init_tracing(config: &TallyConfig) -> Result<()> {
    let filter = EnvFilter::try_new(&config.log_filter).context("parse TALLY_LOG")?;
    // Containers and systemd capture stdout without a TTY; `always` opts them in.
    // NO_COLOR also overrides container defaults, while JSON never contains styling.
    let ansi = std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && match config.log_color {
            LogColor::Auto => {
                std::io::stdout().is_terminal() && std::env::var("TERM").as_deref() != Ok("dumb")
            }
            LogColor::Always => true,
            LogColor::Never => false,
        };
    match config.log_format {
        LogFormat::Pretty => tracing_subscriber::fmt()
            .with_ansi(ansi)
            .with_env_filter(filter)
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize tracing: {error}"))?,
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_env_filter(filter)
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize tracing: {error}"))?,
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => (), _ = term.recv() => () }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    #[test]
    fn log_colors_in_captured_output() {
        // Exercise the real process configuration and global subscriber in a child so
        // parallel tests do not race on environment variables or tracing initialization.
        if std::env::var_os("TALLY_TEST_LOG_OUTPUT").is_some() {
            let config = tally_config::TallyConfig::from_env().unwrap();
            super::init_tracing(&config).unwrap();
            let _span = tracing::info_span!("test_span", connector = "test").entered();
            tracing::error!("test error");
            tracing::warn!("test warning");
            tracing::info!("test info");
            tracing::debug!("test debug");
            tracing::trace!("test trace");
            return;
        }

        for (format, color, no_color, colored) in [
            ("pretty", "always", "", true),
            ("pretty", "auto", "", false),
            ("pretty", "never", "", false),
            ("pretty", "always", "1", false),
            ("json", "always", "", false),
        ] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::log_colors_in_captured_output",
                    "--nocapture",
                ])
                .env("TALLY_TEST_LOG_OUTPUT", "1")
                .env("TALLY_LOG", "trace")
                .env("TALLY_LOG_FORMAT", format)
                .env("TALLY_LOG_COLOR", color)
                .env("NO_COLOR", no_color)
                .env("TERM", "dumb")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let text = String::from_utf8(output.stdout).unwrap();
            assert_eq!(text.contains('\u{1b}'), colored, "{text}");
            for (level, code) in [
                ("ERROR", 31),
                ("WARN", 33),
                ("INFO", 32),
                ("DEBUG", 34),
                ("TRACE", 35),
            ] {
                if colored {
                    assert!(
                        text.contains(&format!("\u{1b}[{code}m{level:>5}\u{1b}[0m")),
                        "{text}"
                    );
                } else {
                    assert!(text.contains(level), "{text}");
                }
            }
            if format == "json" {
                let events: Vec<serde_json::Value> = text
                    .lines()
                    .filter(|line| line.starts_with('{'))
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(events.len(), 5);
                assert_eq!(events[0]["level"], "ERROR");
                assert_eq!(events[0]["span"]["connector"], "test");
                assert!(!text.contains("\\u001b"), "{text}");
            }
        }
    }

    pub(crate) fn auth_state() -> std::sync::Arc<super::auth::AuthState> {
        let cipher = tally_config::SecretCipher::from_bytes([7; 32]);
        std::sync::Arc::new(super::auth::AuthState {
            pool: sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://localhost/unused")
                .unwrap(),
            collector_import_token: cipher.collector_import_token(),
            cipher,
            http: reqwest::Client::new(),
            throttle: std::sync::Arc::default(),
        })
    }

    #[tokio::test]
    async fn public_listener_ignores_forged_forwarding_headers() {
        use axum::{Router, body::Body, http::Request, routing::post};
        use tower::ServiceExt;
        let app = Router::new()
            .route("/mutation", post(|| async { "ok" }))
            .layer(axum::middleware::from_fn(super::auth::require_origin));
        let app = super::public_origin_at(app, "https://tally.example:8443").unwrap();
        for (origin, expected) in [
            ("https://attacker.example", 403),
            ("https://tally.example:8443", 200),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mutation")
                        .header("host", "tally.example:8443")
                        .header("origin", origin)
                        .header("x-forwarded-host", "attacker.example")
                        .header("x-forwarded-proto", "https")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), expected);
        }
    }

    #[test]
    fn estate_activity_remains_readable_during_upgrade_without_allowing_writes() {
        use axum::http::Method;
        assert!(super::tally_request_is_read_only(
            &Method::POST,
            "/api/v1/tally/estate/activity/query"
        ));
        for path in [
            "/api/v1/tally/registry/estate-reviews",
            "/api/v1/tally/connectors/schedules",
            "/api/v1/tally/estate/activity/query/extra",
        ] {
            assert!(!super::tally_request_is_read_only(&Method::POST, path));
        }
        assert!(!super::tally_request_is_read_only(
            &Method::DELETE,
            "/api/v1/tally/estate/activity/query"
        ));
    }

    #[test]
    fn clickhouse_password_is_encoded_as_a_single_credential() {
        let endpoint = super::clickhouse_url(
            "http://localhost:8124?user=tally&password=old",
            Some("a&b#c?d%+"),
        )
        .unwrap();
        let url = url::Url::parse(&endpoint).unwrap();
        let pairs = url.query_pairs().collect::<Vec<_>>();
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[1].1, "a&b#c?d%+");
    }

    #[test]
    fn embedded_registry_passes_digest_and_invariant_verification() {
        let (bundle, manifest) =
            tally_api::embedded_registry().expect("verified embedded registry");
        assert_eq!(bundle.version, "2026.11.2");
        assert_eq!(bundle.entries.len(), manifest.entry_count);
        assert_eq!(bundle.fingerprints.len(), manifest.fingerprint_count);
        assert_eq!(
            bundle
                .entries
                .iter()
                .map(|entry| entry.matchers.len())
                .sum::<usize>(),
            manifest.matcher_count
        );
    }
}
