//! Actual CLI and keyboard-driven TUI against the authorized HTTPS preview and real PostgreSQL.
use chrono::Utc;
use serde_json::{Value, json};
use std::{path::Path, process::Stdio};
use tally_core::OAuthProvider;
use tally_store_postgres::{
    ConnectorJobMode, ConnectorJobSpec, ConnectorJobStatus, ConnectorRunRecord, ConnectorRunStatus,
    PostgresStore,
};
use tokio::{io::AsyncWriteExt, process::Command};
use uuid::Uuid;

async fn cli(
    origin: &str,
    session: &Path,
    args: &[&str],
    password: Option<&str>,
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tally"));
    command
        .args(["--url", origin, "--session-file"])
        .arg(session)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if password.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn().unwrap();
    if let Some(password) = password {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(password.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    child.wait_with_output().await.unwrap()
}
#[allow(clippy::needless_pass_by_value)] // Consume the subprocess result after checking status and decoding it.
fn parsed(output: std::process::Output) -> Value {
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
#[ignore = "requires authorized TALLY_TERMINAL_NATIVE_URL/EMAIL/PASSWORD and TALLY_POSTGRES_URL for tally_enhancements_preview"]
#[allow(clippy::too_many_lines)]
async fn cli_and_terminal_operate_real_native_auth_inventory_schedules_and_history() {
    let origin = std::env::var("TALLY_TERMINAL_NATIVE_URL").unwrap();
    assert!(origin.starts_with("https://"));
    let email = std::env::var("TALLY_TERMINAL_NATIVE_EMAIL").unwrap();
    let password = std::env::var("TALLY_TERMINAL_NATIVE_PASSWORD").unwrap();
    let url = std::env::var("TALLY_POSTGRES_URL").unwrap();
    assert!(url.ends_with("/tally_enhancements_preview"));
    let store = PostgresStore::connect(&url).await.unwrap();
    let installation = store
        .get_or_create_installation_identity()
        .await
        .unwrap()
        .installation_id;
    let connector = Uuid::now_v7();
    let at = Utc::now();
    let name = format!("P1 terminal fixture {connector}");
    store
        .register_connector_named(
            installation,
            connector,
            &tally_connectors::oauth::descriptor(OAuthProvider::Okta),
            Some(&name),
        )
        .await
        .unwrap();
    // No vendor credentials: a queued attempt fails locally before any vendor HTTP request.
    store
        .put_connector_job(&ConnectorJobSpec {
            job_id: Uuid::now_v7(),
            connector_instance_id: connector,
            mode: ConnectorJobMode::Scheduled,
            status: ConnectorJobStatus::Paused,
            schedule_seconds: Some(3600),
            next_run_at: None,
            config_refs: json!({"kind":"oauth_inventory_v1","provider":"okta"}),
            credentials: None,
            updated_at: at,
        })
        .await
        .unwrap();
    store
        .record_connector_run(&ConnectorRunRecord {
            run_id: Uuid::now_v7(),
            connector_instance_id: connector,
            installation_id: installation,
            connector_type: tally_connectors::oauth::descriptor(OAuthProvider::Okta).connector_type,
            status: ConnectorRunStatus::Failed,
            started_at: at,
            completed_at: at,
            cursor_before: String::new(),
            cursor_after: String::new(),
            first_source_at: None,
            last_source_at: None,
            records_read: 0,
            accepted: 0,
            ignored: 0,
            rejected: 0,
            deduplicated: 0,
            batch_id: None,
            error_code: Some("fixture_not_configured".into()),
            redaction_digest: "a".repeat(64),
        })
        .await
        .unwrap();
    let result = tokio::spawn(async move {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let session = directory.path().join("session.json");
        let user = parsed(
            cli(
                &origin,
                &session,
                &["login", "--email", &email, "--password-stdin"],
                Some(&password),
            )
            .await,
        );
        assert_eq!(user["user"]["role"], "admin");
        let overview = parsed(cli(&origin, &session, &["overview"], None).await);
        assert!(overview["connectors"].is_number());
        let connectors = parsed(cli(&origin, &session, &["connectors"], None).await);
        assert!(
            connectors["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["connector_instance_id"] == connector.to_string())
        );
        for args in [
            &["inventory"][..],
            &["findings"][..],
            &["capabilities"][..],
            &["registry", "providers"][..],
            &["registry", "models"][..],
            &["registry", "mcp"][..],
        ] {
            parsed(cli(&origin, &session, args, None).await);
        }
        let events = parsed(cli(&origin, &session, &["events", "--page-size", "2"], None).await);
        assert!(events["snapshot"].is_number());
        let second = parsed(
            cli(
                &origin,
                &session,
                &[
                    "events",
                    "--page",
                    "2",
                    "--page-size",
                    "2",
                    "--snapshot",
                    &events["snapshot"].to_string(),
                ],
                None,
            )
            .await,
        );
        assert_eq!(second["snapshot"], events["snapshot"]);
        let history = parsed(
            cli(
                &origin,
                &session,
                &["history", &connector.to_string()],
                None,
            )
            .await,
        );
        assert_eq!(history["items"][0]["error_code"], "fixture_not_configured");
        let paused_sync = cli(&origin, &session, &["sync", &connector.to_string()], None).await;
        assert!(!paused_sync.status.success());
        assert!(String::from_utf8_lossy(&paused_sync.stderr).contains("409"));
        let export = directory.path().join("terminal-export.json");
        let python =
            std::env::var("TALLY_TERMINAL_TEST_PYTHON").unwrap_or_else(|_| "python3".into());
        let output = Command::new(python)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/terminal_pty.py"))
            .args([env!("CARGO_BIN_EXE_tally"), &origin])
            .arg(&session)
            .arg(&name)
            .arg(&export)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "PTY test: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let saved: Value = serde_json::from_slice(&std::fs::read(export).unwrap()).unwrap();
        assert!(saved["items"].is_array());
        let after = parsed(cli(&origin, &session, &["connectors"], None).await);
        let job = after["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["connector_instance_id"] == connector.to_string())
            .unwrap();
        assert_eq!(job["status"], "paused");
        parsed(cli(&origin, &session, &["logout"], None).await);
        assert!(!session.exists());
        assert!(
            !cli(&origin, &session, &["overview"], None)
                .await
                .status
                .success()
        );
    })
    .await;
    // Clean up only this test's source, even if an assertion failed.
    store
        .delete_connector(installation, connector, Utc::now())
        .await
        .unwrap();
    result.unwrap();
}
