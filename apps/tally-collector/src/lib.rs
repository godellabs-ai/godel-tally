//! Reusable Tally connector runtime.
//!
//! The standalone binary and embedding products compile the same connector pull and normalization
//! code. An embedding worker can execute one leased due window against an in-process Tally router,
//! avoiding a second daemon and avoiding unauthenticated internal HTTP endpoints.

#![allow(dead_code)]

/// Leases and executes one bounded window of due connector jobs through an in-process Tally API.
///
/// The provider-facing pulls still use the hardened outbound HTTP client. Preview and commit are
/// dispatched through Tally's router in memory, so the exact same admission, deduplication, privacy,
/// and finding projection path is used by standalone Tally and by a host worker.
///
/// # Errors
///
/// Returns an error when jobs cannot be leased or completed, the registry cannot be refreshed, an
/// outbound client cannot be created, or durable connector state cannot be recorded.
#[allow(clippy::too_many_lines)] // One bounded worker tick maintains inventory and executes due jobs.
pub async fn run_due_connector_jobs(
    state: &tally_api::AppState,
    lease_owner: Uuid,
    lease_seconds: u16,
) -> Result<usize> {
    let installation = state.postgres.get_or_create_installation_identity().await?;
    let days = |name: &str, default: u16| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(default)
    };
    state
        .postgres
        .maintain_identity_history(
            installation.installation_id,
            days("TALLY_IDENTITY_HISTORY_RETENTION_DAYS", 365),
            days("TALLY_AI_LOG_RETENTION_DAYS", 90),
        )
        .await?;
    state
        .postgres
        .process_identity_replay()
        .await
        .context("re-enrich bounded identity activity page")?;
    let jobs = state
        .postgres
        .lease_due_connector_jobs(lease_owner, Utc::now(), lease_seconds, 4)
        .await
        .context("lease due Tally connector jobs")?;
    let count = jobs.len();
    if count == 0 {
        return Ok(0);
    }
    tally_api::refresh_registry_overlays(state)
        .await
        .context("refresh Tally registry before connector admission")?;
    let client = collector_http_client()?;
    let routes = tally_api::routes(state.clone());

    // All four leases start at claim time. Running the pulls serially can expire the last lease
    // before its provider request begins, particularly for Falcon's 30-second query polling.
    let mut running = tokio::task::JoinSet::new();
    for job in jobs {
        crate::pull_support::report_due_age(&job, Utc::now());
        let state = state.clone();
        let client = client.clone();
        let routes = routes.clone();
        running.spawn(async move {
            let execution = execute_scheduled_job(
                &state.postgres,
                &state.secret_cipher,
                &client,
                ImportDestination::Embedded(&routes),
                &job,
                Utc::now(),
                lease_seconds,
            );
            tokio::pin!(execution);
            let heartbeat_period = std::time::Duration::from_secs(u64::from(lease_seconds) / 4);
            let mut heartbeat = tokio::time::interval_at(
                tokio::time::Instant::now() + heartbeat_period,
                heartbeat_period,
            );
            let result = loop {
                tokio::select! {
                    result = &mut execution => break result?,
                    _ = heartbeat.tick() => {
                        state.postgres.renew_connector_job_lease(
                            job.job_id,
                            lease_owner,
                            Utc::now(),
                            lease_seconds,
                        ).await.context("renew Tally connector lease while pulling provider data")?;
                    }
                }
            };
            let (outcome, error_code) = match result {
                Ok(outcome) => (outcome, None),
                Err(code) => (ConnectorRunStatus::Failed, Some(code.to_owned())),
            };
            state
                .postgres
                .complete_connector_job(&ConnectorJobCompletion {
                    job_id: job.job_id,
                    lease_owner,
                    outcome,
                    error_code,
                    finished_at: Utc::now(),
                    catch_up: if outcome == ConnectorRunStatus::Completed {
                        crate::pull_support::needs_catch_up(&state.postgres, &job, Utc::now())
                            .await?
                    } else {
                        false
                    },
                })
                .await
                .context("complete Tally connector schedule attempt")?;
            Ok::<(), anyhow::Error>(())
        });
    }
    let mut first_error = None;
    while let Some(result) = running.join_next().await {
        if let Err(error) = result
            .context("Tally connector task panicked")
            .and_then(|value| value)
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(count)
}

// Keep the standalone implementation as the single source for provider pulls and normalization.
// Rust item order is irrelevant, and placing the include last keeps its test module last as well.
include!("main.rs");
