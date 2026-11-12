//! Keeps scanning the computer Tally runs on after an administrator pressed **Scan this
//! computer**, until scanning is stopped in the console. "Watching" is an active credential for
//! this computer's source, exactly as for a computer running `tally scan`.
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct SelfWatch {
    due: Option<Instant>,
    /// Findings of the last snapshot stored, so unchanged rounds send only a heartbeat.
    last: Option<String>,
}

impl SelfWatch {
    pub(crate) async fn tick(&mut self, state: &tally_api::AppState, auth: &sqlx::PgPool) {
        if self.due.is_some_and(|due| Instant::now() < due) {
            return;
        }
        self.due = Some(Instant::now() + INTERVAL);
        let Some(source) = tally_api::local_host::self_source_id(state).await else {
            return;
        };
        if !crate::auth::local_host::watching(auth, source).await {
            self.last = None;
            return;
        }
        if let Err(error) = tally_api::local_host::self_watch(state, &mut self.last).await {
            tracing::warn!(?error, "watching this computer failed; retrying next round");
        }
    }
}
