//! What each computer's latest scan could read, so a blocked collector is shown rather than
//! mistaken for "no AI here".
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tally_core::LocalHostCollector;
use uuid::Uuid;

use crate::{PostgresStore, PostgresStoreError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LocalHostCoverage {
    pub connector_instance_id: Uuid,
    /// `linux`, `macos` or `windows`.
    pub os: String,
    pub collected_at: DateTime<Utc>,
    /// Every collector of the latest scan, complete ones included.
    pub collectors: Vec<LocalHostCollector>,
}

type CoverageRow = (
    Uuid,
    String,
    DateTime<Utc>,
    sqlx::types::Json<Vec<LocalHostCollector>>,
);

impl PostgresStore {
    /// Replaces a computer's coverage with that of its latest scan. A computer whose source
    /// does not exist (yet) is ignored.
    ///
    /// # Errors
    ///
    /// Returns [`PostgresStoreError`] when the write fails.
    pub async fn record_local_host_coverage(
        &self,
        installation_id: Uuid,
        coverage: &LocalHostCoverage,
    ) -> Result<(), PostgresStoreError> {
        sqlx::query(
            r"
            INSERT INTO local_host_coverage
                (connector_instance_id, installation_id, os, collected_at, collectors)
            SELECT $1, $2, $3, $4, $5
            WHERE EXISTS (
                SELECT 1 FROM connector_states
                WHERE connector_instance_id = $1 AND installation_id = $2
                  AND connector_type = 'local_host_v1'
            )
            ON CONFLICT (connector_instance_id) DO UPDATE SET
                os = excluded.os,
                collected_at = excluded.collected_at,
                collectors = excluded.collectors,
                updated_at = now()
            WHERE local_host_coverage.installation_id = excluded.installation_id
              AND local_host_coverage.collected_at <= excluded.collected_at
            ",
        )
        .bind(coverage.connector_instance_id)
        .bind(installation_id)
        .bind(&coverage.os)
        .bind(coverage.collected_at)
        .bind(sqlx::types::Json(&coverage.collectors))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The latest coverage of every computer of this installation.
    ///
    /// # Errors
    ///
    /// Returns [`PostgresStoreError`] when the lookup fails.
    pub async fn local_host_coverage(
        &self,
        installation_id: Uuid,
    ) -> Result<Vec<LocalHostCoverage>, PostgresStoreError> {
        let rows: Vec<CoverageRow> =
            sqlx::query_as(
                "SELECT connector_instance_id, os, collected_at, collectors FROM local_host_coverage WHERE installation_id = $1 ORDER BY connector_instance_id",
            )
            .bind(installation_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .into_iter()
            .map(
                |(connector_instance_id, os, collected_at, collectors)| LocalHostCoverage {
                    connector_instance_id,
                    os,
                    collected_at,
                    collectors: collectors.0,
                },
            )
            .collect())
    }
}
