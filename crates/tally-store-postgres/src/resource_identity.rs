//! Exact resource associations from configuration, never inferred request actors.
use crate::{PostgresStore, PostgresStoreError};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use tally_core::{
    ActivityAttribution, CloudLifecycleState, CloudObservation, IdentityObservation, IdentityRole,
    Observation, ObservationKind, SaasObservation,
};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct ResourceFact {
    connector_instance_id: Uuid,
    observation_id: Uuid,
    observed_at: DateTime<Utc>,
    valid_until: DateTime<Utc>,
    retired: bool,
    context: Value,
}

// Native normalizers installation-HMAC these identifiers with their account/origin scope.
// Names, models, vendor domains and IP addresses deliberately cannot join resources.
fn resource_ref(
    cloud: &CloudObservation,
    saas: &SaasObservation,
    agent: &tally_core::AgentObservation,
) -> Option<String> {
    fn present(value: Option<&str>) -> Option<&str> {
        value.filter(|v| !v.trim().is_empty())
    }
    if let Some(provider) = cloud.provider {
        return Some(
            json!([
                "cloud_resource",
                provider,
                present(cloud.account_key.as_deref())?,
                present(cloud.resource_key.as_deref())?
            ])
            .to_string(),
        );
    }
    if let (Some(platform), Some(agent)) = (
        present(agent.platform.as_deref()),
        present(agent.key.as_deref()),
    ) {
        return Some(json!(["managed_agent", platform, saas.tenant_key, agent]).to_string());
    }
    Some(
        json!([
            "saas_application",
            present(saas.tenant_key.as_deref())?,
            present(saas.application_key.as_deref())?
        ])
        .to_string(),
    )
}

impl PostgresStore {
    #[allow(clippy::too_many_lines)] // Validate resource association and retirement in one inventory write.
    pub(crate) async fn record_resource_identity(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        o: &Observation,
    ) -> Result<bool, PostgresStoreError> {
        let subject = o
            .oauth
            .as_ref()
            .and_then(|payload| match &payload.evidence {
                tally_core::OAuthEvidence::Grant(grant) => Some((
                    &grant.principal,
                    grant.revoked_at.is_some()
                        || grant.reported_status == Some(tally_core::OAuthReportedStatus::Revoked),
                    None,
                    "oauth_grant_subject",
                )),
                tally_core::OAuthEvidence::TokenMetadata(token) => Some((
                    &token.principal,
                    token.reported_status == tally_core::OAuthReportedStatus::Revoked,
                    token.expires_at,
                    "oauth_token_subject",
                )),
                _ => None,
            });
        let saas_record = o.saas_inventory.as_ref().and_then(|p| {
            if let tally_core::SaasInventoryEvidence::Record(record) = &p.evidence {
                Some(record)
            } else {
                None
            }
        });
        if subject.is_none()
            && saas_record.is_none()
            && !matches!(
                o.kind,
                ObservationKind::CloudResource | ObservationKind::SaasCapability
            )
        {
            return Ok(false);
        }
        let Some(reference) = resource_ref(&o.cloud, &o.saas, &o.agent) else {
            return Ok(false);
        };
        let role = o
            .inventory
            .user_role
            .clone()
            .unwrap_or(IdentityRole::AssociatedUser);
        // A runtime actor/process account is not a configuration association, even if a
        // malformed source labels its record as inventory. Store a clearing snapshot instead.
        let identity = (!matches!(
            role,
            IdentityRole::RequestActor | IdentityRole::ProcessAccount
        ))
        .then_some(o.actor.identity.as_ref())
        .flatten();
        let (role, identity) = subject.map_or((role, identity), |(principal, _, _, _)| {
            (
                if principal.kind == tally_core::OAuthPrincipalKind::ServicePrincipal {
                    IdentityRole::ServicePrincipal
                } else {
                    IdentityRole::AssociatedUser
                },
                principal.identity.as_ref(),
            )
        });
        let (role, identity) = saas_record
            .and_then(tally_core::SaasInventoryRecord::subject)
            .map_or((role, identity), |subject| {
                (
                    if subject.kind == tally_core::SaasSubjectKind::ServicePrincipal {
                        IdentityRole::ServicePrincipal
                    } else {
                        IdentityRole::AssociatedUser
                    },
                    subject.identity.as_ref(),
                )
            });
        let expiry = o
            .inventory
            .valid_until
            .unwrap_or(o.observed_at + Duration::days(7))
            .min(o.observed_at + Duration::days(7));
        let expiry = subject
            .and_then(|(_, _, expires, _)| expires)
            .map_or(expiry, |expires| expiry.min(expires));
        let retired = saas_record.is_some_and(|r| {
            matches!(
                r.status(),
                tally_core::SaasResourceStatus::Removed
                    | tally_core::SaasResourceStatus::Disabled
                    | tally_core::SaasResourceStatus::Suspended
            )
        }) || subject.is_some_and(|(_, retired, _, _)| retired)
            || o.inventory.retired
            || matches!(
                o.cloud.lifecycle_state,
                Some(CloudLifecycleState::Deleting | CloudLifecycleState::Deleted)
            )
            || matches!(o.agent.state.as_deref(), Some("deleted" | "retired"));
        let relationship = subject
            .map(|(_, _, _, relationship)| relationship)
            .or_else(|| {
                saas_record.map(|r| match r {
                    tally_core::SaasInventoryRecord::SeatAssignment { .. } => "seat_assignee",
                    tally_core::SaasInventoryRecord::ApplicationInstallation { .. } => {
                        "installed_for"
                    }
                    tally_core::SaasInventoryRecord::ManagedAgent { .. } => "managed_resource",
                })
            });
        let context = json!({"identity":identity,"role":role,"connector":o.connector,"source":o.source,"oauth":o.oauth,"saas_inventory":o.saas_inventory,"relationship":relationship});
        Ok(sqlx::query("INSERT INTO resource_identity_facts(installation_id,connector_instance_id,observation_id,resource_ref,observed_at,valid_until,retired,context) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING")
            .bind(o.installation_id).bind(o.connector.instance_id).bind(o.observation_id)
            .bind(reference).bind(o.observed_at).bind(expiry).bind(retired).bind(context)
            .execute(&mut **tx).await?.rows_affected() > 0)
    }

    pub(crate) async fn resource_identity_context(
        &self,
        installation: Uuid,
        activity: &ActivityAttribution,
    ) -> Result<Value, PostgresStoreError> {
        let Some(reference) = resource_ref(&activity.cloud, &activity.saas, &activity.agent) else {
            return Ok(Value::Null);
        };
        // Rank before testing expiry/retirement so a newer empty/retired snapshot never
        // resurrects an older identity. Tied snapshots are all retained to expose conflicts.
        let mut rows: Vec<ResourceFact> = sqlx::query_as(
            "WITH snapshots AS (SELECT f.*,dense_rank() OVER(PARTITION BY f.connector_instance_id ORDER BY f.observed_at DESC) AS rank FROM resource_identity_facts f JOIN identity_evidence_sources s ON s.installation_id=f.installation_id AND s.connector_instance_id=f.connector_instance_id LEFT JOIN connector_jobs j ON j.connector_instance_id=f.connector_instance_id WHERE f.installation_id=$1 AND f.resource_ref=$2 AND f.observed_at<=$3 AND (f.context->'oauth' IS NULL OR f.context->'oauth'='null'::jsonb) AND (f.context->'saas_inventory' IS NULL OR f.context->'saas_inventory'='null'::jsonb) AND COALESCE(j.status='enabled',true)) SELECT connector_instance_id,observation_id,observed_at,valid_until,retired,context FROM snapshots WHERE rank=1 ORDER BY connector_instance_id,observation_id LIMIT 101")
            .bind(installation).bind(&reference).bind(activity.observed_at).fetch_all(&self.pool).await?;
        let oauth_rows: Vec<ResourceFact> = sqlx::query_as("SELECT f.connector_instance_id,f.observation_id,f.observed_at,f.valid_until,f.retired,f.context FROM resource_identity_facts f JOIN identity_evidence_sources s ON s.installation_id=f.installation_id AND s.connector_instance_id=f.connector_instance_id LEFT JOIN connector_jobs j ON j.connector_instance_id=f.connector_instance_id JOIN LATERAL(SELECT * FROM oauth_inventory_snapshots snap WHERE snap.installation_id=f.installation_id AND snap.connector_instance_id=f.connector_instance_id AND snap.scope_key=f.context#>>'{oauth,scope_key}' AND snap.observed_at<=$3 AND (snap.run_id IS NULL OR snap.received_at<=$3) AND snap.status='complete' ORDER BY snap.observed_at DESC LIMIT 1) current ON current.observed_at=f.observed_at AND EXISTS(SELECT 1 FROM oauth_inventory_members m WHERE m.installation_id=f.installation_id AND m.connector_instance_id=f.connector_instance_id AND m.scope_key=f.context#>>'{oauth,scope_key}' AND m.observed_at=current.observed_at AND m.entity_key=f.context#>>'{oauth,entity_key}') LEFT JOIN LATERAL(SELECT * FROM oauth_inventory_snapshots p WHERE p.installation_id=f.installation_id AND p.connector_instance_id=f.connector_instance_id AND p.scope_key=current.parent_scope_key AND p.observed_at<=$3 AND (p.run_id IS NULL OR p.received_at<=$3) AND p.status='complete' ORDER BY p.observed_at DESC LIMIT 1) parent ON true WHERE f.installation_id=$1 AND f.resource_ref=$2 AND COALESCE(j.status='enabled',true) AND (current.parent_scope_key IS NULL OR (EXISTS(SELECT 1 FROM oauth_inventory_members pm WHERE pm.installation_id=f.installation_id AND pm.connector_instance_id=f.connector_instance_id AND pm.scope_key=current.parent_scope_key AND pm.observed_at=parent.observed_at AND pm.entity_key=current.parent_entity_key) AND parent.observed_at>$3-interval '7 days')) ORDER BY f.connector_instance_id,f.observation_id LIMIT 101")
            .bind(installation).bind(&reference).bind(activity.observed_at).fetch_all(&self.pool).await?;
        rows.extend(oauth_rows);
        let saas_rows: Vec<ResourceFact> = sqlx::query_as("SELECT f.connector_instance_id,f.observation_id,f.observed_at,f.valid_until,f.retired,f.context FROM resource_identity_facts f JOIN identity_evidence_sources source ON source.installation_id=f.installation_id AND source.connector_instance_id=f.connector_instance_id LEFT JOIN connector_jobs j ON j.connector_instance_id=f.connector_instance_id JOIN LATERAL(SELECT * FROM saas_inventory_snapshots s WHERE s.installation_id=f.installation_id AND s.connector_instance_id=f.connector_instance_id AND s.scope_key=f.context#>>'{saas_inventory,scope_key}' AND s.observed_at<=$3 AND s.received_at<=$3 AND s.status='complete' ORDER BY s.observed_at DESC LIMIT 1) current ON current.observed_at=f.observed_at AND EXISTS(SELECT 1 FROM saas_inventory_members m WHERE m.installation_id=f.installation_id AND m.connector_instance_id=f.connector_instance_id AND m.scope_key=f.context#>>'{saas_inventory,scope_key}' AND m.observed_at=current.observed_at AND m.entity_key=f.context#>>'{saas_inventory,entity_key}') WHERE f.installation_id=$1 AND f.resource_ref=$2 AND COALESCE(j.status='enabled',true) ORDER BY f.connector_instance_id,f.observation_id LIMIT 101")
            .bind(installation).bind(&reference).bind(activity.observed_at).fetch_all(self.pool()).await?;
        rows.extend(saas_rows);
        let truncated = rows.len() > 100;
        let mut candidates = Vec::new();
        let mut subjects = std::collections::BTreeSet::new();
        let mut source_claims =
            std::collections::BTreeMap::<Uuid, std::collections::BTreeSet<String>>::new();
        for row in rows.into_iter().take(100) {
            let active = !row.retired && row.valid_until > activity.observed_at;
            let context = row.context;
            // OAuth membership is per grant/token, not one exclusive claim per connector.
            // A revoked entity cannot contradict another entity's active association.
            if !context["oauth"].is_object() && !context["saas_inventory"].is_object() {
                source_claims
                    .entry(row.connector_instance_id)
                    .or_default()
                    .insert(if active {
                        json!([context["identity"], context["role"]]).to_string()
                    } else {
                        "inactive".into()
                    });
            }
            if !active {
                continue;
            }
            let Ok(identity) =
                serde_json::from_value::<IdentityObservation>(context["identity"].clone())
            else {
                continue;
            };
            if identity.subject_key.trim().is_empty() {
                continue;
            }
            // A shared display name or email alone does not unify different principal scopes.
            subjects.insert(
                json!([
                    identity.authority,
                    identity.directory_key,
                    identity.application_key,
                    identity.subject_key
                ])
                .to_string(),
            );
            let directory = self
                .directory_profile(installation, Some(&identity))
                .await?;
            candidates.push(json!({"identity":identity,"role":context["role"],
                "connector":context["connector"],"connector_instance_id":row.connector_instance_id,
                "observation_id":row.observation_id,"observed_at":row.observed_at,"valid_until":row.valid_until,
                "source":context["source"],"relationship":context["relationship"],"directory":directory}));
        }
        let status = if truncated
            || subjects.len() > 1
            || source_claims.values().any(|claims| claims.len() > 1)
        {
            "ambiguous"
        } else if subjects.len() == 1 {
            "correlated"
        } else {
            "unresolved"
        };
        Ok(
            json!({"status":status,"candidates":candidates,"truncated":truncated,
            "rule":"exact_resource_configuration:v1","request_actor_inferred":false,
            "reason":"Exact account/resource or scoped application/agent ID. Latest active configuration at event time, valid for at most 7 days. Associated identities do not establish who made a request."}),
        )
    }
}
