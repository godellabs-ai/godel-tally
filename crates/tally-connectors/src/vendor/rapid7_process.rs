//! Allowlisted Rapid7 Process Start metadata. No raw command line crosses this boundary.
use super::{
    IMPLEMENTATION_VERSION, VendorImportConfig, VendorImportError, VendorImportOutcome,
    normalize_records, parse_ndjson, recognized_email, recognized_subject,
};
use crate::{ConnectorDescriptor, ConnectorTransport, ReplayCapability};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tally_core::{
    ConnectorRef, DigestAlgorithm, EvidenceReceipt, Hostname, Observation, ObservationKind,
};
use tally_core::{
    DeviceIdentifierKind, IdentityAuthority, IdentityObservation, IdentityRole,
    IdentitySubjectKind, ProcessObservation,
};

use crate::ProcessCandidate;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rapid7ProcessRecord {
    pub id: String,
    pub observed_at: DateTime<Utc>,
    /// Rapid7 `r7_hostid`; not the DNS asset RRN or an MDM identifier.
    pub host_id: String,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub os: Option<String>,
    pub process: ProcessObservation,
    pub candidate: ProcessCandidate,
}

pub(super) fn descriptor() -> ConnectorDescriptor {
    ConnectorDescriptor {
        connector_type: "rapid7_process_start_api_v1".into(),
        display_name: "Rapid7 Process Start".into(),
        implementation_version: IMPLEMENTATION_VERSION.into(),
        source_vendor: "Rapid7".into(),
        source_product: "InsightIDR Endpoint Activity / Process Start".into(),
        record_variants: vec!["allowlisted_process_start_v1".into()],
        transport: ConnectorTransport::Pull,
        required_permissions: vec!["Read-only Insight API key with Log Search access to the selected Process Start log; existing licensed endpoint telemetry".into()],
        requested_fields: vec!["event ID/time, r7_hostid, hostname, OS, process and parent name/PID/r7_id/start_time, process account".into()],
        prohibited_fields: vec!["command lines, environment, executable paths, file metadata, hashes and raw event bodies".into()],
        cursor_semantics: "Settled source-time windows and durable Log Search page checkpoints".into(),
        replay_capability: ReplayCapability::DurableCursor,
        health_capabilities: vec!["API access".into(), "bounded pagination".into(), "last admitted source timestamp".into()],
        coverage_capabilities: vec!["AI/MCP process-start candidates on endpoints already reporting telemetry".into()],
        privacy_contract: "Only identified AI/MCP process metadata is retained. Accounts are process accounts, not request actors. A process start establishes neither current liveness nor AI/MCP invocation. No endpoint agent is installed or configured.".into(),
    }
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:./".contains(&b))
}

pub(super) fn import(
    input: &[u8],
    config: &VendorImportConfig,
) -> Result<VendorImportOutcome, VendorImportError> {
    normalize_records(
        parse_ndjson(input)?,
        config,
        "rapid7_process_start_api_v1",
        &["command lines, environment, paths, hashes, file details and raw source bytes"],
        normalize,
    )
}

fn validate_record(
    record: &Rapid7ProcessRecord,
    row: usize,
    received_at: DateTime<Utc>,
) -> Result<(), VendorImportError> {
    let invalid = || VendorImportError::InvalidField {
        row,
        field: "process_start_metadata",
    };
    if !identifier(&record.id)
        || !identifier(&record.host_id)
        || record.observed_at > received_at + chrono::Duration::minutes(5)
        || record
            .process
            .started_at
            .is_some_and(|time| time > record.observed_at + chrono::Duration::minutes(5))
        || record
            .process
            .unique_id
            .as_deref()
            .is_none_or(|id| !identifier(id))
        || record
            .process
            .pid
            .as_ref()
            .is_some_and(|pid| pid.parse::<u64>().is_err())
        || record
            .process
            .parent_pid
            .as_ref()
            .is_some_and(|pid| pid.parse::<u64>().is_err())
        || record
            .process
            .parent_unique_id
            .as_deref()
            .is_some_and(|id| !identifier(id))
        || record
            .os
            .as_ref()
            .is_some_and(|os| os.len() > 64 || os.chars().any(char::is_control))
    {
        return Err(invalid());
    }
    let executable = record.process.executable.as_deref().ok_or_else(invalid)?;
    if ProcessObservation::executable_basename(executable).as_deref() != Some(executable)
        || record
            .process
            .parent_executable
            .as_deref()
            .is_some_and(|file| {
                ProcessObservation::executable_basename(file).as_deref() != Some(file)
            })
        || !record.candidate.valid_for(executable)
    {
        return Err(invalid());
    }
    Ok(())
}

fn normalize(
    record: Rapid7ProcessRecord,
    row: usize,
    config: &VendorImportConfig,
) -> Result<Option<Observation>, VendorImportError> {
    let invalid = || VendorImportError::InvalidField {
        row,
        field: "process_start_metadata",
    };
    validate_record(&record, row, config.received_at)?;
    let digest = hex::encode(Sha256::digest(
        serde_json::to_vec(&record).map_err(|_| invalid())?,
    ));
    let mut observation = Observation::new(
        config.installation_id,
        record.observed_at,
        ConnectorRef {
            instance_id: config.connector_instance_id,
            connector_type: "rapid7_process_start_api_v1".into(),
            implementation_version: config.implementation_version.clone(),
            source_lineage_id: config.source_lineage_id.clone(),
        },
        ObservationKind::ProcessStart,
        EvidenceReceipt::RecordDigest {
            algorithm: DigestAlgorithm::Sha256,
            digest,
        },
    );
    observation.observation_id = uuid::Uuid::new_v5(
        &config.connector_instance_id,
        serde_json::to_string(&(
            &config.source_lineage_id,
            &record.host_id,
            &record.process.unique_id,
            &record.id,
        ))
        .map_err(|_| invalid())?
        .as_bytes(),
    );
    observation.received_at = config.received_at;
    observation.actor.device_key = Some(
        config
            .pseudonymization_key
            .pseudonym_exact("rapid7_process_host", &record.host_id),
    );
    observation.actor.hostname = record
        .hostname
        .as_deref()
        .map(Hostname::parse)
        .transpose()
        .map_err(|_| invalid())?
        .map(|name| name.as_str().to_owned());
    if let Some(user) = record.user.as_deref() {
        let user = recognized_subject(user).ok_or_else(invalid)?;
        observation.actor.identity = Some(IdentityObservation {
            subject_key: config.pseudonymization_key.pseudonym_exact(
                "rapid7_process_account",
                &format!("{}:{user}", record.host_id),
            ),
            email: recognized_email(&user),
            source_subject: Some(user),
            source_subject_kind: Some(IdentitySubjectKind::UserName),
            authority: Some(IdentityAuthority::SourceNative),
            directory_key: None,
            application_key: None,
            display_label: None,
        });
    }
    observation.inventory.device_key_kind = Some(DeviceIdentifierKind::SourceNative);
    observation.inventory.user_role = Some(IdentityRole::ProcessAccount);
    observation.inventory.os = record.os;
    observation.process = record.process;
    observation.agent.key = Some("identified".into());
    observation.agent.name = Some(record.candidate.name);
    observation.agent.kind = Some(record.candidate.kind);
    observation.agent.platform = Some("endpoint".into());
    observation.service.source_category = Some("rapid7_process_start".into());
    observation.outcome.action = Some("process_start".into());
    crate::agent_signatures::mark_process_start(&mut observation, config);
    Ok(Some(observation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cursor, PseudonymizationKey};
    use uuid::Uuid;

    fn config() -> VendorImportConfig {
        VendorImportConfig {
            installation_id: Uuid::from_u128(1),
            connector_instance_id: Uuid::from_u128(2),
            implementation_version: "test".into(),
            source_lineage_id: Some("rapid7:process_start".into()),
            received_at: "2026-10-28T10:05:00Z".parse().unwrap(),
            checkpoint: Cursor("test".into()),
            pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
        }
    }

    fn record() -> Rapid7ProcessRecord {
        Rapid7ProcessRecord {
            id: "event-1".into(),
            observed_at: "2026-10-28T10:00:00Z".parse().unwrap(),
            host_id: "host-1".into(),
            hostname: Some("workstation.example.test".into()),
            user: Some("EXAMPLE\\alice".into()),
            os: Some("WINDOWS".into()),
            process: ProcessObservation {
                executable: Some("node.exe".into()),
                pid: Some("42".into()),
                unique_id: Some("process-1".into()),
                started_at: Some("2026-10-28T09:59:59Z".parse().unwrap()),
                parent_executable: Some("claude.exe".into()),
                parent_pid: Some("40".into()),
                parent_unique_id: Some("parent-1".into()),
            },
            candidate: ProcessCandidate::identify("node.exe", "npx @modelcontextprotocol/server-filesystem --token secret-canary /private/project").unwrap(),
        }
    }

    #[test]
    fn process_start_replay_is_neutral_and_identity_is_scoped() {
        let config = config();
        let input = serde_json::to_vec(&vec![record()]).unwrap();
        let first = import(&input, &config).unwrap();
        let replay = import(&input, &config).unwrap();
        assert_eq!(
            first.batch.receipt.canonical_digest,
            replay.batch.receipt.canonical_digest
        );
        let event = &first.batch.observations[0];
        assert_eq!(event.kind, ObservationKind::ProcessStart);
        assert_eq!(
            event.inventory.user_role,
            Some(IdentityRole::ProcessAccount)
        );
        assert_eq!(event.agent.state.as_deref(), Some("start_reported"));
        assert!(
            event
                .agent
                .attribution_basis
                .as_deref()
                .unwrap()
                .contains(crate::agent_signatures::SIGNATURE_VERSION)
        );
        assert!(!event.service.ai_request);
        assert!(event.network.request_count.is_none());
        assert!(event.service.declared_model_id.is_none());
        assert!(event.mcp.is_none());
        assert!(event.destination.host.is_none());
        let encoded = serde_json::to_string(&first).unwrap();
        for secret in ["secret-canary", "/private/project", "cmd_line"] {
            assert!(!encoded.contains(secret));
        }
        for changed in [
            VendorImportConfig {
                connector_instance_id: Uuid::from_u128(3),
                ..config.clone()
            },
            VendorImportConfig {
                installation_id: Uuid::from_u128(4),
                ..config.clone()
            },
            VendorImportConfig {
                source_lineage_id: Some("other".into()),
                ..config.clone()
            },
        ] {
            let other = import(&input, &changed).unwrap();
            assert_ne!(event.agent.key, other.batch.observations[0].agent.key);
        }
        let mut reused_pid = record();
        reused_pid.process.unique_id = Some("process-2".into());
        let other = normalize(reused_pid, 1, &config).unwrap().unwrap();
        assert_ne!(event.agent.key, other.agent.key);
        assert_ne!(event.observation_id, other.observation_id);
        let mut other_host = record();
        other_host.host_id = "host-2".into();
        assert_ne!(
            event.agent.key,
            normalize(other_host, 1, &config)
                .unwrap()
                .unwrap()
                .agent
                .key
        );
    }

    #[test]
    fn process_metadata_rejects_paths_arbitrary_candidates_and_missing_native_identity() {
        let config = config();
        let mut invalid = record();
        invalid.process.executable = Some("C:\\private\\node.exe".into());
        assert!(normalize(invalid, 1, &config).is_err());
        let mut invalid = record();
        invalid.candidate.name = "secret-token-canary".into();
        assert!(normalize(invalid, 1, &config).is_err());
        let mut invalid = record();
        invalid.process.unique_id = None;
        assert!(normalize(invalid, 1, &config).is_err());
        let mut invalid = serde_json::to_value(record()).unwrap();
        invalid["command_line"] = serde_json::json!("secret-canary");
        assert!(import(&serde_json::to_vec(&vec![invalid]).unwrap(), &config).is_err());
    }
}
