//! Passive metadata from existing resolvers and proxies. No scanning or endpoint collector.
use super::{
    ConnectorDescriptor, ConnectorRef, ConnectorTransport, DateTime, Deserialize, Digest,
    DigestAlgorithm, EvidenceReceipt, Hostname, IMPLEMENTATION_VERSION, IdentityObservation,
    Observation, ObservationKind, ReplayCapability, Sha256, Utc, Uuid, VendorImportConfig,
    VendorImportError, VendorImportOutcome, normalize_records, parse_host, parse_optional_ip,
    parse_stacked_json, recognized_email,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassiveNetworkSource {
    Route53Resolver,
    GenericDns,
    GenericProxy,
}

impl PassiveNetworkSource {
    pub const fn connector_type(self) -> &'static str {
        match self {
            Self::Route53Resolver => "aws_route53_resolver_v1",
            Self::GenericDns => "generic_dns_logs_v1",
            Self::GenericProxy => "generic_proxy_logs_v1",
        }
    }

    pub fn descriptor(self) -> ConnectorDescriptor {
        let (name, vendor, product, fields) = match self {
            Self::Route53Resolver => (
                "Route 53 Resolver query logs",
                "Amazon Web Services",
                "Route 53 Resolver",
                "version, account_id, region, vpc_id or resource_id, query_timestamp, query_name, query_type, query_class, rcode, srcaddr, srcport, transport, srcids.instance, firewall_rule_action",
            ),
            Self::GenericDns => (
                "Corporate DNS logs",
                "generic",
                "Existing resolver metadata",
                "timestamp, producer, event_id, query, query_type, client_ip, response_code, action, network_scope, device_id, hostname",
            ),
            Self::GenericProxy => (
                "Corporate proxy logs",
                "generic",
                "Existing proxy metadata",
                "timestamp, producer, event_id, host, destination_port, client_ip, action, status_code, network_scope, device_id, hostname, authenticated_user_email, bytes_sent, bytes_received",
            ),
        };
        ConnectorDescriptor {
            connector_type: self.connector_type().into(), display_name: name.into(),
            implementation_version: IMPLEMENTATION_VERSION.into(), source_vendor: vendor.into(),
            source_product: product.into(), record_variants: vec!["json_array_or_ndjson".into()],
            transport: ConnectorTransport::Push,
            required_permissions: vec!["Read existing authorized log exports or forward them through an authenticated HTTPS receiver on Tally infrastructure".into()],
            requested_fields: fields.split(", ").map(str::to_owned).collect(),
            prohibited_fields: vec!["prompts, message bodies, URL paths/queries, headers, cookies, DNS answer data and arbitrary enrichment".into()],
            cursor_semantics: "Stable source/producer event identity; Route 53 uses a canonical metadata digest because query logs have no event ID. Exact duplicate metadata collapses.".into(),
            replay_capability: ReplayCapability::SourceManagedRetry,
            health_capabilities: vec!["delivery freshness".into(), "normalization quality".into()],
            coverage_capabilities: vec!["source time range".into(), "source-reported network scope".into(), "DNS/contact evidence only; no inference or MCP invocation".into()],
            privacy_contract: "Retain bounded destination/source metadata only. HMAC source identities and scopes. No raw log bytes, bodies or DNS answer data. Generic records reject unknown fields. Route 53 cache hits are not logged; profile-based records without VPC IDs cannot establish a VPC or device from private IP.".into(),
        }
    }
}

/// Import existing log metadata through the shared batch contract.
/// # Errors
/// Rejects malformed/oversized batches, missing producer provenance and invalid source fields.
pub fn import_passive_network_json(
    input: &[u8],
    source: PassiveNetworkSource,
    config: &VendorImportConfig,
) -> Result<VendorImportOutcome, VendorImportError> {
    let discarded = &[
        "source log bytes",
        "raw producer/event/device/scope identifiers",
        "DNS answers and unprojected vendor fields",
    ];
    match source {
        PassiveNetworkSource::Route53Resolver => normalize_records(
            parse_stacked_json(input)?,
            config,
            source.connector_type(),
            discarded,
            normalize_route53,
        ),
        PassiveNetworkSource::GenericDns => normalize_records(
            parse_stacked_json(input)?,
            config,
            source.connector_type(),
            discarded,
            normalize_dns,
        ),
        PassiveNetworkSource::GenericProxy => normalize_records(
            parse_stacked_json(input)?,
            config,
            source.connector_type(),
            discarded,
            normalize_proxy,
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsRecord {
    timestamp: DateTime<Utc>,
    producer: String,
    event_id: String,
    query: String,
    #[serde(default)]
    query_type: Option<String>,
    #[serde(default)]
    client_ip: Option<String>,
    #[serde(default)]
    response_code: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    network_scope: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyRecord {
    timestamp: DateTime<Utc>,
    producer: String,
    event_id: String,
    host: String,
    #[serde(default)]
    destination_port: Option<u16>,
    #[serde(default)]
    client_ip: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    status_code: Option<u16>,
    #[serde(default)]
    network_scope: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    authenticated_user_email: Option<String>,
    #[serde(default)]
    bytes_sent: Option<u64>,
    #[serde(default)]
    bytes_received: Option<u64>,
}

fn identifier(value: &str, row: usize, field: &'static str) -> Result<(), VendorImportError> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:/".contains(&c))
    {
        return Err(VendorImportError::InvalidField { row, field });
    }
    Ok(())
}
fn token(
    value: Option<&str>,
    row: usize,
    field: &'static str,
) -> Result<Option<String>, VendorImportError> {
    value
        .map(|v| {
            identifier(v, row, field)?;
            if v.len() > 32 {
                return Err(VendorImportError::InvalidField { row, field });
            }
            Ok(v.to_ascii_lowercase())
        })
        .transpose()
}
// DNS can query the root or service labels that are not valid destination hostnames.
// Admit their metadata for receipt accounting; the common AI filter discards them.
fn dns_host(value: &str, row: usize) -> Result<Option<Hostname>, VendorImportError> {
    if let Ok(host) = Hostname::parse(value) {
        return Ok(Some(host));
    }
    let value = value.trim_end_matches('.');
    if value.len() <= 253
        && (value.is_empty()
            || value.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_*".contains(&c))
            }))
    {
        return Ok(None);
    }
    Err(VendorImportError::InvalidField {
        row,
        field: "query_name",
    })
}
fn base(
    config: &VendorImportConfig,
    source: PassiveNetworkSource,
    at: DateTime<Utc>,
    kind: ObservationKind,
) -> Observation {
    let mut observation = Observation::new(
        config.installation_id,
        at,
        ConnectorRef {
            instance_id: config.connector_instance_id,
            connector_type: source.connector_type().into(),
            implementation_version: config.implementation_version.clone(),
            source_lineage_id: config.source_lineage_id.clone(),
        },
        kind,
        EvidenceReceipt::RecordDigest {
            algorithm: DigestAlgorithm::Sha256,
            digest: String::new(),
        },
    );
    observation.received_at = config.received_at;
    observation
}

// Only metadata is hashed. Delivery time, batch order, cursor and discarded fields are excluded.
fn seal(
    mut observation: Observation,
    source_id: Option<&str>,
    extra: &serde_json::Value,
) -> Result<Option<Observation>, VendorImportError> {
    let canonical = serde_json::json!({"at":observation.observed_at,"kind":observation.kind,"actor":observation.actor,"destination":observation.destination,"network":observation.network,"cloud":observation.cloud,"inventory":observation.inventory,"outcome":observation.outcome,"extra":extra});
    let digest = hex::encode(Sha256::digest(
        serde_json::to_vec(&canonical).map_err(|_| VendorImportError::Serialization)?,
    ));
    observation.observation_id = Uuid::new_v5(
        &observation.connector.instance_id,
        source_id.unwrap_or(&digest).as_bytes(),
    );
    observation.source = source_id.map_or_else(
        || EvidenceReceipt::RecordDigest {
            algorithm: DigestAlgorithm::Sha256,
            digest: digest.clone(),
        },
        |id| EvidenceReceipt::CheckpointDigest {
            checkpoint: id.into(),
            canonical_record_digest: digest.clone(),
        },
    );
    Ok(Some(observation))
}

#[allow(clippy::too_many_arguments)]
fn generic_identity(
    observation: &mut Observation,
    producer: &str,
    event_id: &str,
    scope: Option<&str>,
    device: Option<&str>,
    hostname: Option<&str>,
    row: usize,
    config: &VendorImportConfig,
) -> Result<String, VendorImportError> {
    identifier(producer, row, "producer")?;
    identifier(event_id, row, "event_id")?;
    // JSON tuples prevent ambiguous delimiters in source-native identifiers.
    let scoped = |parts: &[&str]| serde_json::to_string(parts).expect("strings serialize");
    let producer_scope = config.pseudonymization_key.pseudonym_exact(
        "passive_producer",
        &scoped(&[
            config.source_lineage_id.as_deref().unwrap_or("passive"),
            producer,
        ]),
    );
    observation.connector.source_lineage_id = Some(format!(
        "{}:producer:{producer_scope}",
        config.source_lineage_id.as_deref().unwrap_or("passive")
    ));
    if let Some(scope) = scope {
        identifier(scope, row, "network_scope")?;
        observation.network.network_key = Some(
            config
                .pseudonymization_key
                .pseudonym_exact("passive_network", &scoped(&[producer, scope])),
        );
    }
    if let Some(device) = device {
        identifier(device, row, "device_id")?;
        observation.actor.device_key = Some(
            config
                .pseudonymization_key
                .pseudonym_exact("passive_device", &scoped(&[producer, device])),
        );
        observation.inventory.device_key_kind =
            Some(tally_core::DeviceIdentifierKind::SourceNative);
    }
    observation.actor.hostname = hostname
        .map(|v| parse_host(v, row).map(|h| h.as_str().to_owned()))
        .transpose()?;
    Ok(config
        .pseudonymization_key
        .pseudonym_exact("passive_event", &scoped(&[producer, event_id])))
}
#[allow(clippy::needless_pass_by_value)] // Shared normalization consumes each parsed source record.
fn normalize_dns(
    record: DnsRecord,
    row: usize,
    config: &VendorImportConfig,
) -> Result<Option<Observation>, VendorImportError> {
    let mut observation = base(
        config,
        PassiveNetworkSource::GenericDns,
        record.timestamp,
        ObservationKind::DnsQuery,
    );
    observation.destination.host = dns_host(&record.query, row)?;
    observation.actor.source_ip = parse_optional_ip(record.client_ip.as_deref(), row, "client_ip")?;
    observation.network.protocol = Some("dns".into());
    observation.outcome.response_code =
        token(record.response_code.as_deref(), row, "response_code")?;
    observation.outcome.action = token(record.action.as_deref(), row, "action")?;
    let query_type = token(record.query_type.as_deref(), row, "query_type")?;
    let source_id = generic_identity(
        &mut observation,
        &record.producer,
        &record.event_id,
        record.network_scope.as_deref(),
        record.device_id.as_deref(),
        record.hostname.as_deref(),
        row,
        config,
    )?;
    seal(
        observation,
        Some(&source_id),
        &serde_json::json!({"query_type":query_type}),
    )
}
fn normalize_proxy(
    record: ProxyRecord,
    row: usize,
    config: &VendorImportConfig,
) -> Result<Option<Observation>, VendorImportError> {
    let mut observation = base(
        config,
        PassiveNetworkSource::GenericProxy,
        record.timestamp,
        ObservationKind::HttpMetadata,
    );
    observation.destination.host = Some(parse_host(&record.host, row)?);
    observation.actor.source_ip = parse_optional_ip(record.client_ip.as_deref(), row, "client_ip")?;
    if record.destination_port == Some(0)
        || record
            .status_code
            .is_some_and(|v| !(100..=599).contains(&v))
    {
        return Err(VendorImportError::InvalidField {
            row,
            field: "port_or_status_code",
        });
    }
    observation.destination.port = record.destination_port;
    observation.network.protocol = Some("http".into());
    observation.network.bytes_sent = record.bytes_sent;
    observation.network.bytes_received = record.bytes_received;
    observation.outcome.response_code = record.status_code.map(|v| v.to_string());
    observation.outcome.action = token(record.action.as_deref(), row, "action")?;
    let source_id = generic_identity(
        &mut observation,
        &record.producer,
        &record.event_id,
        record.network_scope.as_deref(),
        record.device_id.as_deref(),
        record.hostname.as_deref(),
        row,
        config,
    )?;
    if let Some(email) = record.authenticated_user_email {
        let email = recognized_email(&email).ok_or(VendorImportError::InvalidField {
            row,
            field: "authenticated_user_email",
        })?;
        observation.actor.identity = Some(IdentityObservation {
            subject_key: config.pseudonymization_key.pseudonym("identity", &email),
            email: Some(email),
            source_subject: None,
            source_subject_kind: None,
            authority: None,
            directory_key: None,
            application_key: None,
            display_label: None,
        });
    }
    // Host contact is not proof of a model request, even on an AI provider domain.
    seal(observation, Some(&source_id), &serde_json::Value::Null)
}

#[derive(Debug, Deserialize)]
struct ResolverRecord {
    version: String,
    account_id: String,
    region: String,
    #[serde(default)]
    vpc_id: Option<String>,
    #[serde(default)]
    resource_id: Option<String>,
    query_timestamp: DateTime<Utc>,
    query_name: String,
    query_type: String,
    query_class: String,
    rcode: String,
    srcaddr: String,
    /// A JSON number in Tally's fixtures; AWS's field reference does not say whether exports
    /// write it as a number or a string, so a numeric string is accepted too (F-007).
    #[serde(deserialize_with = "port_number_or_string")]
    srcport: u16,
    transport: String,
    #[serde(default)]
    srcids: Option<ResolverSourceIds>,
    #[serde(default)]
    firewall_rule_action: Option<String>,
}
fn port_number_or_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u16, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Port {
        Number(u16),
        Text(String),
    }
    match Port::deserialize(deserializer)? {
        Port::Number(port) => Ok(port),
        Port::Text(text) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => text
            .parse()
            .map_err(|_| serde::de::Error::custom("port out of range")),
        Port::Text(_) => Err(serde::de::Error::custom("port is not a number")),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ResolverSourceIds {
    #[serde(default)]
    instance: Option<String>,
}

#[allow(clippy::too_many_lines, clippy::needless_pass_by_value)] // Shared consuming normalizer contract.
fn normalize_route53(
    record: ResolverRecord,
    row: usize,
    config: &VendorImportConfig,
) -> Result<Option<Observation>, VendorImportError> {
    if record.version != "1.1"
        || record.account_id.len() != 12
        || !record.account_id.bytes().all(|b| b.is_ascii_digit())
        || record.region.len() > 63
        || !record
            .region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || record.region.is_empty()
    {
        return Err(VendorImportError::InvalidField {
            row,
            field: "version_or_account_region",
        });
    }
    let (scope, known_vpc) = match (&record.vpc_id, &record.resource_id) {
        (Some(vpc), None) if vpc.starts_with("vpc-") => (vpc, true),
        (None, Some(profile)) => (profile, false),
        _ => {
            return Err(VendorImportError::InvalidField {
                row,
                field: "vpc_or_profile_scope",
            });
        }
    };
    identifier(scope, row, "scope")?;
    let mut observation = base(
        config,
        PassiveNetworkSource::Route53Resolver,
        record.query_timestamp,
        ObservationKind::DnsQuery,
    );
    observation.destination.host = dns_host(&record.query_name, row)?;
    observation.actor.source_ip = parse_optional_ip(Some(&record.srcaddr), row, "srcaddr")?;
    if observation.actor.source_ip.is_none()
        || record.srcport == 0
        || !matches!(record.transport.as_str(), "UDP" | "TCP")
    {
        return Err(VendorImportError::InvalidField {
            row,
            field: "source_transport",
        });
    }
    let query_type = token(Some(&record.query_type), row, "query_type")?;
    let query_class = token(Some(&record.query_class), row, "query_class")?;
    observation.network.protocol = Some("dns".into());
    observation.network.source_port = Some(record.srcport);
    observation.outcome.response_code = token(Some(&record.rcode), row, "rcode")?;
    observation.outcome.action = token(
        record.firewall_rule_action.as_deref(),
        row,
        "firewall_rule_action",
    )?;
    observation.cloud.provider = Some(tally_core::CloudProvider::Aws);
    observation.cloud.account_key = Some(
        config
            .pseudonymization_key
            .pseudonym_exact("cloud_account", &record.account_id),
    );
    observation.cloud.region = Some(record.region.clone());
    let scope_key = config.pseudonymization_key.pseudonym_exact(
        "route53_scope",
        &format!("{}:{}:{scope}", record.account_id, record.region),
    );
    observation.cloud.scope_key = Some(scope_key);
    if known_vpc {
        observation.network.network_key = Some(config.pseudonymization_key.pseudonym_exact(
            "cloud_network",
            &format!("aws:{}:{}:{scope}", record.account_id, record.region),
        ));
    }
    if let Some(instance) = record
        .srcids
        .as_ref()
        .and_then(|ids| ids.instance.as_deref())
        .filter(|v| {
            v.strip_prefix("i-").is_some_and(|id| {
                matches!(id.len(), 8 | 17) && id.bytes().all(|b| b.is_ascii_hexdigit())
            })
        })
    {
        identifier(instance, row, "instance")?;
        observation.actor.device_key = Some(config.pseudonymization_key.pseudonym_exact(
            "route53_instance",
            &format!("{}:{}:{instance}", record.account_id, record.region),
        ));
        observation.inventory.device_key_kind =
            Some(tally_core::DeviceIdentifierKind::SourceNative);
    }
    seal(
        observation,
        None,
        &serde_json::json!({"query_key":config.pseudonymization_key.pseudonym_exact("dns_query",&record.query_name.trim().trim_end_matches('.').to_ascii_lowercase()),"query_type":query_type,"query_class":query_class,"transport":record.transport,"scope_kind":if known_vpc{"vpc"}else{"profile"}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cursor, PseudonymizationKey};
    use serde_json::{Value, json};
    fn config() -> VendorImportConfig {
        VendorImportConfig {
            installation_id: Uuid::from_u128(41),
            connector_instance_id: Uuid::from_u128(42),
            implementation_version: "test".into(),
            source_lineage_id: Some("passive-fixture".into()),
            received_at: "2026-10-28T18:00:00Z".parse().unwrap(),
            checkpoint: Cursor("page".into()),
            pseudonymization_key: PseudonymizationKey::new(&[7; 32]).unwrap(),
        }
    }
    fn route53() -> Value {
        json!({"version":"1.1","account_id":"123456789012","region":"us-east-1","vpc_id":"vpc-0123456789abcdef0","query_timestamp":"2026-10-28T17:00:00Z","query_name":"API.OPENAI.COM.","query_type":"A","query_class":"IN","rcode":"NOERROR","srcaddr":"10.1.2.3","srcport":40000,"transport":"UDP","srcids":{"instance":"i-0123456789abcdef0"},"answers":[{"rdata":"PRIVATE_ANSWER_CANARY"}],"additional_properties":{"is_delayed":true}})
    }
    fn dns() -> Value {
        json!({"timestamp":"2026-10-28T17:00:00Z","producer":"resolver-a","event_id":"evt-1","query":"api.openai.com","client_ip":"10.1.2.3","network_scope":"office-a","device_id":"native-device-1","hostname":"dev.example.test"})
    }
    fn import(source: PassiveNetworkSource, record: &Value) -> VendorImportOutcome {
        import_passive_network_json(&serde_json::to_vec(record).unwrap(), source, &config())
            .unwrap()
    }

    #[test]
    fn resolver_replay_is_stable_scoped_and_does_not_invent_usage() {
        let record = route53();
        let outcome = import(PassiveNetworkSource::Route53Resolver, &record);
        let o = &outcome.batch.observations[0];
        assert_eq!(o.kind, ObservationKind::DnsQuery);
        assert_eq!(
            o.destination.host.as_ref().unwrap().as_str(),
            "api.openai.com"
        );
        assert!(
            o.actor.identity.is_none()
                && o.network.request_count.is_none()
                && !o.service.ai_request
                && o.mcp.is_none()
        );
        assert_eq!(
            o.network.network_key,
            Some(config().pseudonymization_key.pseudonym_exact(
                "cloud_network",
                "aws:123456789012:us-east-1:vpc-0123456789abcdef0"
            ))
        );
        let saved = serde_json::to_string(o).unwrap();
        for secret in [
            "PRIVATE_ANSWER_CANARY",
            "123456789012",
            "vpc-0123456789abcdef0",
            "i-0123456789abcdef0",
        ] {
            assert!(!saved.contains(secret));
        }
        let mut replay_config = config();
        replay_config.received_at += chrono::Duration::hours(4);
        replay_config.checkpoint = Cursor("other-delivery".into());
        let replay = import_passive_network_json(
            &serde_json::to_vec(&record).unwrap(),
            PassiveNetworkSource::Route53Resolver,
            &replay_config,
        )
        .unwrap();
        assert_eq!(
            o.observation_id,
            replay.batch.observations[0].observation_id
        );
        for (field, value) in [
            ("vpc_id", "vpc-other"),
            ("account_id", "999999999999"),
            ("query_type", "AAAA"),
        ] {
            let mut other = record.clone();
            other[field] = json!(value);
            assert_ne!(
                o.observation_id,
                import(PassiveNetworkSource::Route53Resolver, &other)
                    .batch
                    .observations[0]
                    .observation_id
            );
        }
        let mut other = record.clone();
        other["answers"] = json!([]);
        assert_eq!(
            o.observation_id,
            import(PassiveNetworkSource::Route53Resolver, &other)
                .batch
                .observations[0]
                .observation_id
        );
    }
    #[test]
    fn profiles_and_non_host_dns_never_supply_vpc_or_people() {
        let mut record = route53();
        record.as_object_mut().unwrap().remove("vpc_id");
        record["resource_id"] = json!("rp-0123456789");
        record["srcids"] = json!({});
        let result = import(PassiveNetworkSource::Route53Resolver, &record);
        let o = &result.batch.observations[0];
        assert!(
            o.network.network_key.is_none()
                && o.actor.identity.is_none()
                && o.actor.device_key.is_none()
        );
        for query in [".", "_sip._tcp.example.test.", "*.example.test."] {
            record["query_name"] = json!(query);
            let result = import(PassiveNetworkSource::Route53Resolver, &record);
            assert!(result.batch.observations[0].destination.host.is_none());
        }
        record["query_name"] = json!("https://api.openai.com/private");
        assert!(
            import_passive_network_json(
                &serde_json::to_vec(&record).unwrap(),
                PassiveNetworkSource::Route53Resolver,
                &config()
            )
            .is_err()
        );
    }
    #[test]
    fn generic_producers_isolate_event_and_device_keys_and_fail_closed() {
        let first = dns();
        let mut second = first.clone();
        second["producer"] = json!("resolver-b");
        let outcome = import(
            PassiveNetworkSource::GenericDns,
            &json!([first.clone(), first.clone(), second.clone()]),
        );
        assert_eq!(outcome.stats.accepted, 2);
        assert_eq!(outcome.stats.ignored, 1);
        let a = &outcome.batch.observations[0];
        let b = &outcome.batch.observations[1];
        assert_ne!(a.observation_id, b.observation_id);
        assert_ne!(a.actor.device_key, b.actor.device_key);
        assert_ne!(a.network.network_key, b.network.network_key);
        let mut unknown = first.clone();
        unknown["payload"] = json!("PRIVATE_BODY_CANARY");
        let error = import_passive_network_json(
            &serde_json::to_vec(&unknown).unwrap(),
            PassiveNetworkSource::GenericDns,
            &config(),
        )
        .unwrap_err();
        assert!(!error.to_string().contains("CANARY"));
        let stacked = format!("{first}{second} broken");
        assert!(
            import_passive_network_json(
                stacked.as_bytes(),
                PassiveNetworkSource::GenericDns,
                &config()
            )
            .is_err()
        );
        for field in ["producer", "event_id"] {
            let mut missing = first.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                import_passive_network_json(
                    &serde_json::to_vec(&missing).unwrap(),
                    PassiveNetworkSource::GenericDns,
                    &config()
                )
                .is_err()
            );
        }
    }
    #[test]
    fn generic_proxy_only_retains_source_reported_authentication_and_contact() {
        let record = json!({"timestamp":"2026-10-28T17:00:00Z","producer":"proxy-1","event_id":"request-1","host":"api.anthropic.com","client_ip":"2001:db8::1","destination_port":443,"status_code":403,"action":"blocked","authenticated_user_email":"reader@example.test"});
        let result = import(PassiveNetworkSource::GenericProxy, &record);
        let o = &result.batch.observations[0];
        assert_eq!(o.kind, ObservationKind::HttpMetadata);
        assert_eq!(
            o.actor.identity.as_ref().unwrap().email.as_deref(),
            Some("reader@example.test")
        );
        assert!(
            !o.service.ai_request
                && o.network.request_count.is_none()
                && o.service.declared_model_id.is_none()
                && o.process.is_empty()
        );
        let mut anonymous = record.clone();
        anonymous
            .as_object_mut()
            .unwrap()
            .remove("authenticated_user_email");
        let result = import(PassiveNetworkSource::GenericProxy, &anonymous);
        assert!(result.batch.observations[0].actor.identity.is_none());
        for (field, value) in [
            (
                "host",
                json!("https://api.anthropic.com/v1/messages?secret=value"),
            ),
            ("authenticated_user_email", json!("not-an-email")),
            ("status_code", json!(42)),
            ("headers", json!("canary")),
        ] {
            let mut bad = record.clone();
            bad[field] = value;
            assert!(
                import_passive_network_json(
                    &serde_json::to_vec(&bad).unwrap(),
                    PassiveNetworkSource::GenericProxy,
                    &config()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn rejected_records_name_the_reason_without_echoing_values() {
        // F-002: every case said only "vendor import record N is malformed".
        let good = r#"{"timestamp":"2026-11-18T13:00:53Z","producer":"resolver-office-a","event_id":"office-a-0001","query":"api.openai.com"}"#;
        let reject = |second: &str| {
            import_passive_network_json(
                format!("{good}\n{second}\n").as_bytes(),
                PassiveNetworkSource::GenericDns,
                &config(),
            )
            .unwrap_err()
            .to_string()
        };
        let missing = reject(
            r#"{"timestamp":"2026-11-18T13:01:53Z","producer":"resolver-office-a","query":"chatgpt.com"}"#,
        );
        assert_eq!(
            missing,
            "vendor import record 2 is malformed: missing required field event_id"
        );
        let unknown = reject(
            r#"{"timestamp":"2026-11-18T13:01:53Z","producer":"p","event_id":"e2","query":"chatgpt.com","user_email":"VALUE_CANARY@example.com"}"#,
        );
        assert_eq!(
            unknown,
            "vendor import record 2 is malformed: unknown field user_email"
        );
        let time = reject(
            r#"{"timestamp":"18/11/2026 10:00","producer":"p","event_id":"e2","query":"chatgpt.com"}"#,
        );
        assert!(
            time.starts_with("vendor import record 2 is malformed: a field has an invalid value"),
            "{time}"
        );
        let wrong_type = reject(
            r#"{"timestamp":"2026-11-18T13:01:53Z","producer":7,"event_id":"e2","query":"chatgpt.com"}"#,
        );
        assert!(
            wrong_type
                .starts_with("vendor import record 2 is malformed: a field has the wrong type"),
            "{wrong_type}"
        );
        for message in [&missing, &unknown, &time, &wrong_type] {
            assert!(
                !message.contains("CANARY")
                    && !message.contains("18/11/2026")
                    && !message.contains("chatgpt"),
                "{message}"
            );
        }
        // A CSV file is not JSON: say so and name the accepted formats.
        let csv = import_passive_network_json(
            b"timestamp,query,client_ip\n2026-11-18T13:00:53Z,api.openai.com,10.10.1.15\n",
            PassiveNetworkSource::GenericDns,
            &config(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            csv.contains("record 1") && csv.contains("not JSON") && csv.contains("CSV"),
            "{csv}"
        );
        assert!(!csv.contains("api.openai.com"), "{csv}");
        // A record cut off mid-stream says so (F-002 follow-up).
        let truncated = import_passive_network_json(
            format!("{good}\n{{\"timestamp\": \"2026-11-18T13:01:53Z\", \"producer\": \"resolver-")
                .as_bytes(),
            PassiveNetworkSource::GenericDns,
            &config(),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            truncated,
            "vendor import record 2 is malformed: the JSON record is incomplete (truncated)"
        );
    }

    #[test]
    fn route53_srcport_is_accepted_as_a_number_or_a_numeric_string() {
        // F-007: AWS's field reference does not say whether srcport is a number or a string; a
        // text value rejected every record.
        let record = |srcport: serde_json::Value| json!({"version":"1.1","account_id":"123456789012","region":"us-east-1","vpc_id":"vpc-0123456789abcdef0","query_timestamp":"2026-11-18T16:11:02Z","query_name":"api.openai.com.","query_type":"A","query_class":"IN","rcode":"NOERROR","srcaddr":"10.100.12.41","srcport":srcport,"transport":"UDP","srcids":{"instance":"i-0f3a91c2d4e5b6071"}});
        let import = |value: serde_json::Value| {
            import_passive_network_json(
                &serde_json::to_vec(&record(value)).unwrap(),
                PassiveNetworkSource::Route53Resolver,
                &config(),
            )
        };
        let number = import(json!(47943)).expect("number");
        let text = import(json!("47943")).expect("numeric string");
        assert_eq!(
            number.batch.observations[0].network.source_port,
            Some(47943)
        );
        assert_eq!(
            number.batch.receipt.canonical_digest, text.batch.receipt.canonical_digest,
            "both spellings are the same record"
        );
        for invalid in [
            json!("abc"),
            json!("0"),
            json!(0),
            json!("70000"),
            json!(""),
            json!(-1),
        ] {
            assert!(import(invalid.clone()).is_err(), "{invalid}");
        }
    }
}
