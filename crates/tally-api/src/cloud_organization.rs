use super::{
    ApiError, BTreeMap, ConnectorSchedulePlan, Deserialize, ImportAdapterInput, ToSchema,
    credential_identity, enum_name, retained_credential, safe_cloud_region, safe_credential_value,
    schedule_invalid,
};

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OrganizationSource {
    adapter: ImportAdapterInput,
    organization_scope: String,
    #[serde(default)]
    region: Option<String>,
    use_collector_identity: bool,
    #[serde(default)]
    aws_access_key_id: String,
    #[serde(default)]
    aws_secret_access_key: String,
    #[serde(default)]
    aws_session_token: Option<String>,
    #[serde(default)]
    clear_session_token: bool,
    #[serde(default)]
    azure_tenant_id: String,
    #[serde(default)]
    azure_client_id: String,
    #[serde(default)]
    azure_client_secret: String,
    #[serde(default)]
    gcp_service_account_json: String,
    #[serde(default = "default_backfill")]
    initial_backfill_seconds: u32,
}

fn default_backfill() -> u32 {
    3600
}

impl OrganizationSource {
    pub(super) fn plan(
        &self,
        existing: Option<&BTreeMap<String, String>>,
    ) -> Result<ConnectorSchedulePlan, ApiError> {
        use ImportAdapterInput as Adapter;
        let scope = &self.organization_scope;
        let provider = match self.adapter {
            Adapter::AwsAgentcoreInventory
            | Adapter::AwsManagedAiApi
            | Adapter::AwsCloudFlowApi
            | Adapter::AwsNetworkMappingApi
                if scope.len() == 12 && scope.bytes().all(|b| b.is_ascii_digit()) =>
            {
                "aws"
            }
            Adapter::GcpVertexAiApi
            | Adapter::VertexAgentInventory
            | Adapter::GcpCloudFlowApi
            | Adapter::GcpNetworkMappingApi
                if (1..=20).contains(&scope.len()) && scope.bytes().all(|b| b.is_ascii_digit()) =>
            {
                "gcp"
            }
            Adapter::AzureOpenaiApi
            | Adapter::AzureAiFoundryApi
            | Adapter::AzureCloudFlowApi
            | Adapter::AzureNetworkMappingApi
                if (1..=90).contains(&scope.len())
                    && scope
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.()".contains(&b)) =>
            {
                "azure"
            }
            _ => return Err(schedule_invalid()),
        };
        let global = matches!(
            self.adapter,
            Adapter::GcpCloudFlowApi | Adapter::GcpNetworkMappingApi
        );
        let region = self.region.as_deref().unwrap_or("global");
        if !safe_cloud_region(region)
            || (provider == "aws"
                && !tally_connectors::saas_inventory::valid_agentcore_region(region))
            || (matches!(self.adapter, Adapter::VertexAgentInventory)
                && !tally_connectors::saas_inventory::valid_vertex_region(region))
            || global != (region == "global")
            || !(300..=3600).contains(&self.initial_backfill_seconds)
        {
            return Err(schedule_invalid());
        }
        let adapter = enum_name(self.adapter, "unknown");
        let mut credentials = BTreeMap::from([("organization_scope".into(), scope.clone())]);
        for (name, supplied) in [
            ("aws_access_key_id", &self.aws_access_key_id),
            ("aws_secret_access_key", &self.aws_secret_access_key),
            ("azure_tenant_id", &self.azure_tenant_id),
            ("azure_client_id", &self.azure_client_id),
            ("azure_client_secret", &self.azure_client_secret),
            ("gcp_service_account_json", &self.gcp_service_account_json),
        ] {
            if self.use_collector_identity || !name.starts_with(provider) {
                if !supplied.is_empty() {
                    return Err(schedule_invalid());
                }
                continue;
            }
            let value = retained_credential(supplied, existing, name)?;
            if (name == "gcp_service_account_json"
                && !tally_connectors::saas_inventory::valid_vertex_service_account(&value))
                || (name != "gcp_service_account_json" && !safe_credential_value(&value))
            {
                return Err(schedule_invalid());
            }
            credentials.insert(name.into(), value);
        }
        if let Some(token) = self.aws_session_token.as_deref().filter(|v| !v.is_empty()) {
            if self.clear_session_token
                || self.use_collector_identity
                || provider != "aws"
                || !safe_credential_value(token)
            {
                return Err(schedule_invalid());
            }
            credentials.insert("aws_session_token".into(), token.into());
        } else if provider == "aws"
            && !self.use_collector_identity
            && !self.clear_session_token
            && let Some(token) = existing.and_then(|c| c.get("aws_session_token"))
        {
            credentials.insert("aws_session_token".into(), token.clone());
        }
        Ok(ConnectorSchedulePlan {
            descriptor: self.adapter.descriptor(),
            identity_suffix: Some(credential_identity(&[
                "organization",
                &adapter,
                scope,
                region,
            ])),
            config_refs: serde_json::json!({"kind":"cloud_organization_v1","provider":provider,"adapter":adapter,"region":region,"backfill_seconds":self.initial_backfill_seconds.to_string()}),
            credentials,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        ConnectorScheduleSourceInput, connector_form_configuration,
        connector_schedule_source_with_existing,
    };
    use serde_json::{Value, json};

    fn source(body: Value) -> ConnectorScheduleSourceInput {
        serde_json::from_value(body).expect("organization source shape")
    }

    #[test]
    fn organization_authentication_edits_retain_or_clear_sealed_keys() {
        let mut input = json!({"source_kind":"cloud_organization","adapter":"aws_cloud_flow_api",
            "organization_scope":"123456789012","region":"us-east-1","use_collector_identity":false,
            "aws_access_key_id":"AKIAEXAMPLE000000000","aws_secret_access_key":"ExampleOnly0000000000000000000000000000000","aws_session_token":"testsession"});
        let plan = connector_schedule_source_with_existing(&source(input.clone()), None).unwrap();
        let edit = connector_form_configuration(&plan.config_refs, &plan.credentials);
        assert_eq!(edit["deployment_scope"], "organization");
        assert_eq!(edit["credential_mode"], "access_keys");
        assert!(!edit.contains_key("aws_secret_access_key"));
        assert!(!plan.config_refs.to_string().contains("123456789012"));
        for name in [
            "aws_access_key_id",
            "aws_secret_access_key",
            "aws_session_token",
        ] {
            input.as_object_mut().unwrap().remove(name);
        }
        let retained = connector_schedule_source_with_existing(
            &source(input.clone()),
            Some(&plan.credentials),
        )
        .unwrap();
        assert_eq!(retained.credentials, plan.credentials);
        input["use_collector_identity"] = true.into();
        let ambient =
            connector_schedule_source_with_existing(&source(input), Some(&plan.credentials))
                .unwrap();
        assert_eq!(ambient.credentials.len(), 1);
        assert_eq!(ambient.identity_suffix, plan.identity_suffix);
    }

    #[test]
    fn organization_scopes_are_provider_specific() {
        for (adapter, scope, region, ok) in [
            ("aws_managed_ai_api", "123456789012", "us-east-1", true),
            ("aws_agentcore_inventory", "123", "us-east-1", false),
            ("azure_cloud_flow_api", "engineering", "eastus", true),
            ("azure_openai_api", "/subscriptions/other", "eastus", false),
            ("gcp_cloud_flow_api", "123456", "global", true),
            ("gcp_vertex_ai_api", "my-project", "us-central1", false),
            ("teams_inventory", "123456", "eastus", false),
        ] {
            let input = source(
                json!({"source_kind":"cloud_organization","adapter":adapter,"organization_scope":scope,"region":region,"use_collector_identity":true}),
            );
            assert_eq!(
                connector_schedule_source_with_existing(&input, None).is_ok(),
                ok,
                "{adapter}"
            );
        }
    }
}
