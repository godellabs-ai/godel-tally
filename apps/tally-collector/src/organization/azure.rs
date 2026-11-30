use super::{
    BTreeSet, Context, JobCredentials, MAX_TARGETS, Pages, Result, Run, Target, VendorAdapter,
    ensure, field, json, json_page,
};

pub(super) async fn targets(run: &Run<'_>, auth: &JobCredentials) -> Result<BTreeSet<Target>> {
    let credentials =
        crate::azure_service_principal_credentials(auth).map_err(anyhow::Error::msg)?;
    let selection = match run.adapter {
        VendorAdapter::AzureOpenaiApi | VendorAdapter::AzureAiFoundryApi => {
            "where type =~ 'microsoft.cognitiveservices/accounts' and kind in~ ('OpenAI','AIServices','CognitiveServices') | project id, subscriptionId, resource=id"
        }
        VendorAdapter::AzureNetworkMappingApi => {
            "where type =~ 'microsoft.network/virtualnetworks' | project id, subscriptionId, resource=id"
        }
        VendorAdapter::AzureCloudFlowApi => {
            "where type =~ 'microsoft.network/networkwatchers/flowlogs' and properties.enabled == true | extend analytics=properties.flowAnalyticsConfiguration.networkWatcherFlowAnalyticsConfiguration | where analytics.enabled == true | extend resource=tostring(properties.targetResourceId), workspace=tostring(analytics.workspaceResourceId) | where tolower(resource) matches regex @'/providers/microsoft.network/virtualnetworks/[^/]+$' | project id, subscriptionId, resource, workspace"
        }
        _ => anyhow::bail!("invalid Azure organization connector"),
    };
    ensure!(crate::safe_cloud_region(run.region), "invalid Azure region");
    let mut body = json!({"managementGroups":[run.scope],"query":format!("Resources | where location =~ '{}' | {selection} | order by id asc",run.region),"options":{"resultFormat":"objectArray","$top":1000,"allowPartialScopes":false}});
    let mut targets = BTreeSet::new();
    let mut pages = Pages::default();
    loop {
        let token = crate::azure::organization_token(
            "https://management.azure.com/.default",
            credentials.as_ref(),
        )
        .await?;
        let page=json_page(run.client.post("https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01")
            .bearer_auth(token.token.secret()).json(&body).send().await?).await?;
        for row in page["data"]
            .as_array()
            .context("missing Azure Resource Graph rows")?
        {
            let resource = field(row, "resource")?.to_ascii_lowercase();
            let account = resource
                .split('/')
                .nth(2)
                .context("missing Azure subscription")?;
            if !account.eq_ignore_ascii_case(field(row, "subscriptionId")?) {
                continue;
            }
            let mut target = Target::account(account).field(
                if run.adapter.is_native_cloud_network() {
                    "network_id"
                } else {
                    "scope_id"
                },
                &resource,
            );
            if matches!(run.adapter, VendorAdapter::AzureCloudFlowApi) {
                target = target.field(
                    "workspace_resource",
                    &field(row, "workspace")?.to_ascii_lowercase(),
                );
            }
            targets.insert(target);
        }
        ensure!(
            targets.len() <= MAX_TARGETS,
            "Azure organization target limit"
        );
        let Some(next) = pages.next(page["$skipToken"].as_str())? else {
            ensure!(
                page["resultTruncated"] != true && page["resultTruncated"] != "true",
                "Azure Resource Graph returned partial results"
            );
            return Ok(targets);
        };
        body["options"]["$skipToken"] = next.into();
    }
}
