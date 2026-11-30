use anyhow::{Result, bail};
use tally_connectors::ManagedCloudScope;

use crate::{
    VendorAdapter, aws, azure, gcp,
    pull_support::{NativeCloudSnapshot, NativeNetworkPull, NativeNetworkSnapshot},
};

pub(crate) async fn pull_inventory(
    adapter: VendorAdapter,
    scope: &ManagedCloudScope,
    client: &reqwest::Client,
    discover_workspaces: bool,
) -> Result<NativeCloudSnapshot> {
    match (adapter, scope) {
        (
            VendorAdapter::AwsManagedAiApi,
            ManagedCloudScope::Aws {
                region,
                static_credentials,
                ..
            },
        ) => aws::pull_inventory(client, region, static_credentials.as_ref()).await,
        (
            VendorAdapter::AzureOpenaiApi | VendorAdapter::AzureAiFoundryApi,
            ManagedCloudScope::Azure {
                subscription_id,
                account_resource_id,
                workspace_resource,
                static_credentials,
                ..
            },
        ) => {
            azure::pull_inventory(
                client,
                subscription_id,
                account_resource_id,
                workspace_resource.as_deref(),
                discover_workspaces,
                static_credentials.as_ref(),
            )
            .await
        }
        (
            VendorAdapter::GcpVertexAiApi,
            ManagedCloudScope::Gcp {
                project_id,
                location,
                static_credentials,
            },
        ) => gcp::pull_inventory(client, project_id, location, static_credentials.as_ref()).await,
        _ => bail!("native cloud adapter and scope do not match"),
    }
}

pub(crate) async fn pull_network(
    request: &NativeNetworkPull<'_>,
    client: &reqwest::Client,
) -> Result<NativeNetworkSnapshot> {
    match request.adapter {
        VendorAdapter::AwsCloudFlowApi | VendorAdapter::AwsNetworkMappingApi => {
            aws::pull_network(request, client).await
        }
        VendorAdapter::AzureCloudFlowApi | VendorAdapter::AzureNetworkMappingApi => {
            azure::pull_network(request, client).await
        }
        VendorAdapter::GcpCloudFlowApi | VendorAdapter::GcpNetworkMappingApi => {
            gcp::pull_network(request, client).await
        }
        _ => bail!("native cloud-network adapter is unsupported"),
    }
}

/// Uses the provider's own location for an Azure account instead of the region typed into the
/// form, which is only a label (F-027). Returns the replaced region when it differed.
pub(crate) fn apply_reported_region(
    scope: &mut ManagedCloudScope,
    reported: Option<&str>,
) -> Option<String> {
    let (ManagedCloudScope::Azure { region, .. }, Some(reported)) = (scope, reported) else {
        return None;
    };
    if region.eq_ignore_ascii_case(reported) {
        return None;
    }
    Some(std::mem::replace(region, reported.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn azure(region: &str) -> ManagedCloudScope {
        ManagedCloudScope::Azure {
            subscription_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            account_resource_id: "/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a".into(),
            region: region.into(),
            workspace_resource: None,
            static_credentials: None,
        }
    }

    #[test]
    fn azure_account_location_replaces_a_wrong_form_region_only() {
        let mut scope = azure("eastus");
        assert_eq!(
            apply_reported_region(&mut scope, Some("eastus2")).as_deref(),
            Some("eastus")
        );
        assert!(matches!(&scope, ManagedCloudScope::Azure { region, .. } if region == "eastus2"));
        // Same region, or no reported location: unchanged.
        assert_eq!(apply_reported_region(&mut scope, Some("EASTUS2")), None);
        assert_eq!(apply_reported_region(&mut scope, None), None);
        assert!(matches!(&scope, ManagedCloudScope::Azure { region, .. } if region == "eastus2"));
        // Other providers never take a reported region.
        let mut aws = ManagedCloudScope::Aws {
            account_id: "123456789012".into(),
            region: "us-east-1".into(),
            static_credentials: None,
        };
        assert_eq!(apply_reported_region(&mut aws, Some("eastus2")), None);
        assert!(matches!(&aws, ManagedCloudScope::Aws { region, .. } if region == "us-east-1"));
    }
}
