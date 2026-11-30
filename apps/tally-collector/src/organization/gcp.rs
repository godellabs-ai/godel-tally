use super::{
    BTreeSet, Context, JobCredentials, MAX_TARGETS, Pages, Result, Run, Target, Value,
    VendorAdapter, ensure, field, json_page,
};
use gcp_auth::TokenProvider;

fn asset_target(asset: &Value, network: bool, agent: bool) -> Result<Option<Target>> {
    let name = field(asset, "name")?;
    if network {
        let name = name
            .strip_prefix("//compute.googleapis.com/projects/")
            .context("unexpected network asset")?;
        let (project, network) = name
            .split_once("/global/networks/")
            .context("unexpected network name")?;
        ensure!(
            !project.is_empty()
                && !network.is_empty()
                && !project.contains('/')
                && !network.contains('/'),
            "invalid network name"
        );
        return Ok(Some(Target::account(project).field("network_id", network)));
    }
    let data = &asset["resource"]["data"];
    let state = data["lifecycleState"]
        .as_str()
        .or(data["state"].as_str())
        .context("missing project lifecycle state")?;
    if state != "ACTIVE" {
        return Ok(None);
    }
    let target = Target::account(field(data, "projectId")?);
    let number = name
        .strip_prefix("//cloudresourcemanager.googleapis.com/projects/")
        .context("unexpected project asset")?;
    Ok(Some(if agent {
        target.field("tenant_id", number)
    } else {
        target
    }))
}

pub(super) async fn targets(run: &Run<'_>, auth: &JobCredentials) -> Result<BTreeSet<Target>> {
    let provider: std::sync::Arc<dyn TokenProvider> =
        if let Some(key) = auth.get("gcp_service_account_json") {
            std::sync::Arc::new(
                gcp_auth::CustomServiceAccount::from_json(key)
                    .map_err(|_| anyhow::anyhow!("invalid organization service account"))?,
            )
        } else {
            crate::ambient_identity::ensure_allowed("Google Cloud")?;
            gcp_auth::provider().await?
        };
    let network = run.adapter.is_native_cloud_network();
    let agent = matches!(run.adapter, VendorAdapter::VertexAgentInventory);
    let mut url = reqwest::Url::parse("https://cloudasset.googleapis.com/")?;
    url.set_path(&format!("/v1/organizations/{}/assets", run.scope));
    url.query_pairs_mut()
        .append_pair(
            "assetTypes",
            if network {
                "compute.googleapis.com/Network"
            } else {
                "cloudresourcemanager.googleapis.com/Project"
            },
        )
        .append_pair("contentType", "RESOURCE")
        .append_pair("pageSize", "500")
        .append_pair(
            "fields",
            if network {
                "assets(name),nextPageToken"
            } else {
                "assets(name,resource/data),nextPageToken"
            },
        );
    let quota_project = provider.project_id().await?;
    let mut targets = BTreeSet::new();
    let mut pages = Pages::default();
    let mut token = None::<String>;
    loop {
        let mut page_url = url.clone();
        if let Some(t) = &token {
            page_url.query_pairs_mut().append_pair("pageToken", t);
        }
        let access = provider
            .token(&["https://www.googleapis.com/auth/cloud-platform"])
            .await?;
        let page = json_page(
            run.client
                .get(page_url)
                .header("x-goog-user-project", quota_project.as_ref())
                .bearer_auth(access.as_str())
                .send()
                .await?,
        )
        .await?;
        if let Some(assets) = page["assets"].as_array() {
            for asset in assets {
                if let Some(target) = asset_target(asset, network, agent)? {
                    targets.insert(target);
                }
            }
        }
        ensure!(
            targets.len() <= MAX_TARGETS,
            "Google organization target limit"
        );
        token = pages.next(page["nextPageToken"].as_str())?;
        if token.is_none() {
            return Ok(targets);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::asset_target;
    use serde_json::json;
    #[test]
    fn nested_projects_use_numeric_ids_for_agents_and_project_ids_for_vertex() {
        let mut asset = json!({"name":"//cloudresourcemanager.googleapis.com/projects/12345","resource":{"data":{"projectId":"sales-project","lifecycleState":"ACTIVE"}}});
        let target = asset_target(&asset, false, true).unwrap().unwrap();
        assert_eq!(target.0["account_id"], "sales-project");
        assert_eq!(target.0["tenant_id"], "12345");
        asset["resource"]["data"]["lifecycleState"] = "DELETE_REQUESTED".into();
        assert!(asset_target(&asset, false, true).unwrap().is_none());
        let network=asset_target(&json!({"name":"//compute.googleapis.com/projects/sales-project/global/networks/sales"}),true,false).unwrap().unwrap();
        assert_eq!(network.0["network_id"], "sales");
    }
}
