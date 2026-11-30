use super::{
    BTreeSet, Context, JobCredentials, MAX_TARGETS, Pages, Result, Run, StreamExt, Target,
    VendorAdapter, ensure, field, json, json_page, stream,
};
use crate::aws::{SignedPost, signed_post};
use aws_config::{SdkConfig, sts::AssumeRoleProvider};
use aws_credential_types::{
    Credentials,
    provider::{ProvideCredentials, SharedCredentialsProvider},
};

async fn assume(base: &SdkConfig, account: &str, name: &str) -> Result<SdkConfig> {
    ensure!(
        account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit()),
        "invalid AWS account"
    );
    let provider = AssumeRoleProvider::builder(format!("arn:aws:iam::{account}:role/{name}"))
        .session_name("TallyOrganizationDiscovery")
        .configure(base)
        .build()
        .await;
    Ok(base
        .clone()
        .into_builder()
        .credentials_provider(SharedCredentialsProvider::new(provider))
        .build())
}

async fn accounts(
    client: &reqwest::Client,
    manager: &SdkConfig,
    endpoint: &str,
) -> Result<BTreeSet<String>> {
    let mut accounts = BTreeSet::new();
    let mut pages = Pages::default();
    let mut body = json!({"MaxResults":20});
    loop {
        let data = serde_json::to_vec(&body)?;
        let response = signed_post(
            client,
            manager,
            &SignedPost {
                endpoint,
                region: "us-east-1",
                service: "organizations",
                content_type: "application/x-amz-json-1.1",
                signed_headers: &[("x-amz-target", "AWSOrganizationsV20161128.ListAccounts")],
                body: &data,
                operation: "AWS organization accounts",
            },
        )
        .await?;
        let page = json_page(response).await?;
        for account in page["Accounts"]
            .as_array()
            .context("AWS account list missing")?
        {
            if field(account, "State")? == "ACTIVE" {
                accounts.insert(field(account, "Id")?.into());
            }
        }
        ensure!(
            accounts.len() <= MAX_TARGETS,
            "AWS organization account limit"
        );
        let Some(next) = pages.next(page["NextToken"].as_str())? else {
            return Ok(accounts);
        };
        body["NextToken"] = next.into();
    }
}

async fn member(run: &Run<'_>, manager: &SdkConfig, account: &str) -> Result<()> {
    let shared = assume(manager, account, "TallyOrganizationRead").await?;
    let creds = shared
        .credentials_provider()
        .context("member provider")?
        .provide_credentials()
        .await
        .context("assume AWS member read role")?;
    let mut auth = JobCredentials(std::collections::BTreeMap::new());
    auth.0
        .insert("aws_access_key_id".into(), creds.access_key_id().into());
    auth.0.insert(
        "aws_secret_access_key".into(),
        creds.secret_access_key().into(),
    );
    auth.0.insert(
        "aws_session_token".into(),
        creds
            .session_token()
            .context("member session missing")?
            .into(),
    );
    let target = Target::account(account);
    let targets = match run.adapter {
        VendorAdapter::AwsCloudFlowApi | VendorAdapter::AwsNetworkMappingApi => {
            crate::aws::organization_networks(run.client, &shared, run.region, run.adapter)
                .await?
                .into_iter()
                .map(|(id, group)| {
                    let t = target.clone().field("network_id", &id);
                    if let Some(group) = group {
                        t.field("log_group", &group)
                    } else {
                        t
                    }
                })
                .collect()
        }
        VendorAdapter::AwsAgentcoreInventory => {
            BTreeSet::from([target.field("tenant_id", account)])
        }
        VendorAdapter::AwsManagedAiApi => BTreeSet::from([target]),
        _ => anyhow::bail!("invalid AWS organization connector"),
    };
    run.collect_targets(targets, &auth).await
}

pub(super) async fn collect(run: &Run<'_>, auth: &JobCredentials) -> Result<()> {
    let mut config = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new(run.region.to_owned()));
    if let Some(keys) = crate::aws_static_credentials(auth).map_err(anyhow::Error::msg)? {
        config = config.credentials_provider(Credentials::new(
            keys.access_key_id,
            keys.secret_access_key,
            keys.session_token,
            None,
            "tally-organization",
        ));
    } else {
        crate::ambient_identity::ensure_allowed("AWS")?;
    }
    let manager = assume(
        &config.load().await,
        run.scope,
        "TallyOrganizationDiscovery",
    )
    .await?;
    let ids = accounts(
        run.client,
        &manager,
        "https://organizations.us-east-1.amazonaws.com/",
    )
    .await?;
    let manager = &manager;
    let mut members = stream::iter(ids)
        .map(|account| async move {
            let result = member(run, manager, &account).await;
            if let Err(error) = &result {
                eprintln!("AWS organization member {account}: {error}");
            }
            result
        })
        .buffer_unordered(4);
    let mut failures = 0;
    while let Some(result) = members.next().await {
        if result.is_err() {
            failures += 1;
        }
    }
    ensure!(failures == 0, "{failures} AWS member accounts failed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Credentials, accounts};
    use axum::{Json, Router, http::HeaderMap, routing::post};
    use serde_json::{Value, json};

    #[tokio::test]
    async fn signed_organization_listing_visits_empty_pages_and_selects_active_members() {
        let handler = |headers: HeaderMap, body: axum::body::Bytes| async move {
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                headers["x-amz-target"],
                "AWSOrganizationsV20161128.ListAccounts"
            );
            assert_eq!(headers["x-amz-security-token"], "fixture-session");
            assert!(
                headers["authorization"]
                    .to_str()
                    .unwrap()
                    .contains("/us-east-1/organizations/aws4_request")
            );
            Json(match body["NextToken"].as_str() {
                None => {
                    json!({"Accounts":[{"Id":"111111111111","State":"ACTIVE"},{"Id":"333333333333","State":"SUSPENDED"}],"NextToken":"empty"})
                }
                Some("empty") => json!({"Accounts":[],"NextToken":"last"}),
                Some("last") => json!({"Accounts":[{"Id":"222222222222","State":"ACTIVE"}]}),
                _ => panic!("unexpected pagination token"),
            })
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/", post(handler)))
                .await
                .unwrap();
        });
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new("us-east-1"))
            .credentials_provider(Credentials::new(
                "fixture",
                "test-secret",
                Some("fixture-session".into()),
                None,
                "fixture",
            ))
            .load()
            .await;
        let ids = accounts(&reqwest::Client::new(), &config, &endpoint)
            .await
            .unwrap();
        assert_eq!(
            ids.into_iter().collect::<Vec<_>>(),
            ["111111111111", "222222222222"]
        );
        server.abort();
    }
}
