//! Shared Microsoft application-token acquisition; tenants and resource scopes are fixed inputs.
use anyhow::{Context, Result, ensure};
use serde_json::Value;

pub(crate) async fn application_token(
    client: &reqwest::Client,
    tenant: &str,
    client_id: &str,
    secret: &str,
) -> Result<String> {
    for id in [tenant, client_id] {
        ensure!(
            !uuid::Uuid::parse_str(id)?.is_nil(),
            "invalid Microsoft identity"
        );
    }
    let response = client
        .post(format!(
            "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
        ))
        .form(&[
            ("grant_type", "client_credentials"),
            ("scope", "https://graph.microsoft.com/.default"),
            ("client_id", client_id),
            ("client_secret", secret),
        ])
        .send()
        .await?
        .error_for_status()?;
    let bytes = crate::pull_support::bounded_response(response, "Microsoft token").await?;
    let value: Value = serde_json::from_slice(&bytes)?;
    let token = value["access_token"]
        .as_str()
        .context("Microsoft access token missing")?;
    ensure!(
        !token.is_empty() && token.len() <= 65536 && !token.chars().any(char::is_control),
        "invalid Microsoft access token"
    );
    Ok(token.to_owned())
}
