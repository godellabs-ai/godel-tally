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

pub(crate) async fn list_page(
    client: &reqwest::Client,
    origin: &str,
    path: &str,
    query: &[(&str, String)],
    next: Option<&str>,
    token: &str,
    row_limit: usize,
) -> Result<(Vec<Value>, Option<String>, String)> {
    let mut url = page_url(origin, path, next)?;
    if next.is_none() {
        url.query_pairs_mut()
            .extend_pairs(query.iter().map(|(k, v)| (*k, v)));
    }
    for attempt in 0..3 {
        let response = client.get(url.clone()).bearer_auth(token).send().await?;
        if (response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
            || response.status().is_server_error())
            && attempt < 2
        {
            let delay = response
                .headers()
                .get("retry-after")
                .and_then(|h| h.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1 << attempt)
                .clamp(1, 30);
            tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            continue;
        }
        let body = crate::pull_support::bounded_response(
            response.error_for_status()?,
            "Microsoft Graph inventory page",
        )
        .await?;
        let value: Value = serde_json::from_slice(&body)?;
        let rows = value["value"]
            .as_array()
            .context("Microsoft Graph page rows")?
            .clone();
        ensure!(rows.len() <= row_limit, "Microsoft Graph page row bound");
        let next = value
            .get("@odata.nextLink")
            .filter(|v| !v.is_null())
            .map(|v| {
                page_url(
                    origin,
                    path,
                    Some(v.as_str().context("Microsoft Graph page link")?),
                )
            })
            .transpose()?;
        ensure!(
            next.as_ref() != Some(&url),
            "Microsoft Graph pagination cycle"
        );
        return Ok((rows, next.map(String::from), url.into()));
    }
    anyhow::bail!("Microsoft Graph retry budget")
}

fn page_url(origin: &str, path: &str, next: Option<&str>) -> Result<reqwest::Url> {
    let base = reqwest::Url::parse(origin)?;
    let url = next
        .map(reqwest::Url::parse)
        .transpose()?
        .unwrap_or(base.join(path)?);
    ensure!(
        url.origin() == base.origin()
            && url.path() == path
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.as_str().len() <= 8192,
        "Microsoft Graph pagination scope"
    );
    Ok(url)
}
