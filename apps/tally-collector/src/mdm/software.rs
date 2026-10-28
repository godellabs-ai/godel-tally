//! Bounded software acquisition from existing MDM APIs; never runs commands on devices.
use super::{DeviceSnapshot, Value, read_json, read_json_headers};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tally_connectors::{MdmApplication, MdmSoftwareInventory, identify_software};
use tally_core::SoftwareCollectionStatus;

fn empty(status: SoftwareCollectionStatus) -> MdmSoftwareInventory {
    MdmSoftwareInventory {
        status,
        examined: 0,
        applications: vec![],
    }
}

// Native inventory paths distinguish separate installations but never leave the collector.
fn installation_id(dataset: &str, name: &str, bundle: Option<&str>, path: Option<&str>) -> String {
    let key = serde_json::to_vec(&(dataset, name, bundle, path)).expect("string tuple serializes");
    format!("{dataset}:{}", hex::encode(Sha256::digest(key)))
}

pub(super) fn jamf(row: &Value) -> MdmSoftwareInventory {
    let Some(applications) = row.get("applications").filter(|v| !v.is_null()) else {
        return empty(SoftwareCollectionStatus::NotCollected);
    };
    jamf_applications(applications).unwrap_or_else(|error| failed(&error))
}

fn jamf_applications(value: &Value) -> Result<MdmSoftwareInventory> {
    let rows = value.as_array().context("applications must be an array")?;
    ensure!(rows.len() <= 10_000, "software snapshot size");
    let mut inventory = empty(SoftwareCollectionStatus::Complete);
    let mut ids = BTreeSet::new();
    for row in rows {
        let name = required(row, "name", 256)?;
        let bundle_id = optional(row, "bundleId", 256)?;
        let path = optional(row, "path", 4096)?;
        let app = MdmApplication {
            id: installation_id("applications", &name, bundle_id.as_deref(), path.as_deref()),
            name,
            version: optional(row, "version", 128)?,
            publisher: None,
            bundle_id,
            reported_at: None,
        };
        ensure!(
            ids.insert((app.id.clone(), app.version.clone())),
            "duplicate application"
        );
        inventory.examined += 1;
        if identify_software(&app).is_some() {
            inventory.applications.push(app);
        }
        ensure!(
            inventory.applications.len() <= 2_000,
            "software snapshot size"
        );
    }
    Ok(inventory)
}

pub(super) async fn addigy(
    origin: &str,
    token: &str,
    tenant: &str,
    client: &reqwest::Client,
    devices: &mut [DeviceSnapshot],
) {
    let mut budget = 1_000;
    for device in devices {
        device.software = Some(
            match addigy_device(origin, token, tenant, client, &device.id, &mut budget).await {
                Ok(inventory) => inventory,
                Err(error) => failed(&error),
            },
        );
    }
}

async fn addigy_device(
    origin: &str,
    token: &str,
    tenant: &str,
    client: &reqwest::Client,
    device: &str,
    budget: &mut usize,
) -> Result<MdmSoftwareInventory> {
    let mut inventory = empty(SoftwareCollectionStatus::Complete);
    // Both are read-only queries of already collected inventory. Neither triggers a device
    // command. Only publish their union if both datasets finish; failure must not remove apps.
    for dataset in ["agent", "mdm"] {
        let url = reqwest::Url::parse(origin)?
            .join(&format!("/api/v2/oa/installed-apps/{dataset}/query"))?;
        let mut examined = 0_u64;
        let mut total = None;
        let mut ids = BTreeSet::new();
        let mut complete = false;
        for page in 1..=100 {
            ensure!(*budget > 0, "software request budget");
            *budget -= 1;
            let body = if dataset == "agent" {
                serde_json::json!({"page":page,"per_page":100,"sort_direction":"asc","sort_field":"name","query":{"agent_ids":[device]}})
            } else {
                serde_json::json!({"agent_ids":[device],"limit":100,"skip":examined,"sort_direction":"asc","sort_field":"name"})
            };
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let result = read_json(client, url.clone(), token, Some(body), None).await?;
            let count = result
                .pointer("/metadata/total")
                .and_then(Value::as_u64)
                .context("software total missing")?;
            ensure!(
                count <= 10_000 && total.is_none_or(|previous| previous == count),
                "inconsistent software pagination"
            );
            total = Some(count);
            let rows = result
                .get("items")
                .and_then(Value::as_array)
                .context("software items missing")?;
            ensure!(
                !rows.is_empty() || examined == count,
                "incomplete software page"
            );
            for row in rows {
                ensure!(
                    row.get(if dataset == "agent" {
                        "agentid"
                    } else {
                        "agent_id"
                    })
                    .and_then(Value::as_str)
                        == Some(device)
                        && row.get("orgid").and_then(Value::as_str) == Some(tenant),
                    "software device scope mismatch"
                );
                let name = required(row, "name", 256)?;
                let bundle_id = optional(row, "identifier", 256)?;
                let path = optional(row, "path", 4096)?;
                let app = MdmApplication {
                    id: installation_id(dataset, &name, bundle_id.as_deref(), path.as_deref()),
                    name,
                    version: optional(row, "version", 128)?,
                    publisher: None,
                    bundle_id,
                    // last_updated has no documented software-report-time guarantee.
                    reported_at: None,
                };
                ensure!(
                    ids.insert((app.id.clone(), app.version.clone())),
                    "duplicate software page"
                );
                examined += 1;
                inventory.examined += 1;
                if identify_software(&app).is_some() {
                    inventory.applications.push(app);
                }
            }
            ensure!(
                examined <= count && inventory.applications.len() <= 2_000,
                "software snapshot size"
            );
            if examined == count {
                complete = true;
                break;
            }
        }
        ensure!(complete, "incomplete software pagination");
    }
    Ok(inventory)
}

fn failed(error: &anyhow::Error) -> MdmSoftwareInventory {
    let status = if error
        .downcast_ref::<reqwest::Error>()
        .and_then(reqwest::Error::status)
        .is_some_and(|s| {
            s == reqwest::StatusCode::FORBIDDEN || s == reqwest::StatusCode::UNAUTHORIZED
        }) {
        SoftwareCollectionStatus::AccessDenied
    } else {
        SoftwareCollectionStatus::Incomplete
    };
    MdmSoftwareInventory {
        status,
        examined: 0,
        applications: vec![],
    }
}

pub(super) async fn iru(
    origin: &str,
    token: &str,
    client: &reqwest::Client,
    devices: &mut [DeviceSnapshot],
) {
    let mut budget = 1_000;
    for device in devices {
        device.software = Some(
            match iru_device(origin, token, client, &device.id, &mut budget).await {
                Ok(inventory) => inventory,
                Err(error) => failed(&error),
            },
        );
    }
}

async fn iru_device(
    origin: &str,
    token: &str,
    client: &reqwest::Client,
    device: &str,
    budget: &mut usize,
) -> Result<MdmSoftwareInventory> {
    let mut base = reqwest::Url::parse(origin)?.join("/api/v1/devices/")?;
    base.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("invalid origin"))?
        .pop_if_empty()
        .push(device)
        .push("apps");
    let mut inventory = MdmSoftwareInventory {
        status: SoftwareCollectionStatus::Complete,
        examined: 0,
        applications: vec![],
    };
    let mut ids = BTreeSet::new();
    let mut total = None;
    for _ in 0..100 {
        ensure!(*budget > 0, "software request budget");
        *budget -= 1;
        let mut url = base.clone();
        url.query_pairs_mut()
            .append_pair("limit", "300")
            .append_pair("offset", &inventory.examined.to_string());
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let (page, headers) = read_json_headers(client, url, token, None, None).await?;
        ensure!(
            page.get("device_id").and_then(Value::as_str) == Some(device),
            "software device scope mismatch"
        );
        // The documented response supplies total count. Without it, do not infer absence from
        // a possibly truncated app list or a changing pagination window.
        let count = headers
            .get("x-total-count")
            .context("software total count missing")?
            .to_str()?
            .parse::<u32>()?;
        ensure!(
            count <= 10_000 && total.is_none_or(|previous| previous == count),
            "inconsistent software pagination"
        );
        total = Some(count);
        let rows = page
            .get("apps")
            .and_then(Value::as_array)
            .context("software apps missing")?;
        ensure!(
            !rows.is_empty() || inventory.examined == count,
            "incomplete software page"
        );
        for row in rows {
            let app = iru_app(row)?;
            ensure!(
                ids.insert((app.id.clone(), app.version.clone())),
                "duplicate software page"
            );
            inventory.examined += 1;
            if identify_software(&app).is_some() {
                inventory.applications.push(app);
            }
        }
        ensure!(
            inventory.examined <= count && inventory.applications.len() <= 2_000,
            "software snapshot size"
        );
        if inventory.examined == count {
            return Ok(inventory);
        }
    }
    anyhow::bail!("incomplete software pagination")
}

fn iru_app(row: &Value) -> Result<MdmApplication> {
    // These are the documented Apple, Windows and Android variants, not arbitrary synonyms.
    let (id, name, version, publisher, bundle_id) = if row.get("app_id").is_some() {
        (
            required(row, "app_id", 512)?,
            required(row, "app_name", 256)?,
            optional(row, "version", 128)?,
            None,
            optional(row, "bundle_id", 256)?,
        )
    } else if row.get("package_name").is_some() {
        let package = required(row, "package_name", 256)?;
        (
            package.clone(),
            required(row, "display_name", 256)?,
            optional(row, "version_name", 128)?,
            None,
            Some(package),
        )
    } else {
        let name = required(row, "name", 256)?;
        (
            optional(row, "product_code", 512)?.unwrap_or_else(|| name.clone()),
            name,
            optional(row, "version", 128)?,
            optional(row, "publisher_display_name", 256)?,
            None,
        )
    };
    Ok(MdmApplication {
        id,
        name,
        version,
        publisher,
        bundle_id,
        reported_at: None,
    })
}

pub(super) async fn intune(
    origin: &str,
    token: &str,
    client: &reqwest::Client,
    devices: &mut [DeviceSnapshot],
) {
    match intune_inner(origin, token, client, devices).await {
        Ok(inventories) => {
            for device in devices {
                device.software = inventories.get(&device.id).cloned();
            }
        }
        Err(error) => {
            let status = if error
                .downcast_ref::<reqwest::Error>()
                .and_then(reqwest::Error::status)
                .is_some_and(|s| {
                    s == reqwest::StatusCode::FORBIDDEN || s == reqwest::StatusCode::UNAUTHORIZED
                }) {
                SoftwareCollectionStatus::AccessDenied
            } else {
                SoftwareCollectionStatus::Incomplete
            };
            // Never publish a partial membership set. Device identity collection can still succeed.
            for device in devices {
                device.software = Some(MdmSoftwareInventory {
                    status,
                    examined: 0,
                    applications: vec![],
                });
            }
        }
    }
}

async fn intune_inner(
    origin: &str,
    token: &str,
    client: &reqwest::Client,
    devices: &[DeviceSnapshot],
) -> Result<BTreeMap<String, MdmSoftwareInventory>> {
    let base = reqwest::Url::parse(origin)?;
    let mut url = base.join("/v1.0/deviceManagement/detectedApps")?;
    url.query_pairs_mut()
        .append_pair("$top", "100")
        .append_pair("$select", "id,displayName,version,publisher,platform");
    let mut budget = 1_000;
    let apps = graph_collection(client, url, token, &mut budget).await?;
    let mut inventories = devices
        .iter()
        .map(|d| {
            (
                d.id.clone(),
                MdmSoftwareInventory {
                    status: SoftwareCollectionStatus::Complete,
                    examined: 0,
                    applications: vec![],
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut app_ids = BTreeSet::new();
    for row in apps {
        let app = MdmApplication {
            id: required(&row, "id", 512)?,
            name: required(&row, "displayName", 256)?,
            version: optional(&row, "version", 128)?,
            publisher: optional(&row, "publisher", 256)?,
            bundle_id: None,
            reported_at: None, // Graph detectedApp has no software inventory timestamp.
        };
        ensure!(
            app_ids.insert(app.id.clone()),
            "duplicate application in snapshot"
        );
        if identify_software(&app).is_none() {
            continue;
        }
        let mut url = base.join("/v1.0/deviceManagement/detectedApps/")?;
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("invalid origin"))?
            .pop_if_empty()
            .push(&app.id)
            .push("managedDevices");
        url.query_pairs_mut()
            .append_pair("$top", "100")
            .append_pair("$select", "id");
        let mut seen = BTreeSet::new();
        for row in graph_collection(client, url, token, &mut budget).await? {
            let id = required(&row, "id", 512)?;
            ensure!(seen.insert(id.clone()), "duplicate device association");
            let inventory = inventories
                .get_mut(&id)
                .context("software device missing from device snapshot")?;
            inventory.examined += 1;
            inventory.applications.push(app.clone());
            ensure!(
                inventory.applications.len() <= 2_000,
                "software snapshot size"
            );
        }
    }
    Ok(inventories)
}

async fn graph_collection(
    client: &reqwest::Client,
    first: reqwest::Url,
    token: &str,
    budget: &mut usize,
) -> Result<Vec<Value>> {
    let mut next = Some(first.clone());
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    while let Some(url) = next.take() {
        ensure!(
            *budget > 0 && seen.len() < 100,
            "software pagination budget"
        );
        ensure!(
            url.origin() == first.origin()
                && url.path() == first.path()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && seen.insert(url.to_string()),
            "invalid software pagination"
        );
        *budget -= 1;
        let page = read_json(client, url, token, None, None).await?;
        rows.extend(
            page.get("value")
                .and_then(Value::as_array)
                .context("software page missing value")?
                .iter()
                .cloned(),
        );
        ensure!(rows.len() <= 10_000, "software snapshot size");
        next = match page.get("@odata.nextLink") {
            None | Some(Value::Null) => None,
            Some(Value::String(link)) => Some(reqwest::Url::parse(link)?),
            _ => anyhow::bail!("invalid software pagination"),
        };
    }
    Ok(rows)
}

fn optional(row: &Value, key: &str, max: usize) -> Result<Option<String>> {
    match row.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            ensure!(
                value.len() <= max && !value.chars().any(char::is_control),
                "invalid software field"
            );
            Ok((!value.is_empty()).then(|| value.clone()))
        }
        _ => anyhow::bail!("invalid software field"),
    }
}
fn required(row: &Value, key: &str, max: usize) -> Result<String> {
    optional(row, key, max)?.context("required software field missing")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::Query,
        routing::{get, post},
    };
    use serde_json::json;

    async fn serve(router: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        (
            origin,
            tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            }),
        )
    }
    fn devices() -> Vec<DeviceSnapshot> {
        vec![
            super::super::project_device(
                tally_connectors::MdmProvider::Intune,
                &json!({"id":"device-one","deviceName":"workstation"}),
                chrono::Utc::now(),
            )
            .unwrap(),
        ]
    }
    #[tokio::test]
    #[ignore = "requires disposable native HTTPS TALLY_MDM_E2E_API_URL, TALLY_MDM_E2E_SOURCE and TALLY_SECRET_KEY"]
    async fn mdm_http_collection_to_authenticated_native_api() {
        use tally_connectors::{MdmProvider, MdmSnapshot};
        let api = std::env::var("TALLY_MDM_E2E_API_URL").unwrap();
        let api = reqwest::Url::parse(&api).unwrap();
        assert_eq!(api.scheme(), "https");
        assert_eq!(api.host_str(), Some("127.0.0.1"));
        let source =
            uuid::Uuid::parse_str(&std::env::var("TALLY_MDM_E2E_SOURCE").unwrap()).unwrap();
        let token = tally_config::SecretCipher::from_env()
            .unwrap()
            .collector_import_token();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let router = Router::new()
            .route("/v1.0/deviceManagement/managedDevices",get(||async {Json(json!({"value":[{"id":"device-one","deviceName":"mdm-browser-laptop","userId":"owner","userPrincipalName":"owner@example.test"}]}))}))
            .route("/v1.0/deviceManagement/detectedApps",get(||async {Json(json!({"value":[{"id":"cursor","displayName":"Cursor","version":"1.0"},{"id":"ordinary","displayName":"Ordinary-CANARY"}]}))}))
            .route("/v1.0/deviceManagement/detectedApps/cursor/managedDevices",get(||async {Json(json!({"value":[{"id":"device-one"}]}))}));
        let (origin, task) = serve(router).await;
        let at = chrono::Utc::now() - chrono::Duration::minutes(1);
        let mut devices = super::super::fetch_inventory(
            MdmProvider::Intune,
            &origin,
            "fixture",
            "browser-fixture",
            &client,
            at,
        )
        .await
        .unwrap();
        intune(&origin, "fixture", &client, &mut devices).await;
        assert_eq!(
            devices[0].software.as_ref().unwrap().status,
            SoftwareCollectionStatus::Complete
        );
        let data = serde_json::to_string(&MdmSnapshot {
            provider: MdmProvider::Intune,
            tenant: "browser-fixture".into(),
            observed_at: at,
            devices,
        })
        .unwrap();
        assert!(!data.contains("CANARY"));
        let mut request = json!({"adapter":"intune_inventory","connector_instance_id":source,"checkpoint":format!("mdm-v1:{}",at.timestamp_millis()),"data":data});
        let preview: Value = client
            .post(api.join("/api/v1/tally/imports/preview").unwrap())
            .header("x-tally-collector-token", &token)
            .json(&request)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        request["confirm_canonical_digest"] = preview["canonical_digest"].clone();
        let receipt: Value = client
            .post(api.join("/api/v1/tally/imports").unwrap())
            .header("x-tally-collector-token", &token)
            .json(&request)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(receipt["findings_updated"], 0);
        task.abort();
    }
    #[test]
    fn jamf_applications_are_bounded_and_missing_is_not_empty() {
        let row = json!({"applications":[
            {"name":"Cursor.app","bundleId":"com.todesktop.230313mzl4w4u92","path":"/Users/PATH-CANARY/Cursor.app","version":"1.0"},
            {"name":"Cursor.app","bundleId":"com.todesktop.230313mzl4w4u92","path":"/Applications/Cursor.app","version":"1.0"},
            {"name":"Ordinary-CANARY","path":"/Applications/Other.app","version":"2.0"}
        ]});
        let inventory = jamf(&row);
        assert_eq!(inventory.status, SoftwareCollectionStatus::Complete);
        assert_eq!(inventory.examined, 3);
        assert_eq!(inventory.applications.len(), 2);
        assert_ne!(inventory.applications[0].id, inventory.applications[1].id);
        assert!(
            !serde_json::to_string(&inventory)
                .unwrap()
                .contains("CANARY")
        );
        assert_eq!(
            jamf(&json!({})).status,
            SoftwareCollectionStatus::NotCollected
        );
        assert_eq!(
            jamf(&json!({"applications":[]})).status,
            SoftwareCollectionStatus::Complete
        );
        assert_eq!(
            jamf(&json!({"applications":[{"name":3}]})).status,
            SoftwareCollectionStatus::Incomplete
        );
    }
    #[tokio::test]
    async fn addigy_reads_both_scoped_datasets_with_pagination_and_drops_paths() {
        let router = Router::new()
            .route("/api/v2/oa/installed-apps/agent/query",post(|headers:axum::http::HeaderMap,Json(body):Json<Value>|async move {
                assert_eq!(headers["x-api-key"],"fixture");
                assert_eq!(body["query"]["agent_ids"],json!(["device-one"]));
                let name = match body["page"].as_u64().unwrap() {1=>"Cursor",2=>"Ordinary-CANARY",_=>panic!("unexpected page")};
                Json(json!({"items":[{"agentid":"device-one","orgid":"tenant","name":name,"version":"1.0","path":"/Users/PATH-CANARY/Cursor.app"}],"metadata":{"total":2}}))
            }))
            .route("/api/v2/oa/installed-apps/mdm/query",post(|Json(body):Json<Value>|async move {
                assert_eq!(body["agent_ids"],json!(["device-one"]));
                assert_eq!(body["skip"],0);
                Json(json!({"items":[{"agent_id":"device-one","orgid":"tenant","name":"Claude","identifier":"com.anthropic.claudefordesktop","version":"1.0","last_updated":"2026-10-01T00:00:00Z"}],"metadata":{"total":1}}))
            }));
        let (origin, task) = serve(router).await;
        let mut devices = devices();
        addigy(
            &origin,
            "fixture",
            "tenant",
            &reqwest::Client::new(),
            &mut devices,
        )
        .await;
        let inventory = devices[0].software.as_ref().unwrap();
        assert_eq!(inventory.status, SoftwareCollectionStatus::Complete);
        assert_eq!(inventory.examined, 3);
        assert_eq!(inventory.applications.len(), 2);
        assert!(
            inventory
                .applications
                .iter()
                .all(|a| a.reported_at.is_none())
        );
        assert!(
            !serde_json::to_string(&inventory)
                .unwrap()
                .contains("CANARY")
        );
        task.abort();
    }
    #[tokio::test]
    async fn addigy_denied_second_dataset_and_foreign_devices_never_publish_partial_sets() {
        for foreign in [false, true] {
            let router = Router::new()
                .route("/api/v2/oa/installed-apps/agent/query",post(move ||async move {
                    Json(json!({"items":[{"agentid":if foreign {"foreign"} else {"device-one"},"orgid":"tenant","name":"Cursor","version":"1.0"}],"metadata":{"total":1}}))
                }))
                .route("/api/v2/oa/installed-apps/mdm/query",post(||async {axum::http::StatusCode::FORBIDDEN}));
            let (origin, task) = serve(router).await;
            let mut devices = devices();
            addigy(
                &origin,
                "fixture",
                "tenant",
                &reqwest::Client::new(),
                &mut devices,
            )
            .await;
            let inventory = devices[0].software.as_ref().unwrap();
            assert_eq!(
                inventory.status,
                if foreign {
                    SoftwareCollectionStatus::Incomplete
                } else {
                    SoftwareCollectionStatus::AccessDenied
                }
            );
            assert!(inventory.applications.is_empty());
            task.abort();
        }
    }
    #[tokio::test]
    async fn iru_uses_reported_counts_and_apple_windows_android_shapes_without_paths() {
        let router=Router::new().route("/api/v1/devices/device-one/apps",get(|Query(q):Query<BTreeMap<String,String>>|async move {
            assert_eq!(q.get("limit").unwrap(),"300");
            let app=match q.get("offset").unwrap().as_str() {
                "0"=>json!({"app_id":"apple-1","app_name":"Cursor","bundle_id":"com.todesktop.230313mzl4w4u92","version":"1.0","path":"/private/PATH-CANARY","modification_date":"2026-10-01T00:00:00Z"}),
                "1"=>json!({"name":"Microsoft.Copilot","display_name":"Copilot","product_code":"","publisher_display_name":"Microsoft Corporation","version":"1.0","installed_path":"C:/PATH-CANARY"}),
                "2"=>json!({"display_name":"ChatGPT","package_name":"com.openai.chatgpt","version_name":"1.0","installer_package_name":"SECRET-CANARY"}),
                _=>panic!("unexpected extra page"),
            };
            ([("x-total-count","3")],Json(json!({"device_id":"device-one","apps":[app]})))
        }));
        let (origin, task) = serve(router).await;
        let mut devices = devices();
        iru(&origin, "fixture", &reqwest::Client::new(), &mut devices).await;
        let software = devices[0].software.as_ref().unwrap();
        assert_eq!(software.status, SoftwareCollectionStatus::Complete);
        assert_eq!(software.examined, 3);
        assert_eq!(software.applications.len(), 3);
        assert!(
            software
                .applications
                .iter()
                .all(|app| app.reported_at.is_none())
        );
        let retained = serde_json::to_string(&devices).unwrap();
        assert!(!retained.contains("CANARY"));
        task.abort();
    }
    #[tokio::test]
    async fn iru_repeated_page_or_missing_completeness_is_not_an_empty_success() {
        for count in [Some("2"), None] {
            let router=Router::new().route("/api/v1/devices/device-one/apps",get(move ||async move {
                let mut headers=axum::http::HeaderMap::new();
                if let Some(count)=count { headers.insert("x-total-count",count.parse().unwrap()); }
                (headers,Json(json!({"device_id":"device-one","apps":[{"app_id":"app-1","app_name":"Cursor"}]})))
            }));
            let (origin, task) = serve(router).await;
            let mut devices = devices();
            iru(&origin, "fixture", &reqwest::Client::new(), &mut devices).await;
            let software = devices[0].software.as_ref().unwrap();
            assert_eq!(software.status, SoftwareCollectionStatus::Incomplete);
            assert!(software.applications.is_empty());
            task.abort();
        }
    }
    #[tokio::test]
    async fn intune_requires_device_associations_and_discards_unrelated_software() {
        let router=Router::new()
            .route("/v1.0/deviceManagement/detectedApps",get(|Query(q):Query<BTreeMap<String,String>>|async move {
                assert_eq!(q.get("$select").unwrap(),"id,displayName,version,publisher,platform");
                Json(json!({"value":[{"id":"cursor-id","displayName":"Cursor","version":"1.0","publisher":"Anysphere","deviceCount":300},{"id":"ordinary","displayName":"Ordinary canary app","version":"1"}]}))
            }))
            .route("/v1.0/deviceManagement/detectedApps/cursor-id/managedDevices",get(||async {Json(json!({"value":[{"id":"device-one"}]}))}));
        let (origin, task) = serve(router).await;
        let mut devices = devices();
        intune(&origin, "fixture", &reqwest::Client::new(), &mut devices).await;
        let software = devices[0].software.as_ref().unwrap();
        assert_eq!(software.status, SoftwareCollectionStatus::Complete);
        assert_eq!(software.applications.len(), 1);
        assert!(software.applications[0].reported_at.is_none());
        assert!(
            !serde_json::to_string(&devices)
                .unwrap()
                .contains("Ordinary canary")
        );
        task.abort();
    }
    #[tokio::test]
    async fn denial_and_bad_pagination_never_publish_partial_membership() {
        for denied in [true, false] {
            let router=Router::new().route("/v1.0/deviceManagement/detectedApps",get(move ||async move {
                if denied { (axum::http::StatusCode::FORBIDDEN,Json(json!({}))) }
                else { (axum::http::StatusCode::OK,Json(json!({"value":[{"id":"cursor-id","displayName":"Cursor"}],"@odata.nextLink":"https://attacker.example/steal"}))) }
            }));
            let (origin, task) = serve(router).await;
            let mut devices = devices();
            intune(&origin, "fixture", &reqwest::Client::new(), &mut devices).await;
            let software = devices[0].software.as_ref().unwrap();
            assert_eq!(
                software.status,
                if denied {
                    SoftwareCollectionStatus::AccessDenied
                } else {
                    SoftwareCollectionStatus::Incomplete
                }
            );
            assert!(software.applications.is_empty());
            task.abort();
        }
    }
}
