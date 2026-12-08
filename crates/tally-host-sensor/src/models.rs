//! Local model servers on loopback, and model folders. Probes go only to 127.0.0.1 and read
//! only the model list; nothing is sent off the computer and no prompt is ever sent.
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::Value;
use tally_core::{
    LOCAL_HOST_MAX_MODELS_PER_SERVER, LocalHostCollector, LocalHostCollectorKind,
    LocalHostModelProbe, LocalHostModelServerSignature, LocalHostRecord, ModelStore,
    SnapshotCollectionStatus,
};

const PROBE_TIMEOUT: Duration = Duration::from_millis(800);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_ARTIFACTS: usize = 512;

pub(crate) async fn servers(
    signatures: &[LocalHostModelServerSignature],
) -> (Vec<LocalHostRecord>, LocalHostCollector) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build();
    let mut records = Vec::new();
    if let Ok(client) = client {
        for signature in signatures {
            if records.iter().any(|r| port_of(r) == Some(signature.port)) {
                continue;
            }
            if let Some(models) = probe(&client, signature).await {
                let mut loaded_models = loaded(&client, signature).await;
                loaded_models.retain(|model| models.contains(model));
                records.push(LocalHostRecord::ModelServer {
                    fingerprint_id: signature.fingerprint_id.clone(),
                    port: signature.port,
                    models,
                    loaded_models,
                });
            }
        }
    }
    let collector = LocalHostCollector {
        kind: LocalHostCollectorKind::ModelServers,
        scope: None,
        status: SnapshotCollectionStatus::Complete,
        examined: u32::try_from(signatures.len()).unwrap_or(u32::MAX),
    };
    (records, collector)
}

fn port_of(record: &LocalHostRecord) -> Option<u16> {
    match record {
        LocalHostRecord::ModelServer { port, .. } => Some(*port),
        _ => None,
    }
}

async fn probe(
    client: &reqwest::Client,
    signature: &LocalHostModelServerSignature,
) -> Option<Vec<String>> {
    let path = match signature.probe {
        LocalHostModelProbe::OllamaTags => "/api/tags",
        LocalHostModelProbe::OpenaiModels => "/v1/models",
    };
    models(signature.probe, &get(client, signature.port, path).await?)
}

/// Models the server reports loaded in memory. Only Ollama says (`GET /api/ps`); an
/// OpenAI-compatible list does not distinguish loaded from available, so nothing is claimed.
async fn loaded(
    client: &reqwest::Client,
    signature: &LocalHostModelServerSignature,
) -> Vec<String> {
    match signature.probe {
        LocalHostModelProbe::OllamaTags => get(client, signature.port, "/api/ps")
            .await
            .and_then(|value| models(LocalHostModelProbe::OllamaTags, &value))
            .unwrap_or_default(),
        LocalHostModelProbe::OpenaiModels => Vec::new(),
    }
}

async fn get(client: &reqwest::Client, port: u16, path: &str) -> Option<Value> {
    let response = client
        .get(format!("http://127.0.0.1:{port}{path}"))
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let body = response.bytes().await.ok()?;
    if body.len() > MAX_RESPONSE_BYTES {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

/// The response must have the server's documented shape, so an unrelated service on the same
/// port is not reported.
fn models(probe: LocalHostModelProbe, value: &Value) -> Option<Vec<String>> {
    let (list, field) = match probe {
        LocalHostModelProbe::OllamaTags => (value.get("models")?.as_array()?, "name"),
        LocalHostModelProbe::OpenaiModels => {
            if value.get("object")?.as_str()? != "list" {
                return None;
            }
            (value.get("data")?.as_array()?, "id")
        }
    };
    let mut names = list
        .iter()
        .filter_map(|model| model.get(field)?.as_str().map(str::to_owned))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(LOCAL_HOST_MAX_MODELS_PER_SERVER)
        .collect::<Vec<_>>();
    names.retain(|name| {
        crate::valid_record(&LocalHostRecord::ModelArtifact {
            store: ModelStore::Ollama,
            model: name.clone(),
        })
    });
    Some(names)
}

pub(crate) fn artifacts(home: &Path) -> (Vec<LocalHostRecord>, LocalHostCollector) {
    let mut found = BTreeSet::new();
    let ollama = std::env::var_os("OLLAMA_MODELS")
        .map_or_else(|| home.join(".ollama/models"), PathBuf::from)
        .join("manifests");
    for (registry, namespace, model, tag) in ollama_manifests(&ollama) {
        let name = match (registry.as_str(), namespace.as_str()) {
            ("registry.ollama.ai", "library") => format!("{model}:{tag}"),
            ("registry.ollama.ai", _) => format!("{namespace}/{model}:{tag}"),
            _ => format!("{registry}/{namespace}/{model}:{tag}"),
        };
        found.insert((ModelStore::Ollama, name));
    }
    let hub = std::env::var_os("HF_HUB_CACHE")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HF_HOME").map(|home| PathBuf::from(home).join("hub")))
        .unwrap_or_else(|| home.join(".cache/huggingface/hub"));
    for name in names(&hub) {
        if let Some(repo) = name.strip_prefix("models--") {
            found.insert((ModelStore::HuggingFace, repo.replacen("--", "/", 1)));
        }
    }
    let mut status = SnapshotCollectionStatus::Complete;
    for root in lm_studio_roots(home) {
        status = crate::blocked(&root).unwrap_or(status);
        for publisher in names(&root) {
            for model in names(&root.join(&publisher)) {
                found.insert((ModelStore::LmStudio, format!("{publisher}/{model}")));
            }
        }
    }
    // Single-file GGUF stores: the file name is the model.
    for (store, root) in gguf_roots(home) {
        for model in gguf_models(&root) {
            found.insert((store, model));
        }
    }
    let examined = u32::try_from(found.len()).unwrap_or(u32::MAX);
    let records = found
        .into_iter()
        .map(|(store, model)| LocalHostRecord::ModelArtifact { store, model })
        .filter(crate::valid_record)
        .take(MAX_ARTIFACTS)
        .collect();
    let collector = LocalHostCollector {
        kind: LocalHostCollectorKind::ModelArtifacts,
        scope: None,
        status,
        examined,
    };
    (records, collector)
}

/// LM Studio's model folders: the defaults, the home folder named by `~/.lmstudio-home-pointer`
/// and the folder chosen in its settings (`downloadsFolder`). Only that one setting is read.
fn lm_studio_roots(home: &Path) -> Vec<PathBuf> {
    let mut homes = vec![home.join(".lmstudio"), home.join(".cache/lm-studio")];
    if let Some(pointed) = small_text(&home.join(".lmstudio-home-pointer"))
        .map(|text| PathBuf::from(text.trim()))
        .filter(|path| path.is_absolute())
    {
        homes.push(pointed);
    }
    let mut roots = homes
        .iter()
        .map(|dir| dir.join("models"))
        .collect::<Vec<_>>();
    for dir in &homes {
        let chosen = small_text(&dir.join("settings.json"))
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|value| value.get("downloadsFolder")?.as_str().map(PathBuf::from))
            .filter(|path| path.is_absolute());
        roots.extend(chosen);
    }
    let mut seen = BTreeSet::new();
    roots.retain(|root| seen.insert(root.clone()));
    roots
}

/// A small text file's contents; larger files are not settings and are not read.
fn small_text(path: &Path) -> Option<String> {
    (fs::metadata(path).ok()?.len() <= 1024 * 1024)
        .then(|| fs::read_to_string(path).ok())
        .flatten()
}

/// Where `llama.cpp` (`-hf` downloads) and `GPT4All` keep downloaded `.gguf` files on each OS.
fn gguf_roots(home: &Path) -> Vec<(ModelStore, PathBuf)> {
    vec![
        (ModelStore::LlamaCpp, home.join(".cache/llama.cpp")),
        (ModelStore::LlamaCpp, home.join("Library/Caches/llama.cpp")),
        (ModelStore::LlamaCpp, home.join("AppData/Local/llama.cpp")),
        (ModelStore::Gpt4all, home.join(".cache/gpt4all")),
        (
            ModelStore::Gpt4all,
            home.join(".local/share/nomic.ai/GPT4All"),
        ),
        (
            ModelStore::Gpt4all,
            home.join("Library/Application Support/nomic.ai/GPT4All"),
        ),
        (
            ModelStore::Gpt4all,
            home.join("AppData/Local/nomic.ai/GPT4All"),
        ),
    ]
}

/// `.gguf` file names directly inside `dir`, without the extension. Contents are never read.
fn gguf_models(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.path().is_file())
                .filter_map(|entry| {
                    let name = entry.file_name().into_string().ok()?;
                    let stem = name
                        .strip_suffix(".gguf")
                        .or_else(|| name.strip_suffix(".GGUF"))?;
                    (!stem.starts_with('.')).then(|| stem.to_owned())
                })
                .collect()
        })
        .unwrap_or_default()
}

fn names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.path().is_dir())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| !name.starts_with('.'))
                .collect()
        })
        .unwrap_or_default()
}

/// `manifests/<registry>/<namespace>/<model>/<tag>` files; manifest contents are not read.
fn ollama_manifests(root: &Path) -> Vec<(String, String, String, String)> {
    let mut found = Vec::new();
    for registry in names(root) {
        for namespace in names(&root.join(&registry)) {
            for model in names(&root.join(&registry).join(&namespace)) {
                let dir = root.join(&registry).join(&namespace).join(&model);
                if let Ok(tags) = fs::read_dir(&dir) {
                    for tag in tags.flatten() {
                        if let Ok(tag) = tag.file_name().into_string() {
                            found.push((registry.clone(), namespace.clone(), model.clone(), tag));
                        }
                    }
                }
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn model_lists_require_the_documented_response_shape() {
        assert_eq!(
            models(
                LocalHostModelProbe::OllamaTags,
                &json!({"models":[{"name":"llama3.1:8b"},{"name":"llama3.1:8b"},{"name":"https://x/?y"}]})
            ),
            Some(vec!["llama3.1:8b".into()])
        );
        assert_eq!(
            models(
                LocalHostModelProbe::OpenaiModels,
                &json!({"object":"list","data":[{"id":"qwen2.5-coder-7b"}]})
            ),
            Some(vec!["qwen2.5-coder-7b".into()])
        );
        assert_eq!(
            models(
                LocalHostModelProbe::OpenaiModels,
                &json!({"data":[{"id":"x"}]})
            ),
            None
        );
        assert_eq!(
            models(LocalHostModelProbe::OllamaTags, &json!({"status":"ok"})),
            None
        );
    }

    #[test]
    fn model_folders_name_models_without_reading_them() {
        let home = tempfile::tempdir().unwrap();
        let manifests = home
            .path()
            .join(".ollama/models/manifests/registry.ollama.ai");
        fs::create_dir_all(manifests.join("library/llama3.1")).unwrap();
        fs::write(manifests.join("library/llama3.1/8b"), "{}").unwrap();
        fs::create_dir_all(manifests.join("jdoe/coder")).unwrap();
        fs::write(manifests.join("jdoe/coder/latest"), "{}").unwrap();
        fs::create_dir_all(
            home.path()
                .join(".cache/huggingface/hub/models--meta-llama--Llama-3.2-1B"),
        )
        .unwrap();
        fs::create_dir_all(home.path().join(".cache/huggingface/hub/datasets--x--y")).unwrap();
        fs::create_dir_all(
            home.path()
                .join(".lmstudio/models/lmstudio-community/Qwen2.5-7B-GGUF"),
        )
        .unwrap();
        let (records, _) = artifacts(home.path());
        let names = records
            .iter()
            .map(|record| match record {
                LocalHostRecord::ModelArtifact { model, .. } => model.as_str(),
                _ => "",
            })
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "jdoe/coder:latest",
                "llama3.1:8b",
                "meta-llama/Llama-3.2-1B",
                "lmstudio-community/Qwen2.5-7B-GGUF"
            ]
        );
    }

    #[test]
    fn lm_studio_models_are_found_where_lm_studio_says_they_are() {
        let home = tempfile::tempdir().unwrap();
        let moved_home = home.path().join("lmstudio-elsewhere");
        let chosen = home.path().join("big-disk/models");
        fs::create_dir_all(moved_home.join("models/qwen/Qwen3-8B-GGUF")).unwrap();
        fs::create_dir_all(chosen.join("lmstudio-community/gemma-3-4b-it-GGUF")).unwrap();
        fs::write(
            home.path().join(".lmstudio-home-pointer"),
            format!("{}\n", moved_home.display()),
        )
        .unwrap();
        fs::write(
            moved_home.join("settings.json"),
            json!({"downloadsFolder": chosen, "apiKey": "never-read"}).to_string(),
        )
        .unwrap();
        let (records, collector) = artifacts(home.path());
        let models = records
            .iter()
            .filter_map(|record| match record {
                LocalHostRecord::ModelArtifact {
                    store: ModelStore::LmStudio,
                    model,
                } => Some(model.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            models,
            [
                "lmstudio-community/gemma-3-4b-it-GGUF",
                "qwen/Qwen3-8B-GGUF"
            ]
        );
        assert_eq!(collector.status, SnapshotCollectionStatus::Complete);
    }

    #[tokio::test]
    async fn a_closed_port_reports_nothing() {
        let signatures = vec![LocalHostModelServerSignature {
            fingerprint_id: "fingerprint.ollama.version_v1".into(),
            name: "Ollama".into(),
            port: 9,
            probe: LocalHostModelProbe::OllamaTags,
        }];
        let (records, collector) = servers(&signatures).await;
        assert_eq!(records, [] as [LocalHostRecord; 0]);
        assert_eq!(collector.examined, 1);
    }

    #[test]
    fn gguf_files_are_named_by_store_without_being_read() {
        let home = tempfile::tempdir().unwrap();
        let llama = home.path().join(".cache/llama.cpp");
        fs::create_dir_all(&llama).unwrap();
        fs::write(
            llama.join("ggml-org_gemma-3-1b-it-GGUF_gemma-3-1b-it-Q4_K_M.gguf"),
            "x",
        )
        .unwrap();
        fs::write(llama.join("notes.txt"), "x").unwrap();
        let gpt4all = home.path().join(".local/share/nomic.ai/GPT4All");
        fs::create_dir_all(&gpt4all).unwrap();
        fs::write(gpt4all.join("Llama-3.2-3B-Instruct-Q4_0.gguf"), "x").unwrap();
        fs::write(gpt4all.join(".hidden.gguf"), "x").unwrap();
        let (records, _) = artifacts(home.path());
        let found = records
            .iter()
            .filter_map(|record| match record {
                LocalHostRecord::ModelArtifact { store, model } => Some((*store, model.as_str())),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(found.contains(&(
            ModelStore::LlamaCpp,
            "ggml-org_gemma-3-1b-it-GGUF_gemma-3-1b-it-Q4_K_M"
        )));
        assert!(found.contains(&(ModelStore::Gpt4all, "Llama-3.2-3B-Instruct-Q4_0")));
        assert_eq!(
            found.len(),
            2,
            "text files and hidden files are not models: {found:?}"
        );
    }
}
