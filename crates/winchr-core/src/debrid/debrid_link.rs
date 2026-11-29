use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;
use url::Url;

use crate::debrid::{
    host_matches, insert_normalized_domains, redact_api_key, DebridProvider, UnrestrictedLink,
};
use crate::error::{CoreError, CoreResult};
use crate::http::HttpClient;

const DEFAULT_BASE_URL: &str = "https://debrid-link.com/api/v2";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub struct DebridLinkProvider {
    http: HttpClient,
    api_key: String,
    base_url: String,
    hosts_cache: HostsCache,
}

impl DebridLinkProvider {
    pub fn new(http: HttpClient, api_key: impl Into<String>) -> Self {
        Self::with_base_url(http, api_key, DEFAULT_BASE_URL)
    }

    pub fn with_base_url(
        http: HttpClient,
        api_key: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Self {
        Self {
            http,
            api_key: api_key.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            hosts_cache: Arc::new(RwLock::new(None)),
        }
    }
}

fn default_none<T>() -> Option<T> {
    None
}

#[derive(Debug, Deserialize)]
struct DlEnvelope<T> {
    #[serde(default)]
    success: bool,
    #[serde(default = "default_none")]
    value: Option<T>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DlHostEntry {
    Domain(String),
    Obj {
        #[serde(default)]
        domains: Vec<String>,
        #[serde(default)]
        is_down: Option<bool>,
        #[serde(default)]
        enabled: Option<bool>,
    },
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct DlDownloadItem {
    #[serde(default)]
    download_url: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DlAddValue {
    Single(DlDownloadItem),
    List(Vec<DlDownloadItem>),
}

fn extract_add_link(env: DlEnvelope<DlAddValue>, api_key: &str) -> CoreResult<UnrestrictedLink> {
    if !env.success {
        let msg = env
            .error
            .map(|e| redact_api_key(&e, api_key))
            .unwrap_or_else(|| "Debrid-Link downloader/add failed".to_string());
        return Err(CoreError::Protocol(format!("Debrid-Link error: {msg}")));
    }

    let item = match env.value {
        Some(DlAddValue::Single(item)) => item,
        Some(DlAddValue::List(mut items)) => items.drain(..).next().unwrap_or_default(),
        None => {
            return Err(CoreError::Protocol(
                "Debrid-Link returned empty value".to_string(),
            ));
        }
    };

    let direct_url = item
        .download_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::Protocol("Debrid-Link returned empty downloadUrl".to_string()))?;

    Ok(UnrestrictedLink {
        direct_url,
        filename: item.name.filter(|s| !s.trim().is_empty()),
        total_bytes: item.size.filter(|&n| n > 0),
        provider: "Debrid-Link",
    })
}

#[async_trait]
impl DebridProvider for DebridLinkProvider {
    fn name(&self) -> &'static str {
        "Debrid-Link"
    }

    async fn refresh_hosts(&self) -> CoreResult<()> {
        if let Ok(guard) = self.hosts_cache.read() {
            if let Some((fetched_at, _)) = guard.as_ref() {
                if fetched_at.elapsed() < HOSTS_CACHE_TTL {
                    return Ok(());
                }
            }
        }

        let endpoint = format!("{}/downloader/hosts", self.base_url);
        let parsed_url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .get(parsed_url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| {
                CoreError::Protocol(format!(
                    "Debrid-Link /downloader/hosts failed: {}",
                    redact_api_key(&e.to_string(), &self.api_key)
                ))
            })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "Debrid-Link /downloader/hosts returned HTTP {status}"
            )));
        }

        let env: DlEnvelope<Vec<DlHostEntry>> = resp.json().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Debrid-Link /downloader/hosts parse failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        if !env.success {
            let msg = env
                .error
                .map(|e| redact_api_key(&e, &self.api_key))
                .unwrap_or_else(|| "Debrid-Link /downloader/hosts failed".to_string());
            return Err(CoreError::Protocol(format!("Debrid-Link error: {msg}")));
        }

        let mut set = HashSet::new();
        for entry in env.value.unwrap_or_default() {
            match entry {
                DlHostEntry::Domain(domain) => insert_normalized_domains(&mut set, [domain]),
                DlHostEntry::Obj {
                    domains,
                    is_down,
                    enabled,
                } => {
                    if is_down == Some(true) || enabled == Some(false) {
                        continue;
                    }
                    insert_normalized_domains(&mut set, domains);
                }
            }
        }

        if let Ok(mut guard) = self.hosts_cache.write() {
            *guard = Some((Instant::now(), set));
        }

        Ok(())
    }

    fn supports_host(&self, host: &str) -> bool {
        let Ok(guard) = self.hosts_cache.read() else {
            return false;
        };
        let Some((_, domains)) = guard.as_ref() else {
            return false;
        };
        host_matches(host, domains)
    }

    async fn unrestrict(&self, url: &str) -> CoreResult<UnrestrictedLink> {
        let endpoint = format!("{}/downloader/add", self.base_url);
        let parsed_url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .post(parsed_url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .form_pairs(&[("url", url)])
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| {
                CoreError::Protocol(format!(
                    "Debrid-Link /downloader/add failed: {}",
                    redact_api_key(&e.to_string(), &self.api_key)
                ))
            })?;

        let status = resp.status();
        let body_text = resp.text().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Debrid-Link response read failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        if !status.is_success() {
            if let Ok(env) = serde_json::from_str::<DlEnvelope<serde_json::Value>>(&body_text) {
                if let Some(err) = env.error.filter(|s| !s.trim().is_empty()) {
                    return Err(CoreError::Protocol(format!(
                        "Debrid-Link error: {}",
                        redact_api_key(&err, &self.api_key)
                    )));
                }
            }
            return Err(CoreError::Protocol(format!("Debrid-Link HTTP {status}")));
        }

        let parsed: DlEnvelope<DlAddValue> = serde_json::from_str(&body_text).map_err(|e| {
            CoreError::Protocol(format!(
                "Debrid-Link invalid JSON: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        extract_add_link(parsed, &self.api_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookies::CookieJar;
    use axum::http::{header, HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Form, Json, Router};
    use tokio::net::TcpListener;

    #[test]
    fn parses_debrid_link_success_and_error_payloads() {
        let ok_json = r#"{
            "success": true,
            "value": {
                "id": "dl-1",
                "name": "Movie.mkv",
                "downloadUrl": "https://cdn.debrid-link.example/Movie.mkv",
                "size": 12345
            }
        }"#;
        let parsed: DlEnvelope<DlAddValue> = serde_json::from_str(ok_json).unwrap();
        let link = extract_add_link(parsed, "dl_key").unwrap();
        assert_eq!(link.direct_url, "https://cdn.debrid-link.example/Movie.mkv");
        assert_eq!(link.filename.as_deref(), Some("Movie.mkv"));
        assert_eq!(link.total_bytes, Some(12345));
        assert_eq!(link.provider, "Debrid-Link");

        let err_json = r#"{ "success": false, "error": "badToken dl_key" }"#;
        let err_parsed: DlEnvelope<DlAddValue> = serde_json::from_str(err_json).unwrap();
        let err = extract_add_link(err_parsed, "dl_key")
            .unwrap_err()
            .to_string();
        assert!(err.contains("badToken"));
        assert!(!err.contains("dl_key"));
    }

    #[tokio::test]
    async fn debrid_link_provider_unrestricts_and_checks_hosts() {
        let app = Router::new()
            .route(
                "/downloader/hosts",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok()),
                        Some("Bearer dl_secret_token")
                    );
                    Json(serde_json::json!({
                        "success": true,
                        "value": [
                            { "name": "1fichier", "domains": ["1fichier.com"], "is_down": false },
                            { "name": "downhost", "domains": ["down.example"], "is_down": true }
                        ]
                    }))
                }),
            )
            .route(
                "/downloader/add",
                post(
                    |headers: HeaderMap, Form(params): Form<Vec<(String, String)>>| async move {
                        assert_eq!(
                            headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok()),
                            Some("Bearer dl_secret_token")
                        );
                        let target = params
                            .iter()
                            .find(|(k, _)| k == "url")
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        if target.contains("bad") {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({
                                    "success": false,
                                    "error": "maxLinkHost"
                                })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "success": true,
                                "value": {
                                    "name": "Game_Part01.rar",
                                    "downloadUrl": "https://cdn.dl.example/Game_Part01.rar",
                                    "size": 4096
                                }
                            })),
                        )
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let http =
            HttpClient::with_standard(reqwest::Client::new(), Arc::new(CookieJar::default()))
                .unwrap();
        let dl =
            DebridLinkProvider::with_base_url(http, "dl_secret_token", format!("http://{addr}"));

        dl.refresh_hosts().await.unwrap();
        assert!(dl.supports_host("1fichier.com"));
        assert!(!dl.supports_host("down.example"));

        let ok = dl.unrestrict("https://1fichier.com/?ok").await.unwrap();
        assert_eq!(ok.direct_url, "https://cdn.dl.example/Game_Part01.rar");
        assert_eq!(ok.filename.as_deref(), Some("Game_Part01.rar"));
        assert_eq!(ok.total_bytes, Some(4096));

        let err = dl
            .unrestrict("https://1fichier.com/?bad")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("maxLinkHost"));
        assert!(!err.contains("dl_secret_token"));
    }
}
