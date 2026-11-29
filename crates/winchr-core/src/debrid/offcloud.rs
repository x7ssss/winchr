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

const DEFAULT_BASE_URL: &str = "https://offcloud.com/api";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub struct OffcloudProvider {
    http: HttpClient,
    api_key: String,
    base_url: String,
    hosts_cache: HostsCache,
}

impl OffcloudProvider {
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

    pub fn with_supported_hosts(self, hosts: impl IntoIterator<Item = String>) -> Self {
        let mut set = HashSet::new();
        insert_normalized_domains(&mut set, hosts);
        if let Ok(mut guard) = self.hosts_cache.write() {
            *guard = Some((Instant::now(), set));
        }
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OffcloudSitesPayload {
    List(Vec<String>),
    Obj {
        #[serde(default)]
        sites: Vec<String>,
        #[serde(default)]
        domains: Vec<String>,
        #[serde(default)]
        hosts: Vec<String>,
        #[serde(default)]
        error: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum NotAvailableFlag {
    Bool(bool),
    Text(String),
}

impl NotAvailableFlag {
    fn is_true(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Text(s) => {
                let low = s.trim().to_ascii_lowercase();
                !low.is_empty() && low != "false" && low != "0"
            }
        }
    }
}

#[derive(Debug, Deserialize, Default)]
struct OffcloudInstantResponse {
    #[serde(default)]
    url: Option<String>,
    #[serde(default, alias = "fileName", alias = "filename", alias = "file_name")]
    file_name: Option<String>,
    #[serde(default, alias = "fileSize", alias = "filesize", alias = "size")]
    file_size: Option<u64>,
    #[serde(default)]
    not_available: Option<NotAvailableFlag>,
    #[serde(default)]
    error: Option<String>,
}

fn parse_instant_response(
    parsed: OffcloudInstantResponse,
    api_key: &str,
) -> CoreResult<UnrestrictedLink> {
    if let Some(err) = parsed.error.filter(|s| !s.trim().is_empty()) {
        return Err(CoreError::Protocol(format!(
            "Offcloud error: {}",
            redact_api_key(&err, api_key)
        )));
    }
    if parsed
        .not_available
        .as_ref()
        .map(NotAvailableFlag::is_true)
        .unwrap_or(false)
    {
        return Err(CoreError::Protocol(
            "Offcloud: link is not_available for instant download".to_string(),
        ));
    }

    let direct_url = parsed
        .url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::Protocol("Offcloud returned empty download URL".to_string()))?;

    Ok(UnrestrictedLink {
        direct_url,
        filename: parsed.file_name.filter(|s| !s.trim().is_empty()),
        total_bytes: parsed.file_size.filter(|&n| n > 0),
        provider: "Offcloud",
    })
}

#[async_trait]
impl DebridProvider for OffcloudProvider {
    fn name(&self) -> &'static str {
        "Offcloud"
    }

    async fn refresh_hosts(&self) -> CoreResult<()> {
        if let Ok(guard) = self.hosts_cache.read() {
            if let Some((fetched_at, _)) = guard.as_ref() {
                if fetched_at.elapsed() < HOSTS_CACHE_TTL {
                    return Ok(());
                }
            }
        }

        let endpoint = format!("{}/sites", self.base_url);
        let parsed_url = Url::parse_with_params(&endpoint, &[("key", self.api_key.as_str())])
            .map_err(|e| {
                CoreError::Protocol(format!(
                    "Offcloud invalid endpoint: {}",
                    redact_api_key(&e.to_string(), &self.api_key)
                ))
            })?;

        let resp = self
            .http
            .get(parsed_url)
            .without_cookies()
            .without_proxy()
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| {
                CoreError::Protocol(format!(
                    "Offcloud /sites request failed: {}",
                    redact_api_key(&e.to_string(), &self.api_key)
                ))
            })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "Offcloud /sites returned HTTP {status}"
            )));
        }

        let payload: OffcloudSitesPayload = resp.json().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Offcloud /sites parse failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        let mut set = HashSet::new();
        match payload {
            OffcloudSitesPayload::List(list) => insert_normalized_domains(&mut set, list),
            OffcloudSitesPayload::Obj {
                sites,
                domains,
                hosts,
                error,
            } => {
                if let Some(err) = error.filter(|s| !s.trim().is_empty()) {
                    return Err(CoreError::Protocol(format!(
                        "Offcloud error: {}",
                        redact_api_key(&err, &self.api_key)
                    )));
                }
                insert_normalized_domains(&mut set, sites.into_iter().chain(domains).chain(hosts));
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
        let endpoint = format!("{}/instant", self.base_url);
        let parsed_url = Url::parse_with_params(&endpoint, &[("key", self.api_key.as_str())])
            .map_err(|e| {
                CoreError::Protocol(format!(
                    "Offcloud invalid endpoint: {}",
                    redact_api_key(&e.to_string(), &self.api_key)
                ))
            })?;

        let req = self
            .http
            .post(parsed_url)
            .without_cookies()
            .without_proxy()
            .json_body(&serde_json::json!({ "url": url }))?
            .timeout(Duration::from_secs(20));

        let resp = req.send().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Offcloud /instant request failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        let status = resp.status();
        let body_text = resp.text().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Offcloud response read failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        if !status.is_success() {
            if let Ok(parsed_err) = serde_json::from_str::<OffcloudInstantResponse>(&body_text) {
                if let Some(err) = parsed_err.error.filter(|s| !s.trim().is_empty()) {
                    return Err(CoreError::Protocol(format!(
                        "Offcloud error: {}",
                        redact_api_key(&err, &self.api_key)
                    )));
                }
            }
            return Err(CoreError::Protocol(format!("Offcloud HTTP {status}")));
        }

        let parsed: OffcloudInstantResponse = serde_json::from_str(&body_text).map_err(|e| {
            CoreError::Protocol(format!(
                "Offcloud invalid JSON: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        parse_instant_response(parsed, &self.api_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookies::CookieJar;
    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::Json;
    use axum::Router;
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    #[test]
    fn parses_offcloud_instant_success_not_available_and_error() {
        let ok_json = r#"{
            "url": "https://dl.offcloud.com/abc/Game.rar",
            "fileName": "Game.rar",
            "fileSize": 8192
        }"#;
        let ok_parsed: OffcloudInstantResponse = serde_json::from_str(ok_json).unwrap();
        let link = parse_instant_response(ok_parsed, "secret_oc").unwrap();
        assert_eq!(link.direct_url, "https://dl.offcloud.com/abc/Game.rar");
        assert_eq!(link.filename.as_deref(), Some("Game.rar"));
        assert_eq!(link.total_bytes, Some(8192));
        assert_eq!(link.provider, "Offcloud");

        let na_json = r#"{ "not_available": true }"#;
        let na_parsed: OffcloudInstantResponse = serde_json::from_str(na_json).unwrap();
        let na_err = parse_instant_response(na_parsed, "secret_oc")
            .unwrap_err()
            .to_string();
        assert!(na_err.contains("not_available"));

        let err_json = r#"{ "error": "invalid key secret_oc" }"#;
        let err_parsed: OffcloudInstantResponse = serde_json::from_str(err_json).unwrap();
        let err_msg = parse_instant_response(err_parsed, "secret_oc")
            .unwrap_err()
            .to_string();
        assert!(!err_msg.contains("secret_oc"));
        assert!(err_msg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn offcloud_provider_routes_through_http_client_and_never_leaks_key() {
        let app = Router::new()
            .route(
                "/sites",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    assert_eq!(q.get("key").map(String::as_str), Some("oc_super_secret"));
                    Json(serde_json::json!(["1fichier.com", "nitroflare.com"]))
                }),
            )
            .route(
                "/instant",
                post(
                    |Query(q): Query<HashMap<String, String>>,
                     Json(body): Json<serde_json::Value>| async move {
                        assert_eq!(q.get("key").map(String::as_str), Some("oc_super_secret"));
                        let target = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
                        if target.contains("missing") {
                            return (
                                StatusCode::OK,
                                Json(serde_json::json!({ "not_available": true })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "url": "https://cdn.offcloud.example/archive.7z",
                                "fileName": "archive.7z"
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
        let oc = OffcloudProvider::with_base_url(
            http.clone(),
            "oc_super_secret",
            format!("http://{addr}"),
        );

        oc.refresh_hosts().await.unwrap();
        assert!(oc.supports_host("1fichier.com"));
        assert!(oc.supports_host("nitroflare.com"));

        let ok = oc.unrestrict("https://1fichier.com/?xyz").await.unwrap();
        assert_eq!(ok.direct_url, "https://cdn.offcloud.example/archive.7z");
        assert_eq!(ok.filename.as_deref(), Some("archive.7z"));

        let na = oc
            .unrestrict("https://1fichier.com/?missing")
            .await
            .unwrap_err()
            .to_string();
        assert!(na.contains("not_available"));
        assert!(!na.contains("oc_super_secret"));

        // Verify transport error redacts ?key=oc_super_secret
        let dead = OffcloudProvider::with_base_url(http, "oc_super_secret", "http://127.0.0.1:1");
        let dead_err = dead
            .unrestrict("https://1fichier.com/?xyz")
            .await
            .unwrap_err()
            .to_string();
        assert!(!dead_err.contains("oc_super_secret"));
    }
}
