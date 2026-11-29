use std::collections::{HashMap, HashSet};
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

const DEFAULT_BASE_URL: &str = "https://www.premiumize.me/api";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub struct PremiumizeProvider {
    http: HttpClient,
    api_key: String,
    base_url: String,
    hosts_cache: HostsCache,
}

impl PremiumizeProvider {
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

    pub async fn check_account(&self) -> CoreResult<()> {
        let endpoint = format!("{}/account/info", self.base_url);
        let parsed = Url::parse(&endpoint)?;
        let resp = self
            .send_get_with_auth_fallback(parsed, Duration::from_secs(15))
            .await?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "Premiumize /account/info returned HTTP {status}"
            )));
        }

        let body: PmAccountInfoResponse = resp.json().await?;
        if body.status != "success" {
            let msg = body
                .message
                .map(|m| redact_api_key(&m, &self.api_key))
                .unwrap_or_else(|| "Premiumize account check failed".to_string());
            return Err(CoreError::Protocol(msg));
        }

        Ok(())
    }

    async fn send_get_with_auth_fallback(
        &self,
        url: Url,
        timeout: Duration,
    ) -> CoreResult<crate::http::HttpResponse> {
        let resp = self
            .http
            .get(url.clone())
            .without_cookies()
            .bearer_auth(&self.api_key)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| {
                CoreError::Protocol(format!(
                    "Premiumize request failed: {}",
                    redact_api_key(&e.to_string(), &self.api_key)
                ))
            })?;

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED
            || resp.status() == reqwest::StatusCode::FORBIDDEN
        {
            let mut fallback_url = url;
            fallback_url
                .query_pairs_mut()
                .append_pair("apikey", &self.api_key);
            return self
                .http
                .get(fallback_url)
                .without_cookies()
                .timeout(timeout)
                .send()
                .await
                .map_err(|e| {
                    CoreError::Protocol(format!(
                        "Premiumize request failed: {}",
                        redact_api_key(&e.to_string(), &self.api_key)
                    ))
                });
        }

        Ok(resp)
    }

    async fn send_directdl(
        &self,
        url: &str,
        use_query_fallback: bool,
    ) -> CoreResult<UnrestrictedLink> {
        let endpoint = format!("{}/transfer/directdl", self.base_url);
        let mut parsed = Url::parse(&endpoint)?;
        let req = if use_query_fallback {
            parsed
                .query_pairs_mut()
                .append_pair("apikey", &self.api_key);
            self.http
                .post(parsed)
                .without_cookies()
                .form_pairs(&[("src", url), ("apikey", &self.api_key)])
                .timeout(Duration::from_secs(20))
        } else {
            self.http
                .post(parsed)
                .without_cookies()
                .bearer_auth(&self.api_key)
                .form_pairs(&[("src", url)])
                .timeout(Duration::from_secs(20))
        };

        let resp = req.send().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Premiumize /transfer/directdl failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        let status = resp.status();
        if (status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN)
            && !use_query_fallback
        {
            return Box::pin(self.send_directdl(url, true)).await;
        }

        let body_text = resp.text().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Premiumize response read failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        if !status.is_success() {
            if let Ok(err_resp) = serde_json::from_str::<PmDirectDlResponse>(&body_text) {
                if let Some(msg) = err_resp.message {
                    return Err(CoreError::Protocol(format!(
                        "Premiumize error: {}",
                        redact_api_key(&msg, &self.api_key)
                    )));
                }
            }
            return Err(CoreError::Protocol(format!("Premiumize HTTP {status}")));
        }

        let parsed_resp: PmDirectDlResponse = serde_json::from_str(&body_text).map_err(|e| {
            CoreError::Protocol(format!(
                "Premiumize invalid JSON: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        if parsed_resp.status != "success" {
            let msg = parsed_resp
                .message
                .as_deref()
                .unwrap_or("Premiumize directdl failed");
            if !use_query_fallback && msg.to_ascii_lowercase().contains("auth") {
                return Box::pin(self.send_directdl(url, true)).await;
            }
            return Err(CoreError::Protocol(format!(
                "Premiumize error: {}",
                redact_api_key(msg, &self.api_key)
            )));
        }

        extract_directdl_link(parsed_resp)
    }
}

fn extract_directdl_link(parsed: PmDirectDlResponse) -> CoreResult<UnrestrictedLink> {
    let first_item = parsed.content.into_iter().find(|item| {
        item.link
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    });

    let direct_url = parsed
        .location
        .filter(|s| !s.trim().is_empty())
        .or_else(|| first_item.as_ref().and_then(|c| c.link.clone()))
        .ok_or_else(|| {
            CoreError::Protocol("Premiumize returned empty download location".to_string())
        })?;

    let filename = parsed
        .filename
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            first_item.as_ref().and_then(|c| {
                c.path
                    .as_deref()
                    .and_then(|p| p.rsplit(['/', '\\']).next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
        });

    let total_bytes = parsed
        .filesize
        .filter(|&n| n > 0)
        .or_else(|| first_item.as_ref().and_then(|c| c.size).filter(|&n| n > 0));

    Ok(UnrestrictedLink {
        direct_url,
        filename,
        total_bytes,
        provider: "Premiumize",
    })
}

#[derive(Debug, Deserialize)]
struct PmAccountInfoResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct PmServicesListResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    directdl: Vec<String>,
    #[serde(default)]
    cache: Vec<String>,
    #[serde(default)]
    aliases: HashMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize, Default)]
struct PmContentItem {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    link: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct PmDirectDlResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    filesize: Option<u64>,
    #[serde(default)]
    content: Vec<PmContentItem>,
}

#[async_trait]
impl DebridProvider for PremiumizeProvider {
    fn name(&self) -> &'static str {
        "Premiumize"
    }

    async fn refresh_hosts(&self) -> CoreResult<()> {
        if let Ok(guard) = self.hosts_cache.read() {
            if let Some((fetched_at, _)) = guard.as_ref() {
                if fetched_at.elapsed() < HOSTS_CACHE_TTL {
                    return Ok(());
                }
            }
        }

        let endpoint = format!("{}/services/list", self.base_url);
        let parsed = Url::parse(&endpoint)?;
        let resp = self
            .send_get_with_auth_fallback(parsed, Duration::from_secs(15))
            .await?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "Premiumize /services/list returned HTTP {status}"
            )));
        }

        let services: PmServicesListResponse = resp.json().await?;
        if !services.status.is_empty() && services.status != "success" {
            let msg = services
                .message
                .map(|m| redact_api_key(&m, &self.api_key))
                .unwrap_or_else(|| "Premiumize /services/list failed".to_string());
            return Err(CoreError::Protocol(msg));
        }

        let mut set = HashSet::new();
        let primary_hosts = if !services.directdl.is_empty() {
            services.directdl
        } else {
            services.cache
        };
        for host in &primary_hosts {
            if let Some(aliases) = services.aliases.get(host) {
                insert_normalized_domains(&mut set, aliases.clone());
            }
        }
        insert_normalized_domains(&mut set, primary_hosts);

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
        self.send_directdl(url, false).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookies::CookieJar;
    use axum::extract::Query;
    use axum::http::{header, HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Form, Json, Router};
    use tokio::net::TcpListener;

    #[test]
    fn parses_premiumize_directdl_location_and_content_fallback() {
        let loc_json = r#"{
            "status": "success",
            "location": "https://cdn.pm.example/file.rar",
            "filename": "Game.Part01.rar",
            "filesize": 2048
        }"#;
        let parsed: PmDirectDlResponse = serde_json::from_str(loc_json).unwrap();
        let link = extract_directdl_link(parsed).unwrap();
        assert_eq!(link.direct_url, "https://cdn.pm.example/file.rar");
        assert_eq!(link.filename.as_deref(), Some("Game.Part01.rar"));
        assert_eq!(link.total_bytes, Some(2048));
        assert_eq!(link.provider, "Premiumize");

        let content_json = r#"{
            "status": "success",
            "content": [{
                "path": "folder/Archive_01.zip",
                "size": 4096,
                "link": "https://cdn.pm.example/Archive_01.zip"
            }]
        }"#;
        let parsed2: PmDirectDlResponse = serde_json::from_str(content_json).unwrap();
        let link2 = extract_directdl_link(parsed2).unwrap();
        assert_eq!(link2.direct_url, "https://cdn.pm.example/Archive_01.zip");
        assert_eq!(link2.filename.as_deref(), Some("Archive_01.zip"));
        assert_eq!(link2.total_bytes, Some(4096));
    }

    #[tokio::test]
    async fn premiumize_provider_handles_success_error_and_auth_redaction() {
        let app = Router::new()
            .route(
                "/account/info",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok());
                    if auth == Some("Bearer pm_secret_key") {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({ "status": "success", "customer_id": 42 })),
                        )
                    } else {
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({ "status": "error", "message": "bad auth" })),
                        )
                    }
                }),
            )
            .route(
                "/services/list",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok()),
                        Some("Bearer pm_secret_key")
                    );
                    Json(serde_json::json!({
                        "status": "success",
                        "directdl": ["rapidgator.net", "1fichier.com"],
                        "aliases": {
                            "rapidgator.net": ["rg.to"]
                        }
                    }))
                }),
            )
            .route(
                "/transfer/directdl",
                post(
                    |headers: HeaderMap,
                     Query(q): Query<HashMap<String, String>>,
                     Form(params): Form<Vec<(String, String)>>| async move {
                        let bearer_ok = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            == Some("Bearer pm_secret_key");
                        let query_ok = q.get("apikey").map(String::as_str) == Some("pm_secret_key");
                        assert!(bearer_ok || query_ok);
                        let src = params
                            .iter()
                            .find(|(k, _)| k == "src")
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        if src.contains("fail") {
                            return (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "status": "error",
                                    "message": "file not found for pm_secret_key"
                                })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "status": "success",
                                "location": "https://cdn.pm.example/unrestricted.bin",
                                "filename": "unrestricted.bin",
                                "filesize": 1024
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
        let pm = PremiumizeProvider::with_base_url(http, "pm_secret_key", format!("http://{addr}"));

        pm.check_account().await.unwrap();
        pm.refresh_hosts().await.unwrap();
        assert!(pm.supports_host("rapidgator.net"));
        assert!(pm.supports_host("rg.to"));
        assert!(pm.supports_host("1fichier.com"));
        assert!(!pm.supports_host("example.org"));

        let ok = pm.unrestrict("https://rg.to/file/123").await.unwrap();
        assert_eq!(ok.direct_url, "https://cdn.pm.example/unrestricted.bin");
        assert_eq!(ok.filename.as_deref(), Some("unrestricted.bin"));
        assert_eq!(ok.total_bytes, Some(1024));

        let err = pm
            .unrestrict("https://rg.to/file/fail")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("file not found"));
        assert!(!err.contains("pm_secret_key"));
    }
}
