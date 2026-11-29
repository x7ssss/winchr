use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;
use url::Url;

use crate::cookies::CookieJar;
use crate::debrid::{
    extract_magnet_name, host_matches, redact_api_key, DebridProvider, DebridTorrentJob,
    DebridTorrentStatus, ResolvedTorrentFile, UnrestrictedLink,
};
use crate::error::{CoreError, CoreResult};
use crate::http::HttpClient;

const DEFAULT_BASE_URL: &str = "https://api.torbox.dev/v1/api";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub struct TorBoxProvider {
    http: HttpClient,
    api_key: String,
    base_url: String,
    hosts_cache: HostsCache,
}

impl TorBoxProvider {
    pub fn new(client: reqwest::Client, api_key: impl Into<String>) -> Self {
        Self::with_base_url(client, api_key, DEFAULT_BASE_URL)
    }

    pub fn with_base_url(
        client: reqwest::Client,
        api_key: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Self {
        let http = HttpClient::with_standard(client, Arc::new(CookieJar::default()))
            .expect("standard HttpClient initialization cannot fail");
        Self::with_http_and_base_url(http, api_key, base_url)
    }

    pub fn new_with_http(http: HttpClient, api_key: impl Into<String>) -> Self {
        Self::with_http_and_base_url(http, api_key, DEFAULT_BASE_URL)
    }

    pub fn with_http_and_base_url(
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

    fn redact_err(&self, context: &str, err: CoreError) -> CoreError {
        CoreError::Protocol(format!(
            "{context}: {}",
            redact_api_key(&err.to_string(), &self.api_key)
        ))
    }

    async fn request_torrent_dl(
        &self,
        torrent_id: &str,
        file_id: Option<u64>,
    ) -> CoreResult<String> {
        let endpoint = format!("{}/torrents/requestdl", self.base_url);
        let mut url = Url::parse(&endpoint)?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("token", &self.api_key);
            pairs.append_pair("torrent_id", torrent_id);
            match file_id {
                Some(fid) => {
                    pairs.append_pair("file_id", &fid.to_string());
                }
                None => {
                    pairs.append_pair("zip_link", "true");
                }
            }
        }

        let resp = self
            .http
            .get(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("TorBox /torrents/requestdl failed", e))?;

        let status = resp.status();
        let body_text = resp
            .text()
            .await
            .map_err(|e| self.redact_err("TorBox /torrents/requestdl read failed", e))?;
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "TorBox /torrents/requestdl returned HTTP {status}"
            )));
        }

        let env: TorBoxEnvelope<String> = serde_json::from_str(&body_text).map_err(|e| {
            CoreError::Protocol(format!(
                "TorBox invalid /torrents/requestdl JSON: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;
        if !env.success {
            let msg = env
                .detail
                .or(env.error)
                .unwrap_or_else(|| "TorBox /torrents/requestdl failed".to_string());
            return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
        }

        env.data
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| CoreError::Protocol("TorBox returned empty download link".to_string()))
    }
}

#[derive(Debug, Deserialize)]
struct TorBoxEnvelope<T> {
    success: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    data: Option<T>,
}

#[derive(Debug, Deserialize)]
struct TorBoxHoster {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    status: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct TorBoxCreateData {
    #[serde(alias = "webdownload_id", alias = "id")]
    webdl_id: u64,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TorBoxTorrentCreateData {
    #[serde(alias = "torrent_id", alias = "id")]
    torrent_id: u64,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct TorBoxTorrentItem {
    #[serde(default)]
    id: u64,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    download_state: Option<String>,
    #[serde(default)]
    download_finished: Option<bool>,
    #[serde(default)]
    cached: Option<bool>,
    #[serde(default)]
    download_present: Option<bool>,
    #[serde(default)]
    progress: Option<f32>,
    #[serde(default)]
    files: Vec<TorBoxTorrentFile>,
}

#[derive(Debug, Deserialize)]
struct TorBoxTorrentFile {
    id: u64,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    short_name: Option<String>,
    #[serde(default)]
    size: Option<u64>,
}

#[async_trait]
impl DebridProvider for TorBoxProvider {
    fn name(&self) -> &'static str {
        "TorBox"
    }

    async fn refresh_hosts(&self) -> CoreResult<()> {
        if let Ok(guard) = self.hosts_cache.read() {
            if let Some((fetched_at, _)) = guard.as_ref() {
                if fetched_at.elapsed() < HOSTS_CACHE_TTL {
                    return Ok(());
                }
            }
        }

        let endpoint = format!("{}/webdl/hosters", self.base_url);
        let url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .get(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| self.redact_err("TorBox /webdl/hosters failed", e))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "TorBox /webdl/hosters returned HTTP {status}"
            )));
        }

        let envelope: TorBoxEnvelope<Vec<TorBoxHoster>> = resp.json().await?;
        if !envelope.success {
            return Err(CoreError::Protocol(
                envelope
                    .detail
                    .or(envelope.error)
                    .unwrap_or_else(|| "TorBox hoster query failed".to_string()),
            ));
        }

        let mut set = HashSet::new();
        for hoster in envelope.data.unwrap_or_default() {
            if hoster.status == Some(false) {
                continue;
            }
            for domain in hoster.domains {
                let normalized = domain.trim().trim_start_matches('.').to_ascii_lowercase();
                if !normalized.is_empty() {
                    set.insert(normalized);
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
        let create_endpoint = format!("{}/webdl/createwebdownload", self.base_url);
        let create_url = Url::parse(&create_endpoint)?;
        let create_resp = self
            .http
            .post(create_url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .form_pairs(&[("link", url)])
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("TorBox /webdl/createwebdownload failed", e))?;

        let create_status = create_resp.status();
        let create_text = create_resp
            .text()
            .await
            .map_err(|e| self.redact_err("TorBox createwebdownload read failed", e))?;
        if !create_status.is_success() {
            let msg = match serde_json::from_str::<TorBoxEnvelope<serde_json::Value>>(&create_text)
            {
                Ok(e) => e
                    .detail
                    .or(e.error)
                    .unwrap_or_else(|| format!("TorBox HTTP {create_status}")),
                Err(_) => format!("TorBox HTTP {create_status}"),
            };
            return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
        }

        let created: TorBoxEnvelope<TorBoxCreateData> = serde_json::from_str(&create_text)
            .map_err(|e| CoreError::Protocol(format!("TorBox invalid JSON response: {e}")))?;
        if !created.success {
            return Err(CoreError::Protocol(
                created
                    .detail
                    .or(created.error)
                    .unwrap_or_else(|| "TorBox createwebdownload failed".to_string()),
            ));
        }

        let create_data = created.data.ok_or_else(|| {
            CoreError::Protocol("TorBox returned no webdownload data".to_string())
        })?;

        let req_endpoint = format!("{}/webdl/requestdl", self.base_url);
        let mut req_url = Url::parse(&req_endpoint)?;
        req_url
            .query_pairs_mut()
            .append_pair("token", &self.api_key)
            .append_pair("web_id", &create_data.webdl_id.to_string());
        let dl_resp = self
            .http
            .get(req_url)
            .without_cookies()
            .without_proxy()
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("TorBox /webdl/requestdl failed", e))?;

        let dl_status = dl_resp.status();
        if !dl_status.is_success() {
            return Err(CoreError::Protocol(format!(
                "TorBox /webdl/requestdl returned HTTP {dl_status}"
            )));
        }

        let dl_env: TorBoxEnvelope<String> = dl_resp.json().await?;
        if !dl_env.success {
            return Err(CoreError::Protocol(
                dl_env
                    .detail
                    .or(dl_env.error)
                    .unwrap_or_else(|| "TorBox requestdl failed".to_string()),
            ));
        }

        let direct_url = dl_env
            .data
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CoreError::Protocol("TorBox returned empty download link".to_string())
            })?;

        Ok(UnrestrictedLink {
            direct_url,
            filename: create_data.name.filter(|s| !s.trim().is_empty()),
            total_bytes: None,
            provider: self.name(),
        })
    }

    fn supports_torrents(&self) -> bool {
        true
    }

    async fn submit_magnet(&self, magnet: &str) -> CoreResult<DebridTorrentJob> {
        let endpoint = format!("{}/torrents/createtorrent", self.base_url);
        let url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .post(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .multipart_form(&[("magnet", magnet)], None)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("TorBox /torrents/createtorrent failed", e))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| self.redact_err("TorBox /torrents/createtorrent read failed", e))?;
        if !status.is_success() {
            let msg = serde_json::from_str::<TorBoxEnvelope<serde_json::Value>>(&body)
                .ok()
                .and_then(|e| e.detail.or(e.error))
                .unwrap_or_else(|| format!("TorBox HTTP {status}"));
            return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
        }

        let created: TorBoxEnvelope<TorBoxTorrentCreateData> = serde_json::from_str(&body)
            .map_err(|e| CoreError::Protocol(format!("TorBox invalid torrent JSON: {e}")))?;
        if !created.success {
            let msg = created
                .detail
                .or(created.error)
                .unwrap_or_else(|| "TorBox createtorrent failed".to_string());
            return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
        }

        let data = created
            .data
            .ok_or_else(|| CoreError::Protocol("TorBox returned no torrent data".to_string()))?;
        Ok(DebridTorrentJob {
            provider: self.name().to_string(),
            job_id: data.torrent_id.to_string(),
            name: data
                .name
                .filter(|s| !s.trim().is_empty())
                .or_else(|| extract_magnet_name(magnet)),
        })
    }

    async fn submit_torrent_bytes(
        &self,
        bytes: &[u8],
        filename: &str,
    ) -> CoreResult<DebridTorrentJob> {
        let endpoint = format!("{}/torrents/createtorrent", self.base_url);
        let url = Url::parse(&endpoint)?;
        let safe_name = if filename.trim().is_empty() {
            "upload.torrent"
        } else {
            filename.trim()
        };
        let resp = self
            .http
            .post(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .multipart_form(&[], Some(("file", safe_name, bytes)))
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| self.redact_err("TorBox /torrents/createtorrent failed", e))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| self.redact_err("TorBox /torrents/createtorrent read failed", e))?;
        if !status.is_success() {
            let msg = serde_json::from_str::<TorBoxEnvelope<serde_json::Value>>(&body)
                .ok()
                .and_then(|e| e.detail.or(e.error))
                .unwrap_or_else(|| format!("TorBox HTTP {status}"));
            return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
        }

        let created: TorBoxEnvelope<TorBoxTorrentCreateData> = serde_json::from_str(&body)
            .map_err(|e| CoreError::Protocol(format!("TorBox invalid torrent JSON: {e}")))?;
        if !created.success {
            let msg = created
                .detail
                .or(created.error)
                .unwrap_or_else(|| "TorBox createtorrent failed".to_string());
            return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
        }

        let data = created
            .data
            .ok_or_else(|| CoreError::Protocol("TorBox returned no torrent data".to_string()))?;
        Ok(DebridTorrentJob {
            provider: self.name().to_string(),
            job_id: data.torrent_id.to_string(),
            name: data
                .name
                .filter(|s| !s.trim().is_empty())
                .or_else(|| Some(safe_name.to_string())),
        })
    }

    async fn poll_torrent(&self, job_id: &str) -> CoreResult<DebridTorrentStatus> {
        let endpoint = format!("{}/torrents/mylist", self.base_url);
        let mut url = Url::parse(&endpoint)?;
        url.query_pairs_mut().append_pair("id", job_id);

        let resp = self
            .http
            .get(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("TorBox /torrents/mylist failed", e))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| self.redact_err("TorBox /torrents/mylist read failed", e))?;
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "TorBox /torrents/mylist returned HTTP {status}"
            )));
        }

        let env: TorBoxEnvelope<serde_json::Value> = serde_json::from_str(&body)
            .map_err(|e| CoreError::Protocol(format!("TorBox invalid mylist JSON: {e}")))?;
        if !env.success {
            let msg = env
                .detail
                .or(env.error)
                .unwrap_or_else(|| "TorBox /torrents/mylist failed".to_string());
            return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
        }

        let data_val = env.data.ok_or_else(|| {
            CoreError::Protocol("TorBox /torrents/mylist returned no data".to_string())
        })?;
        let item: TorBoxTorrentItem = if data_val.is_array() {
            let items: Vec<TorBoxTorrentItem> = serde_json::from_value(data_val)
                .map_err(|e| CoreError::Protocol(format!("TorBox invalid torrent list: {e}")))?;
            items
                .into_iter()
                .find(|i| i.id.to_string() == job_id || job_id.is_empty())
                .ok_or_else(|| {
                    CoreError::Protocol(format!("TorBox torrent {job_id} not found in mylist"))
                })?
        } else {
            serde_json::from_value(data_val)
                .map_err(|e| CoreError::Protocol(format!("TorBox invalid torrent item: {e}")))?
        };

        let state = item
            .download_state
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(
            state.as_str(),
            "error" | "failed" | "canceled" | "cancelled"
        ) {
            return Ok(DebridTorrentStatus::Failed(format!(
                "TorBox torrent failed ({state})"
            )));
        }

        let is_ready = item.download_finished == Some(true)
            || item.cached == Some(true)
            || item.download_present == Some(true)
            || matches!(
                state.as_str(),
                "completed" | "cached" | "seeding" | "ready" | "uploading"
            );

        if is_ready {
            if item.files.is_empty() {
                let direct_url = self.request_torrent_dl(job_id, None).await?;
                return Ok(DebridTorrentStatus::Ready(vec![ResolvedTorrentFile {
                    url: direct_url,
                    filename: item.name.filter(|s| !s.trim().is_empty()),
                    size: None,
                }]));
            }

            let mut resolved = Vec::with_capacity(item.files.len());
            for f in item.files {
                let direct_url = self.request_torrent_dl(job_id, Some(f.id)).await?;
                let file_name = f
                    .short_name
                    .as_deref()
                    .or(f.name.as_deref())
                    .and_then(|s| s.rsplit(['/', '\\']).next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                resolved.push(ResolvedTorrentFile {
                    url: direct_url,
                    filename: file_name,
                    size: f.size.filter(|&s| s > 0),
                });
            }
            return Ok(DebridTorrentStatus::Ready(resolved));
        }

        if matches!(state.as_str(), "queued" | "metadl" | "checking") {
            return Ok(DebridTorrentStatus::Queued);
        }

        let raw_progress = item.progress.unwrap_or(0.0);
        let pct = if raw_progress > 0.0 && raw_progress <= 1.0 {
            raw_progress * 100.0
        } else {
            raw_progress.clamp(0.0, 100.0)
        };
        if pct == 0.0 && state.is_empty() {
            Ok(DebridTorrentStatus::Queued)
        } else {
            Ok(DebridTorrentStatus::Downloading(pct))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn torbox_magnet_torrent_and_redaction_work() {
        let app = Router::new()
            .route(
                "/torrents/createtorrent",
                post(|headers: HeaderMap, body: axum::body::Bytes| async move {
                    let ct = headers
                        .get(axum::http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert!(ct.starts_with("multipart/form-data; boundary="));
                    let raw = String::from_utf8_lossy(&body);
                    if raw.contains("name=\"magnet\"") {
                        Json(serde_json::json!({
                            "success": true,
                            "data": { "torrent_id": 101, "name": "Fedora.ISO" }
                        }))
                    } else {
                        assert!(raw.contains("name=\"file\"; filename=\"arch.torrent\""));
                        Json(serde_json::json!({
                            "success": true,
                            "data": { "torrent_id": 102, "name": "arch" }
                        }))
                    }
                }),
            )
            .route(
                "/torrents/mylist",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    match q.get("id").map(String::as_str) {
                        Some("101") => Json(serde_json::json!({
                            "success": true,
                            "data": {
                                "id": 101,
                                "name": "Fedora.ISO",
                                "download_state": "completed",
                                "download_finished": true,
                                "progress": 1.0,
                                "files": [
                                    { "id": 1, "name": "Fedora/fedora.iso", "short_name": "fedora.iso", "size": 4096 }
                                ]
                            }
                        })),
                        Some("102") => Json(serde_json::json!({
                            "success": true,
                            "data": [{
                                "id": 102,
                                "download_state": "downloading",
                                "progress": 0.55,
                                "files": []
                            }]
                        })),
                        _ => Json(serde_json::json!({
                            "success": true,
                            "data": {
                                "id": 103,
                                "download_state": "error",
                                "files": []
                            }
                        })),
                    }
                }),
            )
            .route(
                "/torrents/requestdl",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    assert_eq!(q.get("token").map(String::as_str), Some("tb_secret_tok"));
                    if q.get("file_id").map(String::as_str) == Some("1") {
                        Json(serde_json::json!({
                            "success": true,
                            "data": "https://cdn.torbox.example/fedora.iso"
                        }))
                    } else {
                        Json(serde_json::json!({
                            "success": false,
                            "detail": "denied for tb_secret_tok"
                        }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let provider = TorBoxProvider::with_base_url(
            reqwest::Client::new(),
            "tb_secret_tok",
            format!("http://{addr}"),
        );
        let job = provider
            .submit_magnet("magnet:?xt=urn:btih:abcdef0123456789abcdef0123456789abcdef01")
            .await
            .unwrap();
        assert_eq!(job.job_id, "101");

        let tjob = provider
            .submit_torrent_bytes(b"d8:announce4:test4:infode", "arch.torrent")
            .await
            .unwrap();
        assert_eq!(tjob.job_id, "102");

        match provider.poll_torrent("102").await.unwrap() {
            DebridTorrentStatus::Downloading(pct) => assert!((pct - 55.0).abs() < 0.01),
            other => panic!("expected Downloading, got {other:?}"),
        }
        assert!(matches!(
            provider.poll_torrent("103").await.unwrap(),
            DebridTorrentStatus::Failed(_)
        ));
        match provider.poll_torrent("101").await.unwrap() {
            DebridTorrentStatus::Ready(files) => {
                assert_eq!(files.len(), 1);
                assert_eq!(files[0].url, "https://cdn.torbox.example/fedora.iso");
                assert_eq!(files[0].filename.as_deref(), Some("fedora.iso"));
                assert_eq!(files[0].size, Some(4096));
            }
            other => panic!("expected Ready, got {other:?}"),
        }

        let err = provider
            .request_torrent_dl("101", Some(999))
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.contains("tb_secret_tok"));
    }
}
