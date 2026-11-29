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

const DEFAULT_BASE_URL: &str = "https://api.alldebrid.com/v4";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub struct AllDebridProvider {
    http: HttpClient,
    api_key: String,
    base_url: String,
    hosts_cache: HostsCache,
}

impl AllDebridProvider {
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

    fn v4_1_base_url(&self) -> String {
        if let Some(prefix) = self.base_url.strip_suffix("/v4") {
            format!("{prefix}/v4.1")
        } else {
            format!("{}/v4.1", self.base_url.trim_end_matches('/'))
        }
    }

    fn redact_err(&self, context: &str, err: CoreError) -> CoreError {
        CoreError::Protocol(format!(
            "{context}: {}",
            redact_api_key(&err.to_string(), &self.api_key)
        ))
    }

    async fn fetch_magnet_files(
        &self,
        job_id: &str,
    ) -> CoreResult<Vec<(String, Option<String>, Option<u64>)>> {
        let endpoint = format!("{}/magnet/files", self.base_url);
        let mut url = Url::parse(&endpoint)?;
        url.query_pairs_mut()
            .append_pair("agent", "winchr")
            .append_pair("id[]", job_id)
            .append_pair("id", job_id);

        let resp = self
            .http
            .get(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("AllDebrid /magnet/files failed", e))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "AllDebrid /magnet/files returned HTTP {status}"
            )));
        }

        let env: AdEnvelope<AdMagnetFilesData> = resp.json().await?;
        if env.status != "success" {
            let msg = env
                .error
                .map(AdErrorDetail::format_message)
                .unwrap_or_else(|| "AllDebrid /magnet/files failed".to_string());
            return Err(CoreError::Protocol(msg));
        }

        let data = env.data.unwrap_or_default();
        let magnets: Vec<AdMagnetFilesEntry> = if data.magnets.is_array() {
            serde_json::from_value(data.magnets).unwrap_or_default()
        } else if data.magnets.is_object() {
            serde_json::from_value::<AdMagnetFilesEntry>(data.magnets)
                .map(|m| vec![m])
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut out = Vec::new();
        for m in magnets {
            collect_ad_file_nodes(&m.files, &mut out);
        }
        Ok(out)
    }
}

fn collect_ad_file_nodes(
    nodes: &[AdFileNode],
    out: &mut Vec<(String, Option<String>, Option<u64>)>,
) {
    for node in nodes {
        if let Some(link) = node.l.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let filename = node
                .n
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            out.push((link.to_string(), filename, node.s.filter(|&n| n > 0)));
        }
        if !node.e.is_empty() {
            collect_ad_file_nodes(&node.e, out);
        }
    }
}

#[derive(Debug, Deserialize)]
struct AdEnvelope<T> {
    status: String,
    #[serde(default)]
    data: Option<T>,
    #[serde(default)]
    error: Option<AdErrorDetail>,
}

#[derive(Debug, Deserialize)]
struct AdErrorDetail {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl AdErrorDetail {
    fn format_message(self) -> String {
        match (self.code, self.message) {
            (Some(c), Some(m)) => format!("AllDebrid error {c}: {m}"),
            (None, Some(m)) => format!("AllDebrid error: {m}"),
            (Some(c), None) => format!("AllDebrid error {c}"),
            (None, None) => "AllDebrid API request failed".to_string(),
        }
    }
}

#[derive(Debug, Deserialize, Default)]
struct AdDomainsData {
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    redirectors: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AdUnlockData {
    #[serde(default)]
    link: String,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    filesize: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct AdMagnetUploadData {
    #[serde(default, alias = "files")]
    magnets: Vec<AdMagnetUploadEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct AdMagnetUploadEntry {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    error: Option<AdErrorDetail>,
}

#[derive(Debug, Default, Deserialize)]
struct AdMagnetStatusData {
    #[serde(default)]
    magnets: serde_json::Value,
}

#[derive(Debug, Default, Deserialize)]
struct AdMagnetStatusItem {
    #[serde(default)]
    id: u64,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, rename = "statusCode")]
    status_code: Option<i64>,
    #[serde(default)]
    downloaded: Option<u64>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    links: Vec<AdStatusLink>,
}

#[derive(Debug, Default, Deserialize)]
struct AdStatusLink {
    #[serde(default)]
    link: String,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct AdMagnetFilesData {
    #[serde(default)]
    magnets: serde_json::Value,
}

#[derive(Debug, Default, Deserialize)]
struct AdMagnetFilesEntry {
    #[serde(default)]
    files: Vec<AdFileNode>,
}

#[derive(Debug, Default, Deserialize)]
struct AdFileNode {
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    s: Option<u64>,
    #[serde(default)]
    l: Option<String>,
    #[serde(default)]
    e: Vec<AdFileNode>,
}

#[async_trait]
impl DebridProvider for AllDebridProvider {
    fn name(&self) -> &'static str {
        "AllDebrid"
    }

    async fn refresh_hosts(&self) -> CoreResult<()> {
        if let Ok(guard) = self.hosts_cache.read() {
            if let Some((fetched_at, _)) = guard.as_ref() {
                if fetched_at.elapsed() < HOSTS_CACHE_TTL {
                    return Ok(());
                }
            }
        }

        let endpoint = format!("{}/hosts/domains", self.base_url);
        let mut url = Url::parse(&endpoint)?;
        url.query_pairs_mut().append_pair("agent", "winchr");
        let resp = self
            .http
            .get(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| self.redact_err("AllDebrid /hosts/domains failed", e))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "AllDebrid /hosts/domains returned HTTP {status}"
            )));
        }

        let env: AdEnvelope<AdDomainsData> = resp.json().await?;
        if env.status != "success" {
            let msg = env
                .error
                .map(AdErrorDetail::format_message)
                .unwrap_or_else(|| "AllDebrid /hosts/domains failed".to_string());
            return Err(CoreError::Protocol(msg));
        }

        let data = env.data.unwrap_or_default();
        let mut set = HashSet::new();
        for domain in data.hosts.into_iter().chain(data.redirectors) {
            let normalized = domain.trim().trim_start_matches('.').to_ascii_lowercase();
            if !normalized.is_empty() {
                set.insert(normalized);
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
        let endpoint = format!("{}/link/unlock", self.base_url);
        let req_url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .post(req_url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .form_pairs(&[("agent", "winchr"), ("link", url)])
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("AllDebrid /link/unlock failed", e))?;

        let status = resp.status();
        let body_text = resp
            .text()
            .await
            .map_err(|e| self.redact_err("AllDebrid /link/unlock read failed", e))?;
        if !status.is_success() {
            let msg = match serde_json::from_str::<AdEnvelope<serde_json::Value>>(&body_text) {
                Ok(env) => env
                    .error
                    .map(AdErrorDetail::format_message)
                    .unwrap_or_else(|| format!("AllDebrid HTTP {status}")),
                Err(_) => format!("AllDebrid HTTP {status}"),
            };
            return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
        }

        let env: AdEnvelope<AdUnlockData> = serde_json::from_str(&body_text)
            .map_err(|e| CoreError::Protocol(format!("AllDebrid invalid unlock JSON: {e}")))?;
        if env.status != "success" {
            let msg = env
                .error
                .map(AdErrorDetail::format_message)
                .unwrap_or_else(|| "AllDebrid /link/unlock failed".to_string());
            return Err(CoreError::Protocol(msg));
        }

        let unlocked = env
            .data
            .ok_or_else(|| CoreError::Protocol("AllDebrid returned empty data".to_string()))?;
        if unlocked.link.trim().is_empty() {
            return Err(CoreError::Protocol(
                "AllDebrid returned empty download URL".to_string(),
            ));
        }

        Ok(UnrestrictedLink {
            direct_url: unlocked.link,
            filename: unlocked.filename.filter(|s| !s.trim().is_empty()),
            total_bytes: unlocked.filesize.filter(|&n| n > 0),
            provider: self.name(),
        })
    }

    fn supports_torrents(&self) -> bool {
        true
    }

    async fn submit_magnet(&self, magnet: &str) -> CoreResult<DebridTorrentJob> {
        let endpoint = format!("{}/magnet/upload", self.base_url);
        let url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .post(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .form_pairs(&[("agent", "winchr"), ("magnets[]", magnet)])
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("AllDebrid /magnet/upload failed", e))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| self.redact_err("AllDebrid /magnet/upload read failed", e))?;
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "AllDebrid /magnet/upload returned HTTP {status}"
            )));
        }

        let env: AdEnvelope<AdMagnetUploadData> = serde_json::from_str(&body)
            .map_err(|e| CoreError::Protocol(format!("AllDebrid invalid upload JSON: {e}")))?;
        if env.status != "success" {
            let msg = env
                .error
                .map(AdErrorDetail::format_message)
                .unwrap_or_else(|| "AllDebrid /magnet/upload failed".to_string());
            return Err(CoreError::Protocol(msg));
        }

        let entry = env
            .data
            .and_then(|d| d.magnets.into_iter().next())
            .ok_or_else(|| {
                CoreError::Protocol(
                    "AllDebrid /magnet/upload returned no magnet entries".to_string(),
                )
            })?;
        if let Some(err) = entry.error {
            return Err(CoreError::Protocol(err.format_message()));
        }
        let id = entry.id.ok_or_else(|| {
            CoreError::Protocol("AllDebrid /magnet/upload missing magnet id".to_string())
        })?;

        Ok(DebridTorrentJob {
            provider: self.name().to_string(),
            job_id: id.to_string(),
            name: entry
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
        let endpoint = format!("{}/magnet/upload/file", self.base_url);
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
            .multipart_form(&[("agent", "winchr")], Some(("files[]", safe_name, bytes)))
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| self.redact_err("AllDebrid /magnet/upload/file failed", e))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| self.redact_err("AllDebrid /magnet/upload/file read failed", e))?;
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "AllDebrid /magnet/upload/file returned HTTP {status}"
            )));
        }

        let env: AdEnvelope<AdMagnetUploadData> = serde_json::from_str(&body)
            .map_err(|e| CoreError::Protocol(format!("AllDebrid invalid torrent JSON: {e}")))?;
        if env.status != "success" {
            let msg = env
                .error
                .map(AdErrorDetail::format_message)
                .unwrap_or_else(|| "AllDebrid /magnet/upload/file failed".to_string());
            return Err(CoreError::Protocol(msg));
        }

        let entry = env
            .data
            .and_then(|d| d.magnets.into_iter().next())
            .ok_or_else(|| {
                CoreError::Protocol(
                    "AllDebrid /magnet/upload/file returned no torrent entries".to_string(),
                )
            })?;
        if let Some(err) = entry.error {
            return Err(CoreError::Protocol(err.format_message()));
        }
        let id = entry.id.ok_or_else(|| {
            CoreError::Protocol("AllDebrid /magnet/upload/file missing torrent id".to_string())
        })?;

        Ok(DebridTorrentJob {
            provider: self.name().to_string(),
            job_id: id.to_string(),
            name: entry
                .name
                .filter(|s| !s.trim().is_empty())
                .or_else(|| Some(safe_name.to_string())),
        })
    }

    async fn poll_torrent(&self, job_id: &str) -> CoreResult<DebridTorrentStatus> {
        let endpoint = format!("{}/magnet/status", self.v4_1_base_url());
        let mut url = Url::parse(&endpoint)?;
        url.query_pairs_mut()
            .append_pair("agent", "winchr")
            .append_pair("id", job_id);

        let resp = self
            .http
            .get(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("AllDebrid /v4.1/magnet/status failed", e))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| self.redact_err("AllDebrid /v4.1/magnet/status read failed", e))?;
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "AllDebrid /v4.1/magnet/status returned HTTP {status}"
            )));
        }

        let env: AdEnvelope<AdMagnetStatusData> = serde_json::from_str(&body)
            .map_err(|e| CoreError::Protocol(format!("AllDebrid invalid status JSON: {e}")))?;
        if env.status != "success" {
            let msg = env
                .error
                .map(AdErrorDetail::format_message)
                .unwrap_or_else(|| "AllDebrid /v4.1/magnet/status failed".to_string());
            return Err(CoreError::Protocol(msg));
        }

        let magnets_val = env
            .data
            .map(|d| d.magnets)
            .unwrap_or(serde_json::Value::Null);
        let item: AdMagnetStatusItem = if magnets_val.is_array() {
            let list: Vec<AdMagnetStatusItem> = serde_json::from_value(magnets_val)
                .map_err(|e| CoreError::Protocol(format!("AllDebrid invalid status array: {e}")))?;
            list.into_iter()
                .find(|m| m.id.to_string() == job_id || job_id.is_empty())
                .ok_or_else(|| {
                    CoreError::Protocol(format!("AllDebrid magnet {job_id} not found"))
                })?
        } else {
            serde_json::from_value(magnets_val)
                .map_err(|e| CoreError::Protocol(format!("AllDebrid invalid status item: {e}")))?
        };

        let status_label = item
            .status
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let code = item.status_code.unwrap_or(-1);

        if code >= 5 || matches!(status_label.as_str(), "error" | "expired" | "deleted") {
            return Ok(DebridTorrentStatus::Failed(format!(
                "AllDebrid magnet failed (code {code}, {})",
                if status_label.is_empty() {
                    "error"
                } else {
                    status_label.as_str()
                }
            )));
        }

        if code == 4 || status_label == "ready" {
            let mut raw_entries = self.fetch_magnet_files(job_id).await.unwrap_or_default();
            if raw_entries.is_empty() {
                raw_entries = item
                    .links
                    .into_iter()
                    .filter(|l| !l.link.trim().is_empty())
                    .map(|l| (l.link, l.filename, l.size))
                    .collect();
            }
            if raw_entries.is_empty() {
                return Ok(DebridTorrentStatus::Failed(
                    "AllDebrid magnet is Ready but has no downloadable files".to_string(),
                ));
            }
            let mut resolved = Vec::with_capacity(raw_entries.len());
            for (raw_link, name_hint, size_hint) in raw_entries {
                let unlocked = self.unrestrict(&raw_link).await?;
                resolved.push(ResolvedTorrentFile {
                    url: unlocked.direct_url,
                    filename: unlocked
                        .filename
                        .or(name_hint)
                        .or_else(|| item.filename.clone()),
                    size: unlocked.total_bytes.or(size_hint),
                });
            }
            return Ok(DebridTorrentStatus::Ready(resolved));
        }

        if code == 0 || status_label == "in queue" || status_label == "queued" {
            return Ok(DebridTorrentStatus::Queued);
        }

        let pct = match (item.downloaded, item.size) {
            (Some(done), Some(total)) if total > 0 => {
                ((done as f32 / total as f32) * 100.0).clamp(0.0, 100.0)
            }
            _ => 0.0,
        };
        Ok(DebridTorrentStatus::Downloading(pct))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;
    use axum::routing::{get, post};
    use axum::{Form, Json, Router};
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn alldebrid_magnet_torrent_and_nested_files_work() {
        let app = Router::new()
            .route(
                "/v4/magnet/upload",
                post(|Form(params): Form<Vec<(String, String)>>| async move {
                    assert!(params.iter().any(|(k, _)| k == "magnets[]"));
                    Json(serde_json::json!({
                        "status": "success",
                        "data": { "magnets": [{ "id": 77, "name": "Pack.Release" }] }
                    }))
                }),
            )
            .route(
                "/v4/magnet/upload/file",
                post(|body: axum::body::Bytes| async move {
                    let s = String::from_utf8_lossy(&body);
                    assert!(s.contains("name=\"files[]\"; filename=\"pack.torrent\""));
                    Json(serde_json::json!({
                        "status": "success",
                        "data": { "files": [{ "id": 78, "name": "pack.torrent" }] }
                    }))
                }),
            )
            .route(
                "/v4.1/magnet/status",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    match q.get("id").map(String::as_str) {
                        Some("77") => Json(serde_json::json!({
                            "status": "success",
                            "data": {
                                "magnets": {
                                    "id": 77,
                                    "filename": "Pack.Release",
                                    "status": "Ready",
                                    "statusCode": 4,
                                    "downloaded": 1000,
                                    "size": 1000
                                }
                            }
                        })),
                        Some("78") => Json(serde_json::json!({
                            "status": "success",
                            "data": {
                                "magnets": {
                                    "id": 78,
                                    "status": "Downloading",
                                    "statusCode": 1,
                                    "downloaded": 500,
                                    "size": 1000
                                }
                            }
                        })),
                        _ => Json(serde_json::json!({
                            "status": "success",
                            "data": {
                                "magnets": {
                                    "id": 79,
                                    "status": "Error",
                                    "statusCode": 7
                                }
                            }
                        })),
                    }
                }),
            )
            .route(
                "/v4/magnet/files",
                get(|| async {
                    Json(serde_json::json!({
                        "status": "success",
                        "data": {
                            "magnets": [{
                                "id": 77,
                                "files": [{
                                    "n": "Subfolder",
                                    "e": [
                                        { "n": "disk1.bin", "s": 512, "l": "https://alldebrid.com/f/D1" }
                                    ]
                                }]
                            }]
                        }
                    }))
                }),
            )
            .route(
                "/v4/link/unlock",
                post(|Form(params): Form<Vec<(String, String)>>| async move {
                    let link = params
                        .into_iter()
                        .find(|(k, _)| k == "link")
                        .map(|(_, v)| v)
                        .unwrap_or_default();
                    assert_eq!(link, "https://alldebrid.com/f/D1");
                    Json(serde_json::json!({
                        "status": "success",
                        "data": {
                            "link": "https://cdn.alldebrid.example/disk1.bin",
                            "filename": "disk1.bin",
                            "filesize": 512
                        }
                    }))
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let provider = AllDebridProvider::with_base_url(
            reqwest::Client::new(),
            "ad_key",
            format!("http://{addr}/v4"),
        );

        let mjob = provider
            .submit_magnet("magnet:?xt=urn:btih:1111222233334444555566667777888899990000")
            .await
            .unwrap();
        assert_eq!(mjob.job_id, "77");
        assert_eq!(mjob.name.as_deref(), Some("Pack.Release"));

        let tjob = provider
            .submit_torrent_bytes(b"d8:announce4:test4:infode", "pack.torrent")
            .await
            .unwrap();
        assert_eq!(tjob.job_id, "78");

        match provider.poll_torrent("78").await.unwrap() {
            DebridTorrentStatus::Downloading(pct) => assert!((pct - 50.0).abs() < 0.01),
            other => panic!("expected Downloading, got {other:?}"),
        }
        assert!(matches!(
            provider.poll_torrent("79").await.unwrap(),
            DebridTorrentStatus::Failed(_)
        ));
        match provider.poll_torrent("77").await.unwrap() {
            DebridTorrentStatus::Ready(files) => {
                assert_eq!(files.len(), 1);
                assert_eq!(files[0].url, "https://cdn.alldebrid.example/disk1.bin");
                assert_eq!(files[0].filename.as_deref(), Some("disk1.bin"));
                assert_eq!(files[0].size, Some(512));
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }
}
