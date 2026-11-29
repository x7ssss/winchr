use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;
use url::Url;

use crate::debrid::{
    extract_magnet_name, host_matches, insert_normalized_domains, redact_api_key, DebridProvider,
    DebridTorrentJob, DebridTorrentStatus, ResolvedTorrentFile, UnrestrictedLink,
};
use crate::error::{CoreError, CoreResult};
use crate::http::HttpClient;

const DEFAULT_BASE_URL: &str = "https://www.premiumize.me/api";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;
type CachedTorrentMap = Arc<RwLock<HashMap<String, Vec<ResolvedTorrentFile>>>>;

pub struct PremiumizeProvider {
    http: HttpClient,
    api_key: String,
    base_url: String,
    hosts_cache: HostsCache,
    cached_jobs: CachedTorrentMap,
    next_cached_id: AtomicU64,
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
            cached_jobs: Arc::new(RwLock::new(HashMap::new())),
            next_cached_id: AtomicU64::new(1),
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
            .without_proxy()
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
                .without_proxy()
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
                .without_proxy()
                .form_pairs(&[("src", url), ("apikey", &self.api_key)])
                .timeout(Duration::from_secs(20))
        } else {
            self.http
                .post(parsed)
                .without_cookies()
                .without_proxy()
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

    async fn try_directdl_files(
        &self,
        url: &str,
        use_query_fallback: bool,
    ) -> Option<Vec<ResolvedTorrentFile>> {
        let endpoint = format!("{}/transfer/directdl", self.base_url);
        let mut parsed = Url::parse(&endpoint).ok()?;
        let req = if use_query_fallback {
            parsed
                .query_pairs_mut()
                .append_pair("apikey", &self.api_key);
            self.http
                .post(parsed)
                .without_cookies()
                .without_proxy()
                .form_pairs(&[("src", url), ("apikey", &self.api_key)])
                .timeout(Duration::from_secs(20))
        } else {
            self.http
                .post(parsed)
                .without_cookies()
                .without_proxy()
                .bearer_auth(&self.api_key)
                .form_pairs(&[("src", url)])
                .timeout(Duration::from_secs(20))
        };

        let resp = req.send().await.ok()?;
        let status = resp.status();
        if (status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN)
            && !use_query_fallback
        {
            return Box::pin(self.try_directdl_files(url, true)).await;
        }
        if !status.is_success() {
            return None;
        }

        let parsed_resp: PmDirectDlResponse = resp.json().await.ok()?;
        if parsed_resp.status != "success" {
            return None;
        }

        let mut files: Vec<ResolvedTorrentFile> = parsed_resp
            .content
            .iter()
            .filter_map(|item| {
                let link = item
                    .link
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                let filename = item
                    .path
                    .as_deref()
                    .and_then(|p| p.rsplit(['/', '\\']).next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                Some(ResolvedTorrentFile {
                    url: link.to_string(),
                    filename,
                    size: item.size.filter(|&n| n > 0),
                })
            })
            .collect();

        if files.is_empty() {
            if let Some(loc) = parsed_resp
                .location
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                files.push(ResolvedTorrentFile {
                    url: loc.to_string(),
                    filename: parsed_resp.filename.filter(|s| !s.trim().is_empty()),
                    size: parsed_resp.filesize.filter(|&n| n > 0),
                });
            }
        }

        if files.is_empty() {
            None
        } else {
            Some(files)
        }
    }

    async fn create_transfer_magnet(
        &self,
        magnet: &str,
        use_query_fallback: bool,
    ) -> CoreResult<DebridTorrentJob> {
        let endpoint = format!("{}/transfer/create", self.base_url);
        let mut parsed = Url::parse(&endpoint)?;
        let req = if use_query_fallback {
            parsed
                .query_pairs_mut()
                .append_pair("apikey", &self.api_key);
            self.http
                .post(parsed)
                .without_cookies()
                .without_proxy()
                .form_pairs(&[("src", magnet), ("apikey", &self.api_key)])
                .timeout(Duration::from_secs(20))
        } else {
            self.http
                .post(parsed)
                .without_cookies()
                .without_proxy()
                .bearer_auth(&self.api_key)
                .form_pairs(&[("src", magnet)])
                .timeout(Duration::from_secs(20))
        };

        let resp = req.send().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Premiumize /transfer/create failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        let status = resp.status();
        if (status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN)
            && !use_query_fallback
        {
            return Box::pin(self.create_transfer_magnet(magnet, true)).await;
        }

        let body_text = resp.text().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Premiumize /transfer/create read failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "Premiumize /transfer/create returned HTTP {status}"
            )));
        }

        let parsed_resp: PmTransferCreateResponse =
            serde_json::from_str(&body_text).map_err(|e| {
                CoreError::Protocol(format!(
                    "Premiumize invalid transfer/create JSON: {}",
                    redact_api_key(&e.to_string(), &self.api_key)
                ))
            })?;
        if parsed_resp.status != "success" {
            let msg = parsed_resp
                .message
                .as_deref()
                .unwrap_or("Premiumize /transfer/create failed");
            return Err(CoreError::Protocol(redact_api_key(msg, &self.api_key)));
        }

        let id = parsed_resp
            .id
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CoreError::Protocol("Premiumize /transfer/create missing transfer id".to_string())
            })?;
        Ok(DebridTorrentJob {
            provider: self.name().to_string(),
            job_id: id,
            name: parsed_resp
                .name
                .filter(|s| !s.trim().is_empty())
                .or_else(|| extract_magnet_name(magnet)),
        })
    }

    async fn create_transfer_file(
        &self,
        bytes: &[u8],
        filename: &str,
        use_query_fallback: bool,
    ) -> CoreResult<DebridTorrentJob> {
        let endpoint = format!("{}/transfer/create", self.base_url);
        let mut parsed = Url::parse(&endpoint)?;
        let req = if use_query_fallback {
            parsed
                .query_pairs_mut()
                .append_pair("apikey", &self.api_key);
            self.http
                .post(parsed)
                .without_cookies()
                .without_proxy()
                .multipart_form(&[], Some(("file", filename, bytes)))
                .timeout(Duration::from_secs(30))
        } else {
            self.http
                .post(parsed)
                .without_cookies()
                .without_proxy()
                .bearer_auth(&self.api_key)
                .multipart_form(&[], Some(("file", filename, bytes)))
                .timeout(Duration::from_secs(30))
        };

        let resp = req.send().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Premiumize /transfer/create file failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;

        let status = resp.status();
        if (status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN)
            && !use_query_fallback
        {
            return Box::pin(self.create_transfer_file(bytes, filename, true)).await;
        }

        let body_text = resp.text().await.map_err(|e| {
            CoreError::Protocol(format!(
                "Premiumize /transfer/create file read failed: {}",
                redact_api_key(&e.to_string(), &self.api_key)
            ))
        })?;
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "Premiumize /transfer/create returned HTTP {status}"
            )));
        }

        let parsed_resp: PmTransferCreateResponse =
            serde_json::from_str(&body_text).map_err(|e| {
                CoreError::Protocol(format!(
                    "Premiumize invalid transfer/create JSON: {}",
                    redact_api_key(&e.to_string(), &self.api_key)
                ))
            })?;
        if parsed_resp.status != "success" {
            let msg = parsed_resp
                .message
                .as_deref()
                .unwrap_or("Premiumize /transfer/create failed");
            return Err(CoreError::Protocol(redact_api_key(msg, &self.api_key)));
        }

        let id = parsed_resp
            .id
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CoreError::Protocol("Premiumize /transfer/create missing transfer id".to_string())
            })?;
        Ok(DebridTorrentJob {
            provider: self.name().to_string(),
            job_id: id,
            name: parsed_resp
                .name
                .filter(|s| !s.trim().is_empty())
                .or_else(|| Some(filename.to_string())),
        })
    }

    async fn resolve_folder_files(
        &self,
        root_folder_id: &str,
    ) -> CoreResult<Vec<ResolvedTorrentFile>> {
        let mut queue = vec![root_folder_id.to_string()];
        let mut visited = HashSet::new();
        let mut files = Vec::new();

        while let Some(folder_id) = queue.pop() {
            if !visited.insert(folder_id.clone()) {
                continue;
            }
            let endpoint = format!("{}/folder/list", self.base_url);
            let mut url = Url::parse(&endpoint)?;
            url.query_pairs_mut().append_pair("id", &folder_id);
            let resp = self
                .send_get_with_auth_fallback(url, Duration::from_secs(20))
                .await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(CoreError::Protocol(format!(
                    "Premiumize /folder/list returned HTTP {status}"
                )));
            }
            let list: PmFolderListResponse = resp.json().await?;
            if list.status != "success" {
                let msg = list
                    .message
                    .unwrap_or_else(|| "Premiumize /folder/list failed".to_string());
                return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
            }

            for entry in list.content {
                if entry.kind.eq_ignore_ascii_case("folder") {
                    if let Some(sub_id) = entry.id.filter(|s| !s.trim().is_empty()) {
                        queue.push(sub_id);
                    }
                    continue;
                }
                if let Some(link) = entry
                    .link
                    .as_deref()
                    .or(entry.directlink.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    files.push(ResolvedTorrentFile {
                        url: link.to_string(),
                        filename: entry.name.filter(|s| !s.trim().is_empty()),
                        size: entry.size.filter(|&n| n > 0),
                    });
                }
            }
        }

        Ok(files)
    }

    async fn resolve_single_item(&self, file_id: &str) -> CoreResult<Vec<ResolvedTorrentFile>> {
        let endpoint = format!("{}/item/details", self.base_url);
        let mut url = Url::parse(&endpoint)?;
        url.query_pairs_mut().append_pair("id", file_id);
        let resp = self
            .send_get_with_auth_fallback(url, Duration::from_secs(20))
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "Premiumize /item/details returned HTTP {status}"
            )));
        }
        let item: PmFolderEntry = resp.json().await?;
        let link = item
            .link
            .as_deref()
            .or(item.directlink.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::Protocol("Premiumize item missing download link".to_string())
            })?;
        Ok(vec![ResolvedTorrentFile {
            url: link.to_string(),
            filename: item.name.filter(|s| !s.trim().is_empty()),
            size: item.size.filter(|&n| n > 0),
        }])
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

#[derive(Debug, Deserialize, Default)]
struct PmTransferCreateResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct PmTransferListResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    transfers: Vec<PmTransferItem>,
}

#[derive(Debug, Deserialize, Default)]
struct PmTransferItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    progress: Option<f32>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    file_id: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct PmFolderListResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    content: Vec<PmFolderEntry>,
}

#[derive(Debug, Deserialize, Default)]
struct PmFolderEntry {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    directlink: Option<String>,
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

    fn supports_torrents(&self) -> bool {
        true
    }

    async fn submit_magnet(&self, magnet: &str) -> CoreResult<DebridTorrentJob> {
        if let Some(files) = self.try_directdl_files(magnet, false).await {
            let seq = self.next_cached_id.fetch_add(1, Ordering::Relaxed);
            let job_id = format!("directdl:{seq}");
            if let Ok(mut guard) = self.cached_jobs.write() {
                guard.insert(job_id.clone(), files);
            }
            return Ok(DebridTorrentJob {
                provider: self.name().to_string(),
                job_id,
                name: extract_magnet_name(magnet),
            });
        }

        self.create_transfer_magnet(magnet, false).await
    }

    async fn submit_torrent_bytes(
        &self,
        bytes: &[u8],
        filename: &str,
    ) -> CoreResult<DebridTorrentJob> {
        let safe_name = if filename.trim().is_empty() {
            "upload.torrent"
        } else {
            filename.trim()
        };
        self.create_transfer_file(bytes, safe_name, false).await
    }

    async fn poll_torrent(&self, job_id: &str) -> CoreResult<DebridTorrentStatus> {
        if job_id.starts_with("directdl:") {
            if let Ok(mut guard) = self.cached_jobs.write() {
                if let Some(files) = guard.remove(job_id) {
                    return Ok(DebridTorrentStatus::Ready(files));
                }
            }
        }

        let endpoint = format!("{}/transfer/list", self.base_url);
        let parsed = Url::parse(&endpoint)?;
        let resp = self
            .send_get_with_auth_fallback(parsed, Duration::from_secs(20))
            .await?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "Premiumize /transfer/list returned HTTP {status}"
            )));
        }

        let list: PmTransferListResponse = resp.json().await?;
        if list.status != "success" {
            let msg = list
                .message
                .unwrap_or_else(|| "Premiumize /transfer/list failed".to_string());
            return Err(CoreError::Protocol(redact_api_key(&msg, &self.api_key)));
        }

        let transfer = list
            .transfers
            .into_iter()
            .find(|t| t.id == job_id)
            .ok_or_else(|| {
                CoreError::Protocol(format!("Premiumize transfer {job_id} not found"))
            })?;

        let state = transfer.status.trim().to_ascii_lowercase();
        match state.as_str() {
            "finished" | "seeding" => {
                let files = if let Some(folder_id) = transfer
                    .folder_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    self.resolve_folder_files(folder_id).await?
                } else if let Some(file_id) =
                    transfer.file_id.as_deref().filter(|s| !s.trim().is_empty())
                {
                    self.resolve_single_item(file_id).await?
                } else {
                    Vec::new()
                };
                if files.is_empty() {
                    Ok(DebridTorrentStatus::Failed(
                        "Premiumize transfer finished with no downloadable files".to_string(),
                    ))
                } else {
                    Ok(DebridTorrentStatus::Ready(files))
                }
            }
            "error" | "deleted" | "banned" | "timeout" => {
                let reason = transfer
                    .message
                    .unwrap_or_else(|| format!("Premiumize transfer failed ({state})"));
                Ok(DebridTorrentStatus::Failed(redact_api_key(
                    &reason,
                    &self.api_key,
                )))
            }
            "waiting" | "queued" => Ok(DebridTorrentStatus::Queued),
            _ => {
                let raw = transfer.progress.unwrap_or(0.0);
                let pct = if raw > 0.0 && raw <= 1.0 {
                    raw * 100.0
                } else {
                    raw.clamp(0.0, 100.0)
                };
                Ok(DebridTorrentStatus::Downloading(pct))
            }
        }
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

    #[tokio::test]
    async fn premiumize_magnet_cached_fastpath_and_transfer_poll_work() {
        let app = Router::new()
            .route(
                "/transfer/directdl",
                post(|Form(params): Form<Vec<(String, String)>>| async move {
                    let src = params
                        .iter()
                        .find(|(k, _)| k == "src")
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("");
                    if src.contains("CACHEDHASH") {
                        Json(serde_json::json!({
                            "status": "success",
                            "content": [
                                { "path": "Season/ep1.mkv", "size": 1000, "link": "https://cdn.pm.example/ep1.mkv" },
                                { "path": "Season/ep2.mkv", "size": 2000, "link": "https://cdn.pm.example/ep2.mkv" }
                            ]
                        }))
                    } else {
                        Json(serde_json::json!({
                            "status": "error",
                            "message": "not cached"
                        }))
                    }
                }),
            )
            .route(
                "/transfer/create",
                post(|headers: HeaderMap, body: axum::body::Bytes| async move {
                    let ct = headers
                        .get(axum::http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if ct.starts_with("multipart/form-data") {
                        let s = String::from_utf8_lossy(&body);
                        assert!(s.contains("filename=\"movie.torrent\""));
                        Json(serde_json::json!({ "status": "success", "id": "TR_FILE", "name": "Movie" }))
                    } else {
                        Json(serde_json::json!({ "status": "success", "id": "TR_MAG", "name": "Uncached" }))
                    }
                }),
            )
            .route(
                "/transfer/list",
                get(|| async {
                    Json(serde_json::json!({
                        "status": "success",
                        "transfers": [
                            { "id": "TR_MAG", "status": "running", "progress": 0.4 },
                            { "id": "TR_FILE", "status": "finished", "folder_id": "FLD_1" }
                        ]
                    }))
                }),
            )
            .route(
                "/folder/list",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    match q.get("id").map(String::as_str) {
                        Some("FLD_1") => Json(serde_json::json!({
                            "status": "success",
                            "content": [
                                { "id": "FLD_2", "name": "Extras", "type": "folder" },
                                { "id": "F1", "name": "main.mkv", "type": "file", "size": 9000, "link": "https://cdn.pm.example/main.mkv" }
                            ]
                        })),
                        _ => Json(serde_json::json!({
                            "status": "success",
                            "content": [
                                { "id": "F2", "name": "trailer.mkv", "type": "file", "size": 300, "link": "https://cdn.pm.example/trailer.mkv" }
                            ]
                        })),
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let http =
            HttpClient::with_standard(reqwest::Client::new(), Arc::new(CookieJar::default()))
                .unwrap();
        let pm = PremiumizeProvider::with_base_url(http, "pm_key", format!("http://{addr}"));

        // Cached magnet hits /transfer/directdl fast-path
        let cached_job = pm
            .submit_magnet("magnet:?xt=urn:btih:CACHEDHASH0000000000000000000000000000")
            .await
            .unwrap();
        match pm.poll_torrent(&cached_job.job_id).await.unwrap() {
            DebridTorrentStatus::Ready(files) => {
                assert_eq!(files.len(), 2);
                assert_eq!(files[0].filename.as_deref(), Some("ep1.mkv"));
                assert_eq!(files[1].size, Some(2000));
            }
            other => panic!("expected cached Ready, got {other:?}"),
        }

        // Uncached magnet falls back to /transfer/create and polls /transfer/list
        let mag_job = pm
            .submit_magnet("magnet:?xt=urn:btih:SLOWTORRENT00000000000000000000000000000")
            .await
            .unwrap();
        assert_eq!(mag_job.job_id, "TR_MAG");
        match pm.poll_torrent("TR_MAG").await.unwrap() {
            DebridTorrentStatus::Downloading(pct) => assert!((pct - 40.0).abs() < 0.01),
            other => panic!("expected Downloading(40.0), got {other:?}"),
        }

        // .torrent file upload + finished folder recursion
        let file_job = pm
            .submit_torrent_bytes(b"d8:announce4:test4:infode", "movie.torrent")
            .await
            .unwrap();
        assert_eq!(file_job.job_id, "TR_FILE");
        match pm.poll_torrent("TR_FILE").await.unwrap() {
            DebridTorrentStatus::Ready(files) => {
                assert_eq!(files.len(), 2);
                assert!(files
                    .iter()
                    .any(|f| f.filename.as_deref() == Some("main.mkv")));
                assert!(files
                    .iter()
                    .any(|f| f.filename.as_deref() == Some("trailer.mkv")));
            }
            other => panic!("expected Ready from folder/list, got {other:?}"),
        }
    }
}
