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

const DEFAULT_BASE_URL: &str = "https://api.real-debrid.com/rest/1.0";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub struct RealDebridProvider {
    http: HttpClient,
    api_key: String,
    base_url: String,
    hosts_cache: HostsCache,
}

impl RealDebridProvider {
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

    async fn select_all_files(&self, torrent_id: &str) -> CoreResult<()> {
        let endpoint = format!("{}/torrents/selectFiles/{torrent_id}", self.base_url);
        let url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .post(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .form_pairs(&[("files", "all")])
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("Real-Debrid /torrents/selectFiles failed", e))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(self.parse_http_error(resp, status).await);
        }
        Ok(())
    }

    fn redact_err(&self, context: &str, err: CoreError) -> CoreError {
        CoreError::Protocol(format!(
            "{context}: {}",
            redact_api_key(&err.to_string(), &self.api_key)
        ))
    }

    async fn parse_http_error(
        &self,
        resp: crate::http::HttpResponse,
        status: reqwest::StatusCode,
    ) -> CoreError {
        let body = resp.text().await.unwrap_or_default();
        if let Ok(e) = serde_json::from_str::<RdErrorResponse>(&body) {
            let msg = match (e.error, e.error_code) {
                (Some(m), Some(c)) => format!("Real-Debrid error {c}: {m}"),
                (Some(m), None) => format!("Real-Debrid error: {m}"),
                _ => format!("Real-Debrid HTTP {status}"),
            };
            return CoreError::Protocol(redact_api_key(&msg, &self.api_key));
        }
        CoreError::Protocol(format!("Real-Debrid HTTP {status}"))
    }
}

#[derive(Debug, Deserialize)]
struct RdUnrestrictResponse {
    download: String,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    filesize: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RdErrorResponse {
    error: Option<String>,
    error_code: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RdTorrentAddResponse {
    id: String,
}

#[derive(Debug, Deserialize)]
struct RdTorrentInfoResponse {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    progress: Option<f32>,
    #[serde(default)]
    links: Vec<String>,
}

#[async_trait]
impl DebridProvider for RealDebridProvider {
    fn name(&self) -> &'static str {
        "Real-Debrid"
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
            .map_err(|e| self.redact_err("Real-Debrid /hosts/domains failed", e))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "Real-Debrid /hosts/domains returned HTTP {status}"
            )));
        }

        let domains: Vec<String> = resp.json().await?;
        let set: HashSet<String> = domains
            .into_iter()
            .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();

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
        let endpoint = format!("{}/unrestrict/link", self.base_url);
        let req_url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .post(req_url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .form_pairs(&[("link", url)])
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("Real-Debrid /unrestrict/link failed", e))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(self.parse_http_error(resp, status).await);
        }

        let parsed: RdUnrestrictResponse = resp.json().await?;
        if parsed.download.trim().is_empty() {
            return Err(CoreError::Protocol(
                "Real-Debrid returned empty download URL".to_string(),
            ));
        }

        Ok(UnrestrictedLink {
            direct_url: parsed.download,
            filename: parsed.filename.filter(|s| !s.trim().is_empty()),
            total_bytes: parsed.filesize.filter(|&n| n > 0),
            provider: self.name(),
        })
    }

    fn supports_torrents(&self) -> bool {
        true
    }

    async fn submit_magnet(&self, magnet: &str) -> CoreResult<DebridTorrentJob> {
        let endpoint = format!("{}/torrents/addMagnet", self.base_url);
        let url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .post(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .form_pairs(&[("magnet", magnet)])
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("Real-Debrid /torrents/addMagnet failed", e))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(self.parse_http_error(resp, status).await);
        }

        let added: RdTorrentAddResponse = resp.json().await?;
        if added.id.trim().is_empty() {
            return Err(CoreError::Protocol(
                "Real-Debrid returned empty torrent ID".to_string(),
            ));
        }

        let _ = self.select_all_files(&added.id).await;

        Ok(DebridTorrentJob {
            provider: self.name().to_string(),
            job_id: added.id,
            name: extract_magnet_name(magnet),
        })
    }

    async fn submit_torrent_bytes(
        &self,
        bytes: &[u8],
        filename: &str,
    ) -> CoreResult<DebridTorrentJob> {
        let endpoint = format!("{}/torrents/addTorrent", self.base_url);
        let url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .put(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .header("Content-Type", "application/x-bittorrent")
            .body(bytes.to_vec())
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| self.redact_err("Real-Debrid /torrents/addTorrent failed", e))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(self.parse_http_error(resp, status).await);
        }

        let added: RdTorrentAddResponse = resp.json().await?;
        if added.id.trim().is_empty() {
            return Err(CoreError::Protocol(
                "Real-Debrid returned empty torrent ID".to_string(),
            ));
        }

        let _ = self.select_all_files(&added.id).await;

        Ok(DebridTorrentJob {
            provider: self.name().to_string(),
            job_id: added.id,
            name: Some(filename.to_string()).filter(|s| !s.trim().is_empty()),
        })
    }

    async fn poll_torrent(&self, job_id: &str) -> CoreResult<DebridTorrentStatus> {
        let endpoint = format!("{}/torrents/info/{job_id}", self.base_url);
        let url = Url::parse(&endpoint)?;
        let resp = self
            .http
            .get(url)
            .without_cookies()
            .without_proxy()
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| self.redact_err("Real-Debrid /torrents/info failed", e))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(self.parse_http_error(resp, status).await);
        }

        let info: RdTorrentInfoResponse = resp.json().await?;
        let state = info.status.trim().to_ascii_lowercase();
        match state.as_str() {
            "downloaded" => {
                if info.links.is_empty() {
                    return Ok(DebridTorrentStatus::Failed(
                        "Real-Debrid torrent completed with no downloadable links".to_string(),
                    ));
                }
                let mut resolved = Vec::with_capacity(info.links.len());
                for raw_link in info.links {
                    let unrestricted = self.unrestrict(&raw_link).await?;
                    resolved.push(ResolvedTorrentFile {
                        url: unrestricted.direct_url,
                        filename: unrestricted.filename.or_else(|| info.filename.clone()),
                        size: unrestricted.total_bytes,
                    });
                }
                Ok(DebridTorrentStatus::Ready(resolved))
            }
            "magnet_error" | "error" | "virus" | "dead" => Ok(DebridTorrentStatus::Failed(
                format!("Real-Debrid torrent failed ({state})"),
            )),
            "waiting_files_selection" => {
                let _ = self.select_all_files(job_id).await;
                Ok(DebridTorrentStatus::Queued)
            }
            "magnet_conversion" | "queued" => Ok(DebridTorrentStatus::Queued),
            _ => Ok(DebridTorrentStatus::Downloading(
                info.progress.unwrap_or(0.0).clamp(0.0, 100.0),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Path;
    use axum::http::{header, HeaderMap, StatusCode};
    use axum::routing::{get, post, put};
    use axum::{Form, Json, Router};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn real_debrid_magnet_torrent_submit_and_poll_work() {
        let state_selected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let selected_flag = Arc::clone(&state_selected);
        let addr_holder = Arc::new(RwLock::new(String::new()));
        let addr_ref = Arc::clone(&addr_holder);

        let app = Router::new()
            .route(
                "/torrents/addMagnet",
                post(|headers: HeaderMap, Form(params): Form<Vec<(String, String)>>| async move {
                    assert_eq!(
                        headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()),
                        Some("Bearer rd_secret")
                    );
                    assert!(params.iter().any(|(k, v)| k == "magnet" && v.starts_with("magnet:?")));
                    Json(serde_json::json!({ "id": "RDJOB1" }))
                }),
            )
            .route(
                "/torrents/addTorrent",
                put(|body: axum::body::Bytes| async move {
                    assert!(body.starts_with(b"d8:announce"));
                    Json(serde_json::json!({ "id": "RDJOB2" }))
                }),
            )
            .route(
                "/torrents/selectFiles/{id}",
                post(move |Path(_id): Path<String>, Form(params): Form<Vec<(String, String)>>| {
                    let flag = Arc::clone(&selected_flag);
                    async move {
                        assert!(params.iter().any(|(k, v)| k == "files" && v == "all"));
                        flag.store(true, std::sync::atomic::Ordering::Release);
                        StatusCode::NO_CONTENT
                    }
                }),
            )
            .route(
                "/torrents/info/{id}",
                get(move |Path(id): Path<String>| {
                    let base = addr_ref.clone();
                    async move {
                        let host = base.read().unwrap().clone();
                        match id.as_str() {
                            "RDJOB1" => Json(serde_json::json!({
                                "id": "RDJOB1",
                                "filename": "Linux.ISO",
                                "status": "downloaded",
                                "progress": 100.0,
                                "links": ["https://real-debrid.com/d/FILE1", "https://real-debrid.com/d/FILE2"]
                            })),
                            "RDJOB2" => Json(serde_json::json!({
                                "id": "RDJOB2",
                                "status": "downloading",
                                "progress": 42.5,
                                "links": []
                            })),
                            "RDDEAD" => Json(serde_json::json!({
                                "id": "RDDEAD",
                                "status": "dead",
                                "links": []
                            })),
                            _ => Json(serde_json::json!({
                                "id": host,
                                "status": "queued",
                                "links": []
                            })),
                        }
                    }
                }),
            )
            .route(
                "/unrestrict/link",
                post(|Form(params): Form<Vec<(String, String)>>| async move {
                    let raw = params
                        .into_iter()
                        .find(|(k, _)| k == "link")
                        .map(|(_, v)| v)
                        .unwrap_or_default();
                    let name = if raw.ends_with("FILE1") {
                        "part1.bin"
                    } else {
                        "part2.bin"
                    };
                    Json(serde_json::json!({
                        "download": format!("https://cdn.rd.example/{name}"),
                        "filename": name,
                        "filesize": 2048
                    }))
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        *addr_holder.write().unwrap() = addr.to_string();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let provider = RealDebridProvider::with_base_url(
            reqwest::Client::new(),
            "rd_secret",
            format!("http://{addr}"),
        );
        assert!(provider.supports_torrents());

        let job = provider
            .submit_magnet(
                "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Ubuntu+ISO",
            )
            .await
            .unwrap();
        assert_eq!(job.job_id, "RDJOB1");
        assert_eq!(job.name.as_deref(), Some("Ubuntu ISO"));
        assert!(state_selected.load(std::sync::atomic::Ordering::Acquire));

        let torrent_job = provider
            .submit_torrent_bytes(b"d8:announce4:test4:infode", "ubuntu.torrent")
            .await
            .unwrap();
        assert_eq!(torrent_job.job_id, "RDJOB2");

        match provider.poll_torrent("RDJOB2").await.unwrap() {
            DebridTorrentStatus::Downloading(pct) => assert!((pct - 42.5).abs() < 0.01),
            other => panic!("expected Downloading, got {other:?}"),
        }
        assert!(matches!(
            provider.poll_torrent("RDDEAD").await.unwrap(),
            DebridTorrentStatus::Failed(_)
        ));
        match provider.poll_torrent("RDJOB1").await.unwrap() {
            DebridTorrentStatus::Ready(files) => {
                assert_eq!(files.len(), 2);
                assert_eq!(files[0].url, "https://cdn.rd.example/part1.bin");
                assert_eq!(files[0].filename.as_deref(), Some("part1.bin"));
                assert_eq!(files[1].size, Some(2048));
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }
}
