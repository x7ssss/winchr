use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;

use crate::debrid::{host_matches, DebridProvider, UnrestrictedLink};
use crate::error::{CoreError, CoreResult};

const DEFAULT_BASE_URL: &str = "https://api.real-debrid.com/rest/1.0";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub struct RealDebridProvider {
    client: reqwest::Client,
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
        Self {
            client,
            api_key: api_key.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            hosts_cache: Arc::new(RwLock::new(None)),
        }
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
        let resp = self
            .client
            .get(&endpoint)
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(15))
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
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
        let resp = self
            .client
            .post(&endpoint)
            .bearer_auth(&self.api_key)
            .form(&[("link", url)])
            .timeout(Duration::from_secs(20))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let err_msg = match resp.json::<RdErrorResponse>().await {
                Ok(e) => match (e.error, e.error_code) {
                    (Some(msg), Some(code)) => format!("Real-Debrid error {code}: {msg}"),
                    (Some(msg), None) => format!("Real-Debrid error: {msg}"),
                    _ => format!("Real-Debrid HTTP {status}"),
                },
                Err(_) => format!("Real-Debrid HTTP {status}"),
            };
            return Err(CoreError::Protocol(err_msg));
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
}
