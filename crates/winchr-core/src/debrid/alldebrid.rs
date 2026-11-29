use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;

use crate::debrid::{host_matches, DebridProvider, UnrestrictedLink};
use crate::error::{CoreError, CoreResult};

const DEFAULT_BASE_URL: &str = "https://api.alldebrid.com/v4";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub struct AllDebridProvider {
    client: reqwest::Client,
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
        Self {
            client,
            api_key: api_key.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            hosts_cache: Arc::new(RwLock::new(None)),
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
        let resp = self
            .client
            .get(&endpoint)
            .query(&[("agent", "winchr")])
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(15))
            .send()
            .await?;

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
        let resp = self
            .client
            .post(&endpoint)
            .bearer_auth(&self.api_key)
            .form(&[("agent", "winchr"), ("link", url)])
            .timeout(Duration::from_secs(20))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let msg = match resp.json::<AdEnvelope<serde_json::Value>>().await {
                Ok(env) => env
                    .error
                    .map(AdErrorDetail::format_message)
                    .unwrap_or_else(|| format!("AllDebrid HTTP {status}")),
                Err(_) => format!("AllDebrid HTTP {status}"),
            };
            return Err(CoreError::Protocol(msg));
        }

        let env: AdEnvelope<AdUnlockData> = resp.json().await?;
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
}
