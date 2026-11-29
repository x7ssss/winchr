use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;

use crate::debrid::{host_matches, DebridProvider, UnrestrictedLink};
use crate::error::{CoreError, CoreResult};

const DEFAULT_BASE_URL: &str = "https://api.torbox.dev/v1/api";
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type HostsCache = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub struct TorBoxProvider {
    client: reqwest::Client,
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
        Self {
            client,
            api_key: api_key.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            hosts_cache: Arc::new(RwLock::new(None)),
        }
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
        let resp = self
            .client
            .get(&endpoint)
            .bearer_auth(&self.api_key)
            .timeout(Duration::from_secs(15))
            .send()
            .await?;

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
        let create_resp = self
            .client
            .post(&create_endpoint)
            .bearer_auth(&self.api_key)
            .form(&[("link", url)])
            .timeout(Duration::from_secs(20))
            .send()
            .await?;

        let create_status = create_resp.status();
        if !create_status.is_success() {
            let msg = match create_resp
                .json::<TorBoxEnvelope<serde_json::Value>>()
                .await
            {
                Ok(e) => e
                    .detail
                    .or(e.error)
                    .unwrap_or_else(|| format!("TorBox HTTP {create_status}")),
                Err(_) => format!("TorBox HTTP {create_status}"),
            };
            return Err(CoreError::Protocol(msg));
        }

        let created: TorBoxEnvelope<TorBoxCreateData> = create_resp.json().await?;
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
        let dl_resp = self
            .client
            .get(&req_endpoint)
            .query(&[
                ("token", self.api_key.as_str()),
                ("web_id", &create_data.webdl_id.to_string()),
            ])
            .timeout(Duration::from_secs(20))
            .send()
            .await?;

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
}
