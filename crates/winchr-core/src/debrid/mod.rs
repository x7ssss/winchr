pub mod alldebrid;
pub mod debrid_link;
pub mod offcloud;
pub mod premiumize;
pub mod real_debrid;
pub mod torbox;

use std::collections::HashSet;

use async_trait::async_trait;
use url::Url;

use crate::error::{CoreError, CoreResult};
pub use crate::models::{DebridTorrentJob, DebridTorrentStatus, ResolvedTorrentFile};

pub use alldebrid::AllDebridProvider;
pub use debrid_link::DebridLinkProvider;
pub use offcloud::OffcloudProvider;
pub use premiumize::PremiumizeProvider;
pub use real_debrid::RealDebridProvider;
pub use torbox::TorBoxProvider;

pub const DEFAULT_DEBRID_PRIORITY: &str =
    "real_debrid,torbox,alldebrid,premiumize,offcloud,debrid_link";

pub const ALL_DEBRID_PROVIDERS: &[&str] = &[
    "real_debrid",
    "torbox",
    "alldebrid",
    "premiumize",
    "offcloud",
    "debrid_link",
];

pub fn normalize_debrid_id(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "real_debrid" | "real-debrid" | "realdebrid" | "rd" => Some("real_debrid"),
        "torbox" | "tor_box" | "tor-box" | "tb" => Some("torbox"),
        "alldebrid" | "all_debrid" | "all-debrid" | "ad" => Some("alldebrid"),
        "premiumize" | "premiumize.me" | "pm" => Some("premiumize"),
        "offcloud" | "offcloud.com" | "oc" => Some("offcloud"),
        "debrid_link" | "debrid-link" | "debridlink" | "debrid-link.com" | "dl" => {
            Some("debrid_link")
        }
        _ => None,
    }
}

pub fn debrid_display_name(provider_id: &str) -> &'static str {
    match normalize_debrid_id(provider_id) {
        Some("real_debrid") => "Real-Debrid",
        Some("torbox") => "TorBox",
        Some("alldebrid") => "AllDebrid",
        Some("premiumize") => "Premiumize",
        Some("offcloud") => "Offcloud",
        Some("debrid_link") => "Debrid-Link",
        _ => "Unknown",
    }
}

pub fn parse_debrid_priority(raw: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for token in raw.split(|c| c == ',' || char::is_whitespace(c)) {
        if let Some(canonical) = normalize_debrid_id(token) {
            if !out.contains(&canonical) {
                out.push(canonical);
            }
        }
    }
    if out.is_empty() {
        ALL_DEBRID_PROVIDERS.to_vec()
    } else {
        out
    }
}

pub fn format_debrid_priority(raw: &str) -> String {
    parse_debrid_priority(raw).join(",")
}

#[derive(Debug, Clone)]
pub struct UnrestrictedLink {
    pub direct_url: String,
    pub filename: Option<String>,
    pub total_bytes: Option<u64>,
    pub provider: &'static str,
}

#[async_trait]
pub trait DebridProvider: Send + Sync {
    fn name(&self) -> &'static str;
    async fn refresh_hosts(&self) -> CoreResult<()>;
    fn supports_host(&self, host: &str) -> bool;
    async fn unrestrict(&self, url: &str) -> CoreResult<UnrestrictedLink>;

    fn supports_torrents(&self) -> bool {
        false
    }

    async fn submit_magnet(&self, _magnet: &str) -> CoreResult<DebridTorrentJob> {
        Err(CoreError::InvalidState(format!(
            "{} does not support magnet resolution",
            self.name()
        )))
    }

    async fn submit_torrent_bytes(
        &self,
        _bytes: &[u8],
        _filename: &str,
    ) -> CoreResult<DebridTorrentJob> {
        Err(CoreError::InvalidState(format!(
            "{} does not support .torrent resolution",
            self.name()
        )))
    }

    async fn poll_torrent(&self, _job_id: &str) -> CoreResult<DebridTorrentStatus> {
        Err(CoreError::InvalidState(format!(
            "{} does not support torrent polling",
            self.name()
        )))
    }
}

pub fn is_magnet_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 8 || !trimmed[..7].eq_ignore_ascii_case("magnet:") {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    parsed.scheme() == "magnet"
        && parsed.query_pairs().any(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            (lower == "xt" || lower.starts_with("xt.")) && !v.trim().is_empty()
        })
}

pub fn extract_magnet_name(magnet: &str) -> Option<String> {
    let parsed = Url::parse(magnet.trim()).ok()?;
    for (k, v) in parsed.query_pairs() {
        if k == "dn" {
            let clean = v.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

pub(crate) fn host_matches(host: &str, supported_domains: &HashSet<String>) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }

    let mut candidate = normalized.as_str();
    loop {
        if supported_domains.contains(candidate) {
            return true;
        }
        match candidate.split_once('.') {
            Some((_, rest)) if !rest.is_empty() => candidate = rest,
            _ => return false,
        }
    }
}

pub(crate) fn insert_normalized_domains(
    set: &mut HashSet<String>,
    domains: impl IntoIterator<Item = String>,
) {
    for raw in domains {
        let normalized = raw
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !normalized.is_empty() {
            set.insert(normalized);
        }
    }
}

pub(crate) fn redact_api_key(text: &str, api_key: &str) -> String {
    let mut out = text.to_string();
    let trimmed = api_key.trim();
    if !trimmed.is_empty() {
        out = out.replace(trimmed, "[REDACTED]");
        let encoded: String = url::form_urlencoded::byte_serialize(trimmed.as_bytes()).collect();
        if !encoded.is_empty() && encoded != trimmed {
            out = out.replace(&encoded, "[REDACTED]");
        }
    }

    for param in [
        "?key=", "&key=", "?apikey=", "&apikey=", "?token=", "&token=",
    ] {
        let mut start_search = 0;
        while let Some(rel) = out[start_search..].find(param) {
            let val_start = start_search + rel + param.len();
            let val_end = out[val_start..]
                .find(|c: char| c == '&' || c.is_whitespace() || c == ')' || c == '"' || c == '\'')
                .map(|off| val_start + off)
                .unwrap_or(out.len());
            if val_end > val_start {
                out.replace_range(val_start..val_end, "[REDACTED]");
                start_search = val_start + "[REDACTED]".len();
            } else {
                start_search = val_start;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_all_six_debrid_providers_and_redacts_secrets() {
        assert_eq!(normalize_debrid_id("pm"), Some("premiumize"));
        assert_eq!(normalize_debrid_id("Premiumize"), Some("premiumize"));
        assert_eq!(normalize_debrid_id("offcloud"), Some("offcloud"));
        assert_eq!(normalize_debrid_id("Debrid-Link"), Some("debrid_link"));
        assert_eq!(normalize_debrid_id("debridlink"), Some("debrid_link"));
        assert_eq!(
            parse_debrid_priority("premiumize, offcloud, debrid-link"),
            vec!["premiumize", "offcloud", "debrid_link"]
        );

        let raw_err = "error sending request for url (https://offcloud.com/api/instant?key=super_secret_abc+1): timeout";
        let redacted = redact_api_key(raw_err, "super_secret_abc+1");
        assert!(!redacted.contains("super_secret_abc"));
        assert!(redacted.contains("[REDACTED]"));
    }
}
