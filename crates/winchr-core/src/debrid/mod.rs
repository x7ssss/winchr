pub mod alldebrid;
pub mod real_debrid;
pub mod torbox;

use std::collections::HashSet;

use async_trait::async_trait;

use crate::error::CoreResult;

pub use alldebrid::AllDebridProvider;
pub use real_debrid::RealDebridProvider;
pub use torbox::TorBoxProvider;

pub const DEFAULT_DEBRID_PRIORITY: &str = "real_debrid,torbox,alldebrid";

pub fn normalize_debrid_id(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "real_debrid" | "real-debrid" | "realdebrid" | "rd" => Some("real_debrid"),
        "torbox" | "tor_box" | "tor-box" | "tb" => Some("torbox"),
        "alldebrid" | "all_debrid" | "all-debrid" | "ad" => Some("alldebrid"),
        _ => None,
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
        vec!["real_debrid", "torbox", "alldebrid"]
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
