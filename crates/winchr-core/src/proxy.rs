use std::collections::HashSet;
use std::fmt;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use url::Url;

use crate::error::{CoreError, CoreResult};

pub const DEFAULT_PROXY_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct ProxyEntry {
    raw_url: String,
    redacted_label: String,
    username: Option<String>,
    password: Option<String>,
    cooldown_until: Option<Instant>,
}

impl fmt::Debug for ProxyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyEntry")
            .field("url", &self.redacted_label)
            .field("cooling_down", &self.cooldown_until.is_some())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct SelectedProxy {
    pub index: usize,
    raw_url: String,
    pub redacted_label: String,
}

impl SelectedProxy {
    pub fn as_url_str(&self) -> &str {
        &self.raw_url
    }
}

#[derive(Default)]
struct ProxyPoolState {
    entries: Vec<ProxyEntry>,
    cursor: usize,
}

pub struct ProxyPool {
    cooldown: Duration,
    state: RwLock<ProxyPoolState>,
}

impl fmt::Debug for ProxyPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.read().ok();
        f.debug_struct("ProxyPool")
            .field(
                "count",
                &state.as_ref().map(|s| s.entries.len()).unwrap_or(0),
            )
            .field("healthy", &self.healthy_count())
            .field("cooldown_secs", &self.cooldown.as_secs())
            .finish()
    }
}

impl ProxyPool {
    pub fn empty() -> Self {
        Self {
            cooldown: DEFAULT_PROXY_COOLDOWN,
            state: RwLock::new(ProxyPoolState::default()),
        }
    }

    pub fn new(raw_list: &str) -> CoreResult<Self> {
        Self::with_cooldown(raw_list, DEFAULT_PROXY_COOLDOWN)
    }

    pub fn with_cooldown(raw_list: &str, cooldown: Duration) -> CoreResult<Self> {
        let entries = parse_entries(raw_list)?;
        Ok(Self {
            cooldown,
            state: RwLock::new(ProxyPoolState { entries, cursor: 0 }),
        })
    }

    pub fn update_from_list(&self, raw_list: &str) -> CoreResult<usize> {
        let entries = parse_entries(raw_list)?;
        let count = entries.len();
        if let Ok(mut guard) = self.state.write() {
            guard.entries = entries;
            guard.cursor = 0;
        }
        Ok(count)
    }

    pub fn len(&self) -> usize {
        self.state.read().map(|g| g.entries.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn healthy_count(&self) -> usize {
        let now = Instant::now();
        self.state
            .read()
            .map(|g| {
                g.entries
                    .iter()
                    .filter(|e| e.cooldown_until.is_none_or(|until| now >= until))
                    .count()
            })
            .unwrap_or(0)
    }

    pub fn acquire_healthy(&self) -> Option<SelectedProxy> {
        let mut guard = self.state.write().ok()?;
        let len = guard.entries.len();
        if len == 0 {
            return None;
        }

        let now = Instant::now();
        for offset in 0..len {
            let idx = (guard.cursor + offset) % len;
            let entry = &mut guard.entries[idx];
            if let Some(until) = entry.cooldown_until {
                if now < until {
                    continue;
                }
                entry.cooldown_until = None;
            }
            let selected = SelectedProxy {
                index: idx,
                raw_url: entry.raw_url.clone(),
                redacted_label: entry.redacted_label.clone(),
            };
            guard.cursor = (idx + 1) % len;
            return Some(selected);
        }

        None
    }

    pub fn mark_cooldown(&self, index: usize) {
        if let Ok(mut guard) = self.state.write() {
            if let Some(entry) = guard.entries.get_mut(index) {
                entry.cooldown_until = Some(Instant::now() + self.cooldown);
            }
        }
    }

    pub fn clear_cooldowns(&self) {
        if let Ok(mut guard) = self.state.write() {
            for entry in &mut guard.entries {
                entry.cooldown_until = None;
            }
        }
    }

    pub fn redact_credentials(&self, text: &str) -> String {
        let mut out = redact_proxy_urls_in_text(text);
        if let Ok(guard) = self.state.read() {
            for entry in &guard.entries {
                if entry.raw_url != entry.redacted_label {
                    out = out.replace(&entry.raw_url, &entry.redacted_label);
                }
                for secret in [entry.username.as_deref(), entry.password.as_deref()]
                    .into_iter()
                    .flatten()
                {
                    if !secret.is_empty() {
                        out = out.replace(secret, "[REDACTED]");
                        let encoded: String =
                            url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
                        if !encoded.is_empty() && encoded != secret {
                            out = out.replace(&encoded, "[REDACTED]");
                        }
                    }
                }
            }
        }
        out
    }
}

pub fn parse_proxy_list(raw_list: &str) -> CoreResult<Vec<String>> {
    Ok(parse_entries(raw_list)?
        .into_iter()
        .map(|e| e.raw_url)
        .collect())
}

pub fn redact_url_userinfo(url: &Url) -> String {
    let mut cloned = url.clone();
    let had_creds = !cloned.username().is_empty() || cloned.password().is_some();
    if had_creds {
        let _ = cloned.set_username("REDACTED");
        let _ = cloned.set_password(None);
    }
    cloned.to_string()
}

pub fn redact_proxy_urls_in_text(text: &str) -> String {
    let mut out = text.to_string();
    for scheme in ["http://", "https://", "socks5://", "socks5h://"] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find(scheme) {
            let start = search_from + rel;
            let after_scheme = start + scheme.len();
            let token_end = out[after_scheme..]
                .find(|c: char| c.is_whitespace() || matches!(c, ')' | '"' | '\'' | '>' | ','))
                .map(|off| after_scheme + off)
                .unwrap_or(out.len());
            let segment = &out[after_scheme..token_end];
            if let Some(at_rel) = segment.find('@') {
                if !segment[..at_rel].is_empty() {
                    let cred_end = after_scheme + at_rel;
                    out.replace_range(after_scheme..cred_end, "[REDACTED]");
                    search_from = after_scheme + "[REDACTED]@".len();
                    continue;
                }
            }
            search_from = after_scheme;
        }
    }
    out
}

fn parse_entries(raw_list: &str) -> CoreResult<Vec<ProxyEntry>> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for (idx, line) in raw_list.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parsed = Url::parse(trimmed).map_err(|e| {
            CoreError::InvalidInput(format!("invalid proxy on line {}: {e}", idx + 1))
        })?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https" | "socks5" | "socks5h") {
            return Err(CoreError::InvalidInput(format!(
                "unsupported proxy scheme '{}' on line {} (expected http, https, socks5, or socks5h)",
                parsed.scheme(),
                idx + 1
            )));
        }
        if parsed.host_str().is_none_or(|h| h.trim().is_empty()) {
            return Err(CoreError::InvalidInput(format!(
                "proxy on line {} is missing host",
                idx + 1
            )));
        }

        let canonical = parsed.to_string();
        if !seen.insert(canonical.clone()) {
            continue;
        }
        let username = if parsed.username().is_empty() {
            None
        } else {
            Some(parsed.username().to_string())
        };
        let password = parsed.password().map(str::to_string);
        entries.push(ProxyEntry {
            raw_url: canonical,
            redacted_label: redact_url_userinfo(&parsed),
            username,
            password,
            cooldown_until: None,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_schemes_rotates_and_respects_cooldown() {
        let pool = ProxyPool::with_cooldown(
            "# comment\nhttp://u1:p1@127.0.0.1:8001\nsocks5://127.0.0.1:8002\nhttps://127.0.0.1:8003\n",
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(pool.len(), 3);
        assert_eq!(pool.healthy_count(), 3);

        let first = pool.acquire_healthy().unwrap();
        assert_eq!(first.index, 0);
        assert_eq!(first.redacted_label, "http://REDACTED@127.0.0.1:8001/");
        assert!(!format!("{pool:?}").contains("p1"));
        assert!(!format!("{pool:?}").contains("u1"));

        let second = pool.acquire_healthy().unwrap();
        assert_eq!(second.index, 1);

        // Cooldown index 1 -> next acquires 2 then 0, skipping 1
        pool.mark_cooldown(1);
        assert_eq!(pool.healthy_count(), 2);
        assert_eq!(pool.acquire_healthy().unwrap().index, 2);
        assert_eq!(pool.acquire_healthy().unwrap().index, 0);
        assert_eq!(pool.acquire_healthy().unwrap().index, 2);

        // Cooldown remaining healthy proxies -> returns None cleanly
        pool.mark_cooldown(0);
        pool.mark_cooldown(2);
        assert_eq!(pool.healthy_count(), 0);
        assert!(pool.acquire_healthy().is_none());

        // Unsupported proxy scheme fails cleanly
        assert!(ProxyPool::new("ftp://127.0.0.1:21").is_err());

        // Redaction hides userinfo both via URL parser and raw pattern
        let raw_msg = "connect error via http://u1:p1@127.0.0.1:8001/ (proxy timeout)";
        let scrubbed = pool.redact_credentials(raw_msg);
        assert!(!scrubbed.contains("u1"));
        assert!(!scrubbed.contains("p1"));
        assert!(scrubbed.contains("REDACTED"));
    }
}
