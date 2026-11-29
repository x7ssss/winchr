use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use url::Url;
use uuid::Uuid;

use crate::models::CookieRecord;

#[derive(Debug, Default)]
pub struct CookieJar {
    records: RwLock<Vec<CookieRecord>>,
}

impl CookieJar {
    pub fn new(records: Vec<CookieRecord>) -> Self {
        Self {
            records: RwLock::new(records),
        }
    }

    pub fn replace(&self, records: Vec<CookieRecord>) {
        if let Ok(mut guard) = self.records.write() {
            *guard = records;
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.records.write() {
            guard.clear();
        }
    }

    pub fn len(&self) -> usize {
        self.records.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn cookies_for_url(&self, url: &Url) -> Option<String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.cookies_for_url_at(url, now)
    }

    pub fn cookies_for_url_at(&self, url: &Url, now_secs: i64) -> Option<String> {
        let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
        let req_path = if url.path().is_empty() {
            "/"
        } else {
            url.path()
        };
        let is_https = url.scheme().eq_ignore_ascii_case("https");

        let guard = self.records.read().ok()?;
        let mut matches: Vec<&CookieRecord> = guard
            .iter()
            .filter(|c| {
                if c.expires > 0 && c.expires <= now_secs {
                    return false;
                }
                if c.secure && !is_https {
                    return false;
                }
                if !domain_matches(&host, &c.domain, c.include_subdomains) {
                    return false;
                }
                path_matches(req_path, &c.path)
            })
            .collect();

        if matches.is_empty() {
            return None;
        }

        // Longest matching path first per RFC 6265.
        matches.sort_by_key(|a| std::cmp::Reverse(a.path.len()));

        let header = matches
            .into_iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ");

        Some(header)
    }

    pub fn export_netscape_for_url(&self, url: &Url) -> Option<String> {
        let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let guard = self.records.read().ok()?;
        let matching: Vec<&CookieRecord> = guard
            .iter()
            .filter(|c| {
                if c.expires > 0 && c.expires <= now {
                    return false;
                }
                domain_matches(&host, &c.domain, c.include_subdomains)
            })
            .collect();

        if matching.is_empty() {
            return None;
        }

        let mut out = String::from("# Netscape HTTP Cookie File\n");
        for c in matching {
            let flag = if c.include_subdomains {
                "TRUE"
            } else {
                "FALSE"
            };
            let secure = if c.secure { "TRUE" } else { "FALSE" };
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                c.domain, flag, c.path, secure, c.expires, c.name, c.value
            ));
        }
        Some(out)
    }
}

pub fn parse_netscape_cookies(content: &str) -> Vec<CookieRecord> {
    let mut deduped: HashMap<(String, String, String), CookieRecord> = HashMap::new();

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let effective = if let Some(rest) = strip_httponly_prefix(line) {
            rest
        } else if trimmed.starts_with('#') {
            continue;
        } else {
            line
        };

        let fields: Vec<&str> = effective.splitn(7, '\t').collect();
        if fields.len() != 7 {
            continue;
        }

        let raw_domain = fields[0].trim();
        let domain = raw_domain.to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }

        let flag_subdomains = fields[1].trim().eq_ignore_ascii_case("TRUE");
        let include_subdomains = flag_subdomains || domain.starts_with('.');

        let path_raw = fields[2].trim();
        let path = if path_raw.is_empty() {
            "/".to_string()
        } else {
            path_raw.to_string()
        };

        let secure = fields[3].trim().eq_ignore_ascii_case("TRUE");
        let Ok(expires) = fields[4].trim().parse::<i64>() else {
            continue;
        };

        let name = fields[5].trim().to_string();
        if name.is_empty() {
            continue;
        }

        let value = fields[6].to_string();

        let key = (domain.clone(), path.clone(), name.clone());
        deduped.insert(
            key,
            CookieRecord {
                id: Uuid::new_v4().to_string(),
                domain,
                include_subdomains,
                path,
                secure,
                expires,
                name,
                value,
            },
        );
    }

    deduped.into_values().collect()
}

fn strip_httponly_prefix(line: &str) -> Option<&str> {
    let prefix = "#HttpOnly_";
    if line.len() >= prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&line[prefix.len()..])
    } else {
        None
    }
}

fn domain_matches(req_host: &str, cookie_domain: &str, include_subdomains: bool) -> bool {
    let normalized = cookie_domain
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }

    if req_host == normalized {
        return true;
    }

    if include_subdomains || cookie_domain.starts_with('.') {
        req_host.len() > normalized.len()
            && req_host.ends_with(&normalized)
            && req_host.as_bytes()[req_host.len() - normalized.len() - 1] == b'.'
    } else {
        false
    }
}

fn path_matches(req_path: &str, cookie_path: &str) -> bool {
    if cookie_path.is_empty() || cookie_path == "/" {
        return req_path.starts_with('/');
    }
    if req_path == cookie_path {
        return true;
    }
    if let Some(rest) = req_path.strip_prefix(cookie_path) {
        cookie_path.ends_with('/') || rest.starts_with('/')
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_netscape_cookies_skips_comments_and_handles_httponly() {
        let sample = "\
# Netscape HTTP Cookie File
# https://curl.se/docs/http-cookies.html

.archive.org\tTRUE\t/\tTRUE\t1999999999\tlogged-in-user\talice%40example.com
#HttpOnly_.archive.org\tTRUE\t/download\tFALSE\t0\tlogged-in-sig\tsig123
exact.example.com\tFALSE\t/app\tFALSE\t1999999999\tsession\tabc
expired.example.com\tFALSE\t/\tFALSE\t1000\told\tdead
";
        let records = parse_netscape_cookies(sample);
        assert_eq!(records.len(), 4);

        let jar = CookieJar::new(records);
        let now = 1_700_000_000;

        // Subdomain + HTTPS + /download/item matches both .archive.org cookies, longest path first
        let ia_url = Url::parse("https://ia8001.us.archive.org/download/item.zip").unwrap();
        let header = jar.cookies_for_url_at(&ia_url, now).unwrap();
        assert_eq!(
            header,
            "logged-in-sig=sig123; logged-in-user=alice%40example.com"
        );

        // HTTP (non-HTTPS) should exclude secure=TRUE cookie, include non-secure session cookie
        let ia_http = Url::parse("http://archive.org/download/item.zip").unwrap();
        let header_http = jar.cookies_for_url_at(&ia_http, now).unwrap();
        assert_eq!(header_http, "logged-in-sig=sig123");

        // Lookalike domain must NOT match .archive.org
        let evil = Url::parse("https://evilarchive.org/download/item.zip").unwrap();
        assert!(jar.cookies_for_url_at(&evil, now).is_none());

        // Non-subdomain cookie must NOT match sub.exact.example.com
        let sub_exact = Url::parse("http://sub.exact.example.com/app").unwrap();
        assert!(jar.cookies_for_url_at(&sub_exact, now).is_none());

        // Path boundary check: /apple must NOT match /app
        let wrong_path = Url::parse("http://exact.example.com/apple").unwrap();
        assert!(jar.cookies_for_url_at(&wrong_path, now).is_none());

        let right_path = Url::parse("http://exact.example.com/app/file").unwrap();
        assert_eq!(
            jar.cookies_for_url_at(&right_path, now).as_deref(),
            Some("session=abc")
        );

        // Expired cookie must NOT match
        let expired_url = Url::parse("http://expired.example.com/").unwrap();
        assert!(jar.cookies_for_url_at(&expired_url, now).is_none());
    }
}
