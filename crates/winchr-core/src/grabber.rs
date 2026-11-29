use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, StreamExt};
use reqwest::header::{
    HeaderMap, ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, RANGE,
};
use reqwest::StatusCode;
use tracing::warn;
use url::Url;

use crate::cookies::CookieJar;
use crate::debrid::DebridProvider;
use crate::http::{HttpClient, HttpRequestBuilder};
use crate::media;
use crate::models::ProbedUrl;
use crate::plugins::PluginManager;
use crate::tools;

const MAX_CONCURRENT_PROBES: usize = 8;

#[derive(Debug, Clone, Default)]
pub struct MediaProbeOptions {
    pub force_media: bool,
    pub ytdlp_path: Option<String>,
    pub ffmpeg_path: Option<String>,
    pub debrid_no_free_fallback: bool,
}

pub async fn probe_urls(client: &HttpClient, urls: &[String]) -> Vec<ProbedUrl> {
    probe_urls_with_context(client, urls, None, &[], None, None).await
}

pub async fn probe_urls_with_context(
    client: &HttpClient,
    urls: &[String],
    cookie_jar: Option<&CookieJar>,
    debrid_providers: &[Arc<dyn DebridProvider>],
    plugin_manager: Option<&PluginManager>,
    media_opts: Option<&MediaProbeOptions>,
) -> Vec<ProbedUrl> {
    let mut results: Vec<(usize, Vec<ProbedUrl>)> = stream::iter(urls.iter().cloned().enumerate())
        .map(|(idx, raw_url)| async move {
            let probed = probe_url_expanding_with_context(
                client,
                &raw_url,
                cookie_jar,
                debrid_providers,
                plugin_manager,
                media_opts,
            )
            .await;
            (idx, probed)
        })
        .buffer_unordered(MAX_CONCURRENT_PROBES)
        .collect()
        .await;

    results.sort_by_key(|(idx, _)| *idx);
    results.into_iter().flat_map(|(_, items)| items).collect()
}

pub async fn probe_url(client: &HttpClient, raw_url: &str) -> ProbedUrl {
    probe_url_with_context(client, raw_url, None, &[]).await
}

pub async fn probe_url_with_context(
    client: &HttpClient,
    raw_url: &str,
    cookie_jar: Option<&CookieJar>,
    debrid_providers: &[Arc<dyn DebridProvider>],
) -> ProbedUrl {
    let mut items =
        probe_url_expanding_with_context(client, raw_url, cookie_jar, debrid_providers, None, None)
            .await;
    items.pop().unwrap_or_else(|| {
        make_probed(
            raw_url.trim().to_string(),
            "download.bin".to_string(),
            None,
            false,
            false,
            Some("no probe result".to_string()),
        )
    })
}

pub async fn probe_url_expanding_with_context(
    client: &HttpClient,
    raw_url: &str,
    cookie_jar: Option<&CookieJar>,
    debrid_providers: &[Arc<dyn DebridProvider>],
    plugin_manager: Option<&PluginManager>,
    media_opts: Option<&MediaProbeOptions>,
) -> Vec<ProbedUrl> {
    let trimmed = raw_url.trim();
    let parsed = match Url::parse(trimmed) {
        Ok(u) => u,
        Err(e) => {
            return vec![make_probed(
                trimmed.to_string(),
                "invalid_url".to_string(),
                None,
                false,
                false,
                Some(format!("invalid URL: {e}")),
            )];
        }
    };

    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return vec![make_probed(
            parsed.to_string(),
            fallback_filename_from_url(&parsed),
            None,
            false,
            false,
            Some(format!("unsupported URL scheme: {}", parsed.scheme())),
        )];
    }

    // 0. Optional yt-dlp media probing for explicit media toggle or known video/audio hosts
    let force_media = media_opts.map(|m| m.force_media).unwrap_or(false);
    if force_media || media::is_known_media_host(&parsed) {
        let tools = media::detect_media_tools(
            media_opts.and_then(|m| m.ytdlp_path.as_deref()),
            media_opts.and_then(|m| m.ffmpeg_path.as_deref()),
        );
        if let Some(ytdlp_bin) = tools.ytdlp {
            let empty_jar;
            let jar_ref = match cookie_jar {
                Some(j) => j,
                None => {
                    empty_jar = CookieJar::default();
                    &empty_jar
                }
            };
            match media::probe_media_url(&ytdlp_bin, tools.ffmpeg.as_deref(), &parsed, jar_ref)
                .await
            {
                Ok(probed) => return vec![probed],
                Err(err) => {
                    warn!("yt-dlp probe failed for {}: {err}", parsed);
                    if force_media {
                        let mut offline = make_probed(
                            parsed.to_string(),
                            fallback_filename_from_url(&parsed),
                            None,
                            false,
                            false,
                            Some(err.to_string()),
                        );
                        offline.is_media = true;
                        return vec![offline];
                    }
                }
            }
        } else if force_media {
            let mut offline = make_probed(
                parsed.to_string(),
                fallback_filename_from_url(&parsed),
                None,
                false,
                false,
                Some("yt-dlp binary not found on PATH or in settings".to_string()),
            );
            offline.is_media = true;
            return vec![offline];
        }
    }

    // 1. Debrid resolution (ordered failover across configured providers)
    let no_free_fallback = media_opts
        .map(|m| m.debrid_no_free_fallback)
        .unwrap_or(false);
    if let Some(host) = parsed.host_str() {
        let mut host_supported_by_debrid = false;
        let mut debrid_errors: Vec<String> = Vec::new();

        for provider in debrid_providers {
            if let Err(err) = provider.refresh_hosts().await {
                warn!(
                    "failed to refresh {} supported hosts: {err}",
                    provider.name()
                );
                if provider.supports_host(host) {
                    host_supported_by_debrid = true;
                    debrid_errors.push(format!("{}: {err}", provider.name()));
                }
                continue;
            }
            if provider.supports_host(host) {
                host_supported_by_debrid = true;
                match provider.unrestrict(parsed.as_str()).await {
                    Ok(unrestricted) => {
                        if let Ok(direct_parsed) = Url::parse(unrestricted.direct_url.trim()) {
                            let mut probed =
                                probe_http_direct(client, &direct_parsed, cookie_jar, None).await;
                            probed.source_url = Some(parsed.to_string());
                            if let Some(debrid_name) = unrestricted.filename {
                                let clean = sanitize_filename(&debrid_name);
                                if !clean.is_empty()
                                    && (probed.filename == "download.bin"
                                        || probed.filename
                                            == fallback_filename_from_url(&direct_parsed))
                                {
                                    probed.filename = clean;
                                }
                            }
                            if probed.total_bytes.is_none() {
                                probed.total_bytes = unrestricted.total_bytes;
                            }
                            return vec![probed];
                        } else {
                            debrid_errors.push(format!(
                                "{}: returned invalid download URL",
                                provider.name()
                            ));
                        }
                    }
                    Err(err) => {
                        warn!("{} failed to unrestrict {}: {err}", provider.name(), parsed);
                        debrid_errors.push(format!("{}: {err}", provider.name()));
                    }
                }
            }
        }

        if host_supported_by_debrid && no_free_fallback {
            let combined = if debrid_errors.is_empty() {
                "all configured Debrid providers failed".to_string()
            } else {
                format!("Debrid failover failed: {}", debrid_errors.join("; "))
            };
            let mut failed = make_probed(
                parsed.to_string(),
                fallback_filename_from_url(&parsed),
                None,
                false,
                false,
                Some(combined),
            );
            failed.debrid_failed = true;
            return vec![failed];
        }
    }

    // 2. Sandboxed Lua plugin resolution (if domain matches)
    if let Some(pm) = plugin_manager {
        match pm.resolve_url(parsed.as_str()).await {
            Ok(Some(resolved_links)) => {
                let mut out = Vec::with_capacity(resolved_links.len());
                for link in resolved_links {
                    let link_url = match Url::parse(link.url.trim()) {
                        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => u,
                        Ok(u) => {
                            out.push(make_probed(
                                u.to_string(),
                                link.filename
                                    .map(|f| sanitize_filename(&f))
                                    .filter(|f| !f.is_empty())
                                    .unwrap_or_else(|| "download.bin".to_string()),
                                None,
                                false,
                                false,
                                Some(format!("plugin returned invalid scheme: {}", u.scheme())),
                            ));
                            continue;
                        }
                        Err(e) => {
                            out.push(make_probed(
                                link.url,
                                "invalid_url".to_string(),
                                None,
                                false,
                                false,
                                Some(format!("plugin returned invalid URL: {e}")),
                            ));
                            continue;
                        }
                    };

                    let mut probed =
                        probe_http_direct(client, &link_url, cookie_jar, link.headers.as_ref())
                            .await;
                    probed.source_url = Some(parsed.to_string());
                    if let Some(plugin_name) = link.filename {
                        let clean = sanitize_filename(&plugin_name);
                        if !clean.is_empty()
                            && (probed.filename == "download.bin"
                                || probed.filename == fallback_filename_from_url(&link_url))
                        {
                            probed.filename = clean;
                        }
                    }
                    probed.headers = link.headers;
                    out.push(probed);
                }
                if !out.is_empty() {
                    return out;
                }
            }
            Ok(None) => {}
            Err(err) => {
                warn!("plugin resolution failed for {}: {err}", parsed);
                return vec![make_probed(
                    parsed.to_string(),
                    fallback_filename_from_url(&parsed),
                    None,
                    false,
                    false,
                    Some(err.to_string()),
                )];
            }
        }
    }

    // 2b. MEGA.nz CLI delegation (handled by looker CLI when started if no Debrid provider matched)
    if tools::is_mega_url(&parsed) {
        return vec![make_probed(
            parsed.to_string(),
            tools::mega_placeholder_filename(&parsed),
            None,
            false,
            true,
            None,
        )];
    }

    // 3. Direct HTTP probe fallback
    vec![probe_http_direct(client, &parsed, cookie_jar, None).await]
}

async fn probe_http_direct(
    client: &HttpClient,
    parsed: &Url,
    cookie_jar: Option<&CookieJar>,
    custom_headers: Option<&HashMap<String, String>>,
) -> ProbedUrl {
    let cookie_override = cookie_jar.map(|jar| jar.cookies_for_url(parsed));

    let head_req = apply_probe_headers_and_cookie(
        client.head(parsed.clone()).timeout(Duration::from_secs(20)),
        custom_headers,
        cookie_override.as_ref().map(|opt| opt.as_deref()),
    );

    let head_attempt = head_req.send().await;

    let mut head_meta: Option<(Option<u64>, bool, String, bool)> = None;
    let mut head_error: Option<String> = None;

    match head_attempt {
        Ok(resp) => {
            if resp.status().is_success() {
                let final_url = resp.final_url().clone();
                let headers = resp.headers();
                let content_length = parse_content_length(headers);
                let accept_ranges_bytes = headers
                    .get(ACCEPT_RANGES)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| {
                        v.split(',')
                            .any(|part| part.trim().eq_ignore_ascii_case("bytes"))
                    })
                    .unwrap_or(false);
                let (filename, from_cd) = extract_filename_with_source(headers, &final_url);

                // If HEAD gave both length and explicit byte range support (or zero-byte length), we're done.
                if matches!(content_length, Some(0))
                    || (content_length.is_some() && accept_ranges_bytes)
                {
                    return make_probed(
                        parsed.to_string(),
                        filename,
                        content_length,
                        accept_ranges_bytes && content_length != Some(0),
                        true,
                        None,
                    );
                }

                head_meta = Some((content_length, accept_ranges_bytes, filename, from_cd));
            } else {
                head_error = Some(format!("HTTP {}", resp.status()));
            }
        }
        Err(e) => {
            head_error = Some(e.to_string());
        }
    }

    // Fallback to GET with Range: bytes=0-0 when HEAD failed, omitted length, or omitted Accept-Ranges.
    let range_req = apply_probe_headers_and_cookie(
        client
            .get(parsed.clone())
            .header(RANGE.as_str(), "bytes=0-0")
            .timeout(Duration::from_secs(20)),
        custom_headers,
        cookie_override.as_ref().map(|opt| opt.as_deref()),
    );
    let range_attempt = range_req.send().await;

    match range_attempt {
        Ok(resp) => {
            let status = resp.status();
            let final_url = resp.final_url().clone();
            let headers = resp.headers();
            let (filename, get_from_cd) = extract_filename_with_source(headers, &final_url);

            if status == StatusCode::PARTIAL_CONTENT {
                let total_bytes = headers
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range_total)
                    .or_else(|| head_meta.as_ref().and_then(|m| m.0));

                return make_probed(
                    parsed.to_string(),
                    pick_better_filename(
                        filename,
                        get_from_cd,
                        head_meta.as_ref().map(|m| (m.2.as_str(), m.3)),
                    ),
                    total_bytes,
                    true,
                    true,
                    None,
                );
            }

            if status.is_success() {
                let total_bytes =
                    parse_content_length(headers).or_else(|| head_meta.as_ref().and_then(|m| m.0));

                return make_probed(
                    parsed.to_string(),
                    pick_better_filename(
                        filename,
                        get_from_cd,
                        head_meta.as_ref().map(|m| (m.2.as_str(), m.3)),
                    ),
                    total_bytes,
                    false,
                    true,
                    None,
                );
            }

            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                // Valid 0-byte file responds 416 with Content-Range: bytes */0.
                let total_bytes = headers
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range_total);
                if total_bytes == Some(0) {
                    return make_probed(
                        parsed.to_string(),
                        pick_better_filename(
                            filename,
                            get_from_cd,
                            head_meta.as_ref().map(|m| (m.2.as_str(), m.3)),
                        ),
                        Some(0),
                        false,
                        true,
                        None,
                    );
                }
            }

            if let Some((len, supports_range, head_filename, _)) = head_meta {
                return make_probed(
                    parsed.to_string(),
                    head_filename,
                    len,
                    supports_range,
                    true,
                    None,
                );
            }

            make_probed(
                parsed.to_string(),
                filename,
                None,
                false,
                false,
                Some(format!("HTTP {status}")),
            )
        }
        Err(e) => {
            if let Some((len, supports_range, head_filename, _)) = head_meta {
                return make_probed(
                    parsed.to_string(),
                    head_filename,
                    len,
                    supports_range,
                    true,
                    None,
                );
            }

            let err_msg = match head_error {
                Some(head_err) => {
                    let get_err = e.to_string();
                    if head_err == get_err {
                        get_err
                    } else {
                        format!("{head_err}; GET fallback: {get_err}")
                    }
                }
                None => e.to_string(),
            };

            make_probed(
                parsed.to_string(),
                fallback_filename_from_url(parsed),
                None,
                false,
                false,
                Some(err_msg),
            )
        }
    }
}

fn make_probed(
    url: String,
    filename: String,
    total_bytes: Option<u64>,
    supports_range: bool,
    online: bool,
    error: Option<String>,
) -> ProbedUrl {
    let source_url = Some(url.clone());
    ProbedUrl {
        url,
        source_url,
        filename,
        total_bytes,
        supports_range,
        online,
        error,
        debrid_failed: false,
        headers: None,
        is_media: false,
        media_formats: Vec::new(),
        selected_format: None,
        mirrors: Vec::new(),
    }
}

fn apply_probe_headers_and_cookie<'a>(
    mut req: HttpRequestBuilder<'a>,
    custom_headers: Option<&HashMap<String, String>>,
    cookie_override: Option<Option<&str>>,
) -> HttpRequestBuilder<'a> {
    req = req.custom_headers(custom_headers, false);
    let has_custom_cookie = custom_headers
        .map(|h| h.keys().any(|k| k.eq_ignore_ascii_case("cookie")))
        .unwrap_or(false);
    if !has_custom_cookie {
        if let Some(maybe_cookie) = cookie_override {
            match maybe_cookie {
                Some(cookie_val) => {
                    req = req.header("Cookie", cookie_val);
                }
                None => {
                    req = req.without_cookies();
                }
            }
        }
    }
    req
}

pub fn derive_package_name(probed: &[ProbedUrl], custom_name: Option<&str>) -> String {
    if let Some(name) = custom_name.map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_string();
    }

    if probed.len() == 1 {
        return probed[0].filename.clone();
    }

    let mut hosts = HashSet::new();
    for item in probed {
        if let Ok(u) = Url::parse(&item.url) {
            if let Some(host) = u.host_str() {
                hosts.insert(host.to_string());
            }
        }
    }

    if hosts.len() == 1 {
        if let Some(host) = hosts.into_iter().next() {
            return format!("{host} ({} files)", probed.len());
        }
    }

    format!("Batch ({} files)", probed.len())
}

pub fn deduplicate_filenames(probed: &mut [ProbedUrl]) {
    let mut used = HashSet::new();
    for item in probed.iter_mut() {
        let original = item.filename.clone();
        if used.insert(original.to_lowercase()) {
            continue;
        }

        let (stem, ext) = match original.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() && !e.is_empty() => (s.to_string(), Some(e.to_string())),
            _ => (original.clone(), None),
        };

        let mut counter = 1u32;
        loop {
            let candidate = match &ext {
                Some(e) => format!("{stem} ({counter}).{e}"),
                None => format!("{stem} ({counter})"),
            };
            if used.insert(candidate.to_lowercase()) {
                item.filename = candidate;
                break;
            }
            counter += 1;
        }
    }
}

/// Normalizes an HTTP(S) or magnet URL for LinkGrabber duplicate detection:
/// - trims surrounding whitespace
/// - canonicalizes scheme, host, default port, and root path via `url::Url`
/// - strips `#fragment` on HTTP(S) URLs since fragments are client-side only
pub fn normalize_url_for_dedup(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut parsed) = Url::parse(trimmed) {
        if matches!(parsed.scheme(), "http" | "https") {
            parsed.set_fragment(None);
        }
        return parsed.to_string();
    }
    trimmed.to_string()
}

/// Filters out URLs whose normalized form is already in `existing_normalized` or appeared earlier
/// in `urls`, preserving original insertion order.
pub fn filter_duplicate_urls(
    urls: Vec<String>,
    existing_normalized: &HashSet<String>,
) -> Vec<String> {
    let mut seen_batch = HashSet::new();
    let mut out = Vec::with_capacity(urls.len());
    for url in urls {
        let trimmed = url.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_url_for_dedup(&trimmed);
        if existing_normalized.contains(&norm) || !seen_batch.insert(norm) {
            continue;
        }
        out.push(trimmed);
    }
    out
}

fn pick_better_filename(
    primary: String,
    primary_from_cd: bool,
    fallback: Option<(&str, bool)>,
) -> String {
    if primary_from_cd {
        return primary;
    }
    if let Some((fb, true)) = fallback {
        if !fb.is_empty() {
            return fb.to_string();
        }
    }
    if primary != "download.bin" {
        return primary;
    }
    if let Some((fb, _)) = fallback {
        if !fb.is_empty() {
            return fb.to_string();
        }
    }
    primary
}

fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

pub fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let (_, total_part) = header_val.trim().split_once('/')?;
    let total_str = total_part.trim();
    if total_str == "*" {
        None
    } else {
        total_str.parse::<u64>().ok()
    }
}

pub fn extract_filename(headers: &HeaderMap, final_url: &Url) -> String {
    extract_filename_with_source(headers, final_url).0
}

fn extract_filename_with_source(headers: &HeaderMap, final_url: &Url) -> (String, bool) {
    if let Some(cd) = headers
        .get(CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(name) = parse_content_disposition_filename(cd) {
            let clean = sanitize_filename(&name);
            if !clean.is_empty() {
                return (clean, true);
            }
        }
    }

    (fallback_filename_from_url(final_url), false)
}

fn fallback_filename_from_url(url: &Url) -> String {
    if let Some(mut segments) = url.path_segments() {
        if let Some(last) = segments.rfind(|s| !s.is_empty()) {
            let decoded = percent_decode(last);
            let clean = sanitize_filename(&decoded);
            if !clean.is_empty() {
                return clean;
            }
        }
    }

    if let Some(host) = url.host_str() {
        let clean = sanitize_filename(&format!("{host}_download"));
        if !clean.is_empty() {
            return clean;
        }
    }

    "download.bin".to_string()
}

fn parse_content_disposition_filename(header: &str) -> Option<String> {
    let mut plain_filename: Option<String> = None;

    for raw_part in header.split(';') {
        let part = raw_part.trim();
        let Some((key, val)) = part.split_once('=') else {
            continue;
        };
        let key_lower = key.trim().to_ascii_lowercase();
        let val_trimmed = val.trim().trim_matches('"');

        if key_lower == "filename*" {
            // Format: charset'lang'percent-encoded-value
            if let Some((_, encoded)) = val_trimmed.rsplit_once('\'') {
                let decoded = percent_decode(encoded);
                if !decoded.is_empty() {
                    return Some(decoded);
                }
            } else {
                let decoded = percent_decode(val_trimmed);
                if !decoded.is_empty() {
                    return Some(decoded);
                }
            }
        } else if key_lower == "filename" && !val_trimmed.is_empty() {
            plain_filename = Some(percent_decode(val_trimmed));
        }
    }

    plain_filename
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn sanitize_filename(raw: &str) -> String {
    // Strip any directory prefix if a server sends a full path.
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let mut cleaned = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }

    let trimmed = cleaned.trim_matches([' ', '.']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        String::new()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{header, Method};
    use axum::response::Response;
    use axum::routing::any;
    use axum::Router;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::net::TcpListener;

    use crate::debrid::UnrestrictedLink;
    use crate::error::{CoreError, CoreResult};

    struct MockDebridProvider {
        label: &'static str,
        supported_host: String,
        result: Result<String, String>,
        filename: Option<String>,
    }

    #[async_trait]
    impl DebridProvider for MockDebridProvider {
        fn name(&self) -> &'static str {
            self.label
        }

        async fn refresh_hosts(&self) -> CoreResult<()> {
            Ok(())
        }

        fn supports_host(&self, host: &str) -> bool {
            host.eq_ignore_ascii_case(&self.supported_host)
        }

        async fn unrestrict(&self, _url: &str) -> CoreResult<UnrestrictedLink> {
            match &self.result {
                Ok(direct_url) => Ok(UnrestrictedLink {
                    direct_url: direct_url.clone(),
                    filename: self.filename.clone(),
                    total_bytes: Some(12),
                    provider: self.label,
                }),
                Err(msg) => Err(CoreError::Protocol(msg.clone())),
            }
        }
    }

    #[tokio::test]
    async fn debrid_failover_chain_and_no_free_fallback_behavior() {
        let free_hit = Arc::new(AtomicBool::new(false));
        let free_hit_clone = Arc::clone(&free_hit);

        let app = Router::new()
            .route(
                "/free/file.bin",
                any(move |method: Method| {
                    let hit = Arc::clone(&free_hit_clone);
                    async move {
                        hit.store(true, Ordering::Release);
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, "4")
                            .body(if method == Method::HEAD {
                                Body::empty()
                            } else {
                                Body::from("free")
                            })
                            .unwrap()
                    }
                }),
            )
            .route(
                "/cdn/first.bin",
                any(|method: Method| async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, "5")
                        .body(if method == Method::HEAD {
                            Body::empty()
                        } else {
                            Body::from("first")
                        })
                        .unwrap()
                }),
            )
            .route(
                "/cdn/second.bin",
                any(|method: Method| async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, "6")
                        .body(if method == Method::HEAD {
                            Body::empty()
                        } else {
                            Body::from("second")
                        })
                        .unwrap()
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client =
            HttpClient::with_standard(reqwest::Client::new(), Arc::new(CookieJar::default()))
                .unwrap();
        let source_url = format!("http://{addr}/free/file.bin");
        let host = addr.ip().to_string();

        // 1. Failover succeeds from P1 (error) -> P2 (direct)
        let failover_providers: Vec<Arc<dyn DebridProvider>> = vec![
            Arc::new(MockDebridProvider {
                label: "MockRD",
                supported_host: host.clone(),
                result: Err("quota exceeded".to_string()),
                filename: None,
            }),
            Arc::new(MockDebridProvider {
                label: "MockAD",
                supported_host: host.clone(),
                result: Ok(format!("http://{addr}/cdn/second.bin")),
                filename: Some("unrestricted_second.bin".to_string()),
            }),
        ];

        let mut items = probe_url_expanding_with_context(
            &client,
            &source_url,
            None,
            &failover_providers,
            None,
            Some(&MediaProbeOptions {
                debrid_no_free_fallback: true,
                ..MediaProbeOptions::default()
            }),
        )
        .await;
        let item = items.pop().unwrap();
        assert!(item.online);
        assert!(!item.debrid_failed);
        assert_eq!(item.url, format!("http://{addr}/cdn/second.bin"));
        assert!(!free_hit.load(Ordering::Acquire));

        // 2. Priority ordering picks first succeeding provider
        let ordered_providers: Vec<Arc<dyn DebridProvider>> = vec![
            Arc::new(MockDebridProvider {
                label: "MockFirst",
                supported_host: host.clone(),
                result: Ok(format!("http://{addr}/cdn/first.bin")),
                filename: None,
            }),
            Arc::new(MockDebridProvider {
                label: "MockSecond",
                supported_host: host.clone(),
                result: Ok(format!("http://{addr}/cdn/second.bin")),
                filename: None,
            }),
        ];
        let mut ordered = probe_url_expanding_with_context(
            &client,
            &source_url,
            None,
            &ordered_providers,
            None,
            None,
        )
        .await;
        assert_eq!(
            ordered.pop().unwrap().url,
            format!("http://{addr}/cdn/first.bin")
        );

        // 3. All providers fail + debrid_no_free_fallback = true -> debrid_failed without hitting free host
        let all_fail: Vec<Arc<dyn DebridProvider>> = vec![
            Arc::new(MockDebridProvider {
                label: "MockRD",
                supported_host: host.clone(),
                result: Err("hoster down".to_string()),
                filename: None,
            }),
            Arc::new(MockDebridProvider {
                label: "MockTB",
                supported_host: host.clone(),
                result: Err("rate limited".to_string()),
                filename: None,
            }),
        ];
        let mut strict = probe_url_expanding_with_context(
            &client,
            &source_url,
            None,
            &all_fail,
            None,
            Some(&MediaProbeOptions {
                debrid_no_free_fallback: true,
                ..MediaProbeOptions::default()
            }),
        )
        .await;
        let failed = strict.pop().unwrap();
        assert!(!failed.online);
        assert!(failed.debrid_failed);
        assert!(failed
            .error
            .as_deref()
            .unwrap_or("")
            .contains("hoster down"));
        assert!(failed
            .error
            .as_deref()
            .unwrap_or("")
            .contains("rate limited"));
        assert!(!free_hit.load(Ordering::Acquire));

        // 4. All providers fail + debrid_no_free_fallback = false -> falls back to direct HTTP probe
        let mut fallback = probe_url_expanding_with_context(
            &client,
            &source_url,
            None,
            &all_fail,
            None,
            Some(&MediaProbeOptions {
                debrid_no_free_fallback: false,
                ..MediaProbeOptions::default()
            }),
        )
        .await;
        let direct = fallback.pop().unwrap();
        assert!(direct.online);
        assert!(!direct.debrid_failed);
        assert_eq!(direct.url, source_url);
        assert!(free_hit.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn probe_follows_redirects_and_resolves_filename_and_range_support() {
        let app = Router::new()
            .route(
                "/x7ssss/winchr/releases/download/v0.3.1/winchr_0.3.1_x64-setup.exe",
                any(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/release-assets/cdn/blob_123?sig=ok")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/release-assets/cdn/blob_123",
                any(
                    |method: Method, headers: axum::http::HeaderMap| async move {
                        if method == Method::HEAD {
                            // Signed CDN URL rejects HEAD -> forces GET Range: bytes=0-0 fallback through 302
                            return Response::builder()
                                .status(StatusCode::METHOD_NOT_ALLOWED)
                                .body(Body::empty())
                                .unwrap();
                        }
                        if headers.contains_key(header::RANGE) {
                            return Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(header::CONTENT_RANGE, "bytes 0-0/2048")
                                .header(
                                    header::CONTENT_DISPOSITION,
                                    "attachment; filename=\"winchr_0.3.1_x64-setup.exe\"",
                                )
                                .body(Body::from("X"))
                                .unwrap();
                        }
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, "2048")
                            .body(Body::from("X"))
                            .unwrap()
                    },
                ),
            )
            .route(
                "/short-301",
                any(|| async {
                    Response::builder()
                        .status(StatusCode::MOVED_PERMANENTLY)
                        .header(header::LOCATION, "/hop-308")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/hop-308",
                any(|| async {
                    Response::builder()
                        .status(StatusCode::PERMANENT_REDIRECT)
                        .header(header::LOCATION, "/cdn/final_from_redirect_url.zip")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/cdn/final_from_redirect_url.zip",
                any(|method: Method| async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, "4096")
                        .header(header::ACCEPT_RANGES, "bytes")
                        .body(if method == Method::HEAD {
                            Body::empty()
                        } else {
                            Body::from("Z")
                        })
                        .unwrap()
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client =
            HttpClient::with_standard(reqwest::Client::new(), Arc::new(CookieJar::default()))
                .unwrap();

        // 1. 302 Found -> 200 OK / 206 Partial Content reports Online (Range) + Content-Disposition name
        let github_style = probe_url(
            &client,
            &format!(
                "http://{addr}/x7ssss/winchr/releases/download/v0.3.1/winchr_0.3.1_x64-setup.exe"
            ),
        )
        .await;
        assert!(
            github_style.online,
            "expected 302 release download to probe online: {:?}",
            github_style.error
        );
        assert!(github_style.supports_range, "expected Online (Range)");
        assert_eq!(github_style.total_bytes, Some(2048));
        assert_eq!(github_style.filename, "winchr_0.3.1_x64-setup.exe");

        // 2. 301 -> 308 chain resolves filename from the final redirected URL when Content-Disposition is absent
        let url_name = probe_url(&client, &format!("http://{addr}/short-301")).await;
        assert!(
            url_name.online,
            "expected 301->308 redirect chain to probe online: {:?}",
            url_name.error
        );
        assert!(url_name.supports_range);
        assert_eq!(url_name.total_bytes, Some(4096));
        assert_eq!(url_name.filename, "final_from_redirect_url.zip");
    }

    #[test]
    fn normalizes_and_deduplicates_urls_cleanly() {
        assert_eq!(
            normalize_url_for_dedup("  HTTPS://Example.COM:443/path/File.zip#part2  "),
            "https://example.com/path/File.zip"
        );
        assert_eq!(
            normalize_url_for_dedup("http://Example.COM:80/a.bin#frag"),
            "http://example.com/a.bin"
        );

        let mut existing = HashSet::new();
        existing.insert("https://example.com/already.zip".to_string());

        let filtered = filter_duplicate_urls(
            vec![
                "https://EXAMPLE.COM:443/already.zip#copy".to_string(),
                "https://example.com/new.zip#first".to_string(),
                "https://EXAMPLE.COM/new.zip#second".to_string(),
                "https://other.org/another.zip".to_string(),
            ],
            &existing,
        );
        assert_eq!(
            filtered,
            vec![
                "https://example.com/new.zip#first".to_string(),
                "https://other.org/another.zip".to_string(),
            ]
        );
    }
}
