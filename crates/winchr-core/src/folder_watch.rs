use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;

use crate::downloader::CoreEngine;
use crate::error::{CoreError, CoreResult};

pub const DEFAULT_WATCH_INTERVAL_SECS: u64 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrawlJob {
    pub urls: Vec<String>,
    pub package_name: Option<String>,
    pub download_folder: Option<String>,
    pub extract_passwords: Vec<String>,
    pub auto_start: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchScanReport {
    pub processed: Vec<PathBuf>,
    pub failed: Vec<PathBuf>,
}

pub fn spawn_folder_watch_loop(
    engine: Arc<CoreEngine>,
    cancel: CancellationToken,
    notify: Arc<Notify>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if cancel.is_cancelled() {
                break;
            }

            let (watch_dir, interval_secs) = engine.watch_settings().await;
            if let Some(dir) = watch_dir {
                let path = PathBuf::from(&dir);
                if let Err(err) = scan_watch_dir_once(&engine, &path).await {
                    warn!("FolderWatch scan failed for {}: {err}", path.display());
                }

                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = notify.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_secs(interval_secs.max(1))) => {}
                }
            } else {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = notify.notified() => {}
                }
            }
        }
    })
}

pub async fn scan_watch_dir_once(
    engine: &CoreEngine,
    watch_dir: &Path,
) -> CoreResult<WatchScanReport> {
    let mut report = WatchScanReport::default();

    let mut entries = match tokio::fs::read_dir(watch_dir).await {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(err) => return Err(CoreError::Io(err)),
    };

    let mut candidates: Vec<PathBuf> = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        let Ok(file_type) = entry.file_type().await else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if is_supported_watch_file(&path) {
            candidates.push(path);
        }
    }

    candidates.sort();

    for path in candidates {
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();

        let bytes = match tokio::fs::read(&path).await {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                debug!("FolderWatch skipping locked file {}: {err}", path.display());
                continue;
            }
            Err(err) => {
                warn!("FolderWatch failed reading {}: {err}", path.display());
                continue;
            }
        };

        match ingest_watch_file(engine, &path, &file_name, &bytes).await {
            Ok(url_count) => {
                let processed_dir = watch_dir.join("processed");
                let dest = move_to_archive_dir(&path, &processed_dir).await?;
                info!(
                    file = %file_name,
                    urls = url_count,
                    dest = %dest.display(),
                    "FolderWatch ingested file into LinkGrabber"
                );
                report.processed.push(dest);
            }
            Err(err) => {
                let failed_dir = watch_dir.join("failed");
                let dest = move_to_archive_dir(&path, &failed_dir).await?;
                write_failure_log(&dest, &file_name, &err.to_string()).await;
                warn!(
                    file = %file_name,
                    dest = %dest.display(),
                    "FolderWatch moved malformed file to failed/: {err}"
                );
                report.failed.push(dest);
            }
        }
    }

    Ok(report)
}

fn is_supported_watch_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "dlc" | "metalink" | "meta4" | "torrent" | "crawljob" | "txt"
    )
}

async fn ingest_watch_file(
    engine: &CoreEngine,
    path: &Path,
    file_name: &str,
    bytes: &[u8],
) -> CoreResult<usize> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    match ext.as_str() {
        "dlc" | "metalink" | "meta4" | "torrent" => {
            let pkg = engine.grab_container(bytes, Some(file_name), false).await?;
            Ok(pkg.downloads.len())
        }
        "txt" => {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                CoreError::InvalidInput("text watch file is not valid UTF-8".to_string())
            })?;
            let urls = parse_txt_urls(text)?;
            let count = urls.len();
            let pkg_name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            engine
                .grab_urls_with_full_options(urls, pkg_name, None, false, false, Vec::new())
                .await?;
            Ok(count)
        }
        "crawljob" => {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                CoreError::InvalidInput(".crawljob file is not valid UTF-8".to_string())
            })?;
            let jobs = parse_crawljob(text)?;
            let mut total = 0usize;
            let default_pkg_name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            for job in jobs {
                total += job.urls.len();
                let pkg_name = job.package_name.or_else(|| default_pkg_name.clone());
                engine
                    .grab_urls_with_full_options(
                        job.urls,
                        pkg_name,
                        job.download_folder,
                        job.auto_start,
                        false,
                        job.extract_passwords,
                    )
                    .await?;
            }
            Ok(total)
        }
        _ => Err(CoreError::InvalidInput(format!(
            "unsupported watch file extension: {ext}"
        ))),
    }
}

pub fn parse_txt_urls(text: &str) -> CoreResult<Vec<String>> {
    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        collect_http_urls_from_fragment(trimmed, &mut urls, &mut seen);
    }

    if urls.is_empty() {
        return Err(CoreError::InvalidInput(
            "watch .txt file contains no valid HTTP/HTTPS URLs".to_string(),
        ));
    }
    Ok(urls)
}

pub fn parse_crawljob(text: &str) -> CoreResult<Vec<CrawlJob>> {
    let normalized = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut jobs: Vec<CrawlJob> = Vec::new();
    let mut current = CrawlJob::default();
    let mut seen_urls = HashSet::new();
    let mut has_fields = false;

    for raw_line in normalized.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if has_fields && !current.urls.is_empty() {
                jobs.push(std::mem::take(&mut current));
                seen_urls.clear();
                has_fields = false;
            }
            continue;
        }
        if line == "->NEW ENTRY<-" {
            if has_fields && !current.urls.is_empty() {
                jobs.push(std::mem::take(&mut current));
                seen_urls.clear();
            } else {
                current = CrawlJob::default();
                seen_urls.clear();
            }
            has_fields = false;
            continue;
        }
        if line.starts_with('#') || line.starts_with("//") {
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(CoreError::InvalidInput(format!(
                "malformed .crawljob line (expected key=value): {line}"
            )));
        };

        has_fields = true;
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();

        match key.as_str() {
            "text" => {
                let expanded = val.replace("\\r\\n", "\n").replace("\\n", "\n");
                for chunk in expanded.lines() {
                    collect_http_urls_from_fragment(chunk, &mut current.urls, &mut seen_urls);
                }
            }
            "packagename" => {
                if !val.is_empty() {
                    current.package_name = Some(val.to_string());
                }
            }
            "downloadfolder" => {
                if !val.is_empty() {
                    if Path::new(val)
                        .components()
                        .any(|c| matches!(c, Component::ParentDir))
                    {
                        return Err(CoreError::InvalidInput(
                            "crawljob downloadFolder cannot contain parent traversal (..)"
                                .to_string(),
                        ));
                    }
                    current.download_folder = Some(val.to_string());
                }
            }
            "extractpasswords" => {
                for pw in parse_crawljob_passwords(val) {
                    if !current.extract_passwords.contains(&pw) {
                        current.extract_passwords.push(pw);
                    }
                }
            }
            "autostart" => {
                current.auto_start = matches!(
                    val.to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes" | "forced"
                );
            }
            _ => {}
        }
    }

    if has_fields && !current.urls.is_empty() {
        jobs.push(current);
    }

    if jobs.is_empty() {
        return Err(CoreError::InvalidInput(
            "crawljob file contains no valid HTTP/HTTPS URLs".to_string(),
        ));
    }

    Ok(jobs)
}

fn parse_crawljob_passwords(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[') {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(trimmed) {
            return list
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }

    trimmed
        .split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn collect_http_urls_from_fragment(
    fragment: &str,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    for raw in fragment.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let token =
            raw.trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']'));
        if token.is_empty() {
            continue;
        }
        if crate::debrid::is_magnet_url(token) {
            let s = token.to_string();
            if seen.insert(s.clone()) {
                out.push(s);
            }
            continue;
        }
        if let Ok(parsed) = Url::parse(token) {
            if parsed.scheme() == "http" || parsed.scheme() == "https" {
                let s = parsed.to_string();
                if seen.insert(s.clone()) {
                    out.push(s);
                }
            }
        }
    }
}

async fn move_to_archive_dir(src: &Path, dest_dir: &Path) -> CoreResult<PathBuf> {
    tokio::fs::create_dir_all(dest_dir).await?;
    let dest = unique_dest_path(dest_dir, src);
    if tokio::fs::rename(src, &dest).await.is_err() {
        tokio::fs::copy(src, &dest).await?;
        tokio::fs::remove_file(src).await?;
    }
    Ok(dest)
}

fn unique_dest_path(dest_dir: &Path, src: &Path) -> PathBuf {
    let file_name = src
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("watched_file");
    let candidate = dest_dir.join(file_name);
    if !candidate.exists() {
        return candidate;
    }

    let stem = src
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("watched_file");
    let ext = src.extension().and_then(|s| s.to_str());
    let ts = unix_millis();
    for idx in 0..1000 {
        let name = match ext {
            Some(e) if !e.is_empty() => {
                if idx == 0 {
                    format!("{stem}_{ts}.{e}")
                } else {
                    format!("{stem}_{ts}_{idx}.{e}")
                }
            }
            _ => {
                if idx == 0 {
                    format!("{stem}_{ts}")
                } else {
                    format!("{stem}_{ts}_{idx}")
                }
            }
        };
        let next = dest_dir.join(name);
        if !next.exists() {
            return next;
        }
    }
    dest_dir.join(format!("{file_name}_{ts}"))
}

async fn write_failure_log(dest_file: &Path, original_name: &str, error_msg: &str) {
    let log_path = PathBuf::from(format!("{}.error.log", dest_file.display()));
    let content = format!(
        "timestamp_ms: {}\nfile: {}\nerror: {}\n",
        unix_millis(),
        original_name,
        error_msg
    );
    let _ = tokio::fs::write(&log_path, content).await;
}

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::downloader::CoreConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    struct TempWatchDir(PathBuf);

    impl TempWatchDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("winchr_fw_{prefix}_{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempWatchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parses_crawljob_fields_urls_and_passwords() {
        let sample = "\
            # comment line\n\
            text=https://example.org/a.part1.rar https://example.org/a.part1.rar\\nhttps://example.org/a.part2.rar\n\
            packageName=Linux ISO\n\
            downloadFolder=/downloads/linux\n\
            extractPasswords=[\"secret1\", \"secret2\"]\n\
            autoStart=TRUE\n\
            \n\
            ->NEW ENTRY<-\n\
            text=https://example.org/b.zip\n\
            packageName=Single Pass\n\
            extractPasswords=plain-pass\n\
            autoStart=false\n";

        let jobs = parse_crawljob(sample).unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(
            jobs[0].urls,
            vec![
                "https://example.org/a.part1.rar".to_string(),
                "https://example.org/a.part2.rar".to_string(),
            ]
        );
        assert_eq!(jobs[0].package_name.as_deref(), Some("Linux ISO"));
        assert_eq!(jobs[0].download_folder.as_deref(), Some("/downloads/linux"));
        assert_eq!(
            jobs[0].extract_passwords,
            vec!["secret1".to_string(), "secret2".to_string()]
        );
        assert!(jobs[0].auto_start);

        assert_eq!(jobs[1].urls, vec!["https://example.org/b.zip".to_string()]);
        assert_eq!(jobs[1].package_name.as_deref(), Some("Single Pass"));
        assert_eq!(jobs[1].extract_passwords, vec!["plain-pass".to_string()]);
        assert!(!jobs[1].auto_start);
    }

    #[test]
    fn malformed_crawljob_without_urls_returns_error() {
        let bad = "packageName=Empty\nautoStart=false\n";
        assert!(parse_crawljob(bad).is_err());
    }

    #[tokio::test]
    async fn folder_watch_ingests_and_moves_to_processed_and_failed() {
        let tmp = TempWatchDir::new("ingest");
        let watch_dir = tmp.0.join("watch");
        let save_dir = tmp.0.join("downloads");
        std::fs::create_dir_all(&watch_dir).unwrap();

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = mock_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 128\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let engine = Arc::new(
            CoreEngine::new(CoreConfig {
                db_path: tmp.0.join("winchr.db"),
                default_save_dir: save_dir,
                ..CoreConfig::default()
            })
            .unwrap(),
        );

        let crawl_path = watch_dir.join("release.crawljob");
        std::fs::write(
            &crawl_path,
            format!(
                "text=http://{mock_addr}/archive.rar\npackageName=Watched Release\nextractPasswords=[\"pw-99\"]\nautoStart=false\n"
            ),
        )
        .unwrap();

        let txt_path = watch_dir.join("links.txt");
        std::fs::write(
            &txt_path,
            format!("# comment\nhttp://{mock_addr}/one.bin\nhttp://{mock_addr}/one.bin\n"),
        )
        .unwrap();

        let bad_path = watch_dir.join("broken.crawljob");
        std::fs::write(&bad_path, "not-a-valid-line").unwrap();

        let report = scan_watch_dir_once(&engine, &watch_dir).await.unwrap();
        assert_eq!(report.processed.len(), 2);
        assert_eq!(report.failed.len(), 1);

        assert!(!crawl_path.exists());
        assert!(!txt_path.exists());
        assert!(!bad_path.exists());
        assert!(watch_dir
            .join("processed")
            .join("release.crawljob")
            .exists());
        assert!(watch_dir.join("processed").join("links.txt").exists());
        assert!(watch_dir.join("failed").join("broken.crawljob").exists());
        assert!(watch_dir
            .join("failed")
            .join("broken.crawljob.error.log")
            .exists());

        // Subsequent scan must not re-ingest moved files
        let second = scan_watch_dir_once(&engine, &watch_dir).await.unwrap();
        assert!(second.processed.is_empty());
        assert!(second.failed.is_empty());

        let packages = engine.list_packages().await.unwrap();
        assert_eq!(packages.len(), 2);
        let watched = packages
            .iter()
            .find(|p| p.package.name == "Watched Release")
            .expect("Watched Release package must be staged");
        assert_eq!(
            watched.package.explicit_passwords,
            vec!["pw-99".to_string()]
        );
        assert_eq!(watched.downloads.len(), 1);
        assert_eq!(watched.downloads[0].filename, "archive.rar");
    }

    #[tokio::test]
    async fn scan_watch_dir_routes_torrent_files_and_handles_debrid_failure() {
        use crate::debrid::RealDebridProvider;
        use axum::extract::Path as AxumPath;
        use axum::http::StatusCode;
        use axum::routing::{get as ax_get, post as ax_post, put as ax_put};
        use axum::Form;

        let tmp = TempWatchDir::new("torrent");
        let watch_dir = tmp.0.join("watch");
        let save_dir = tmp.0.join("downloads");
        std::fs::create_dir_all(&watch_dir).unwrap();

        let engine = Arc::new(
            CoreEngine::new(CoreConfig {
                db_path: tmp.0.join("winchr.db"),
                default_save_dir: save_dir,
                ..CoreConfig::default()
            })
            .unwrap(),
        );

        let no_debrid_torrent = watch_dir.join("no_debrid.torrent");
        std::fs::write(&no_debrid_torrent, b"d8:announce4:test4:infode").unwrap();
        let report_fail = scan_watch_dir_once(&engine, &watch_dir).await.unwrap();
        assert_eq!(report_fail.failed.len(), 1);
        assert!(watch_dir.join("failed").join("no_debrid.torrent").exists());
        assert!(watch_dir
            .join("failed")
            .join("no_debrid.torrent.error.log")
            .exists());

        let app = axum::Router::new()
            .route(
                "/torrents/addTorrent",
                ax_put(|| async { axum::Json(serde_json::json!({ "id": "TOR1" })) }),
            )
            .route(
                "/torrents/selectFiles/{id}",
                ax_post(|AxumPath(_): AxumPath<String>| async { StatusCode::NO_CONTENT }),
            )
            .route(
                "/torrents/info/{id}",
                ax_get(|| async {
                    axum::Json(serde_json::json!({
                        "status": "downloaded",
                        "progress": 100.0,
                        "links": ["https://real-debrid.com/d/WATCH1"]
                    }))
                }),
            )
            .route(
                "/unrestrict/link",
                ax_post(|Form(_): Form<Vec<(String, String)>>| async {
                    axum::Json(serde_json::json!({
                        "download": "https://cdn.rd.example/watched.iso",
                        "filename": "watched.iso",
                        "filesize": 8192
                    }))
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        engine.set_test_debrid_providers(vec![Arc::new(RealDebridProvider::with_base_url(
            reqwest::Client::new(),
            "rd_ok",
            format!("http://{addr}"),
        ))]);

        let ok_torrent = watch_dir.join("linux.torrent");
        std::fs::write(&ok_torrent, b"d8:announce4:test4:infode").unwrap();
        let report_ok = scan_watch_dir_once(&engine, &watch_dir).await.unwrap();
        assert_eq!(report_ok.processed.len(), 1);
        assert!(watch_dir.join("processed").join("linux.torrent").exists());
        assert!(!ok_torrent.exists());

        let pkgs = engine.list_packages().await.unwrap();
        assert!(pkgs
            .iter()
            .any(|p| p.downloads.iter().any(|d| d.filename == "watched.iso")));
    }
}
