use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::debrid::host_matches;
use crate::error::{CoreError, CoreResult};
use crate::extractor::find_command_path;
use crate::models::{Download, DownloadStatus, ProgressEvent};

const MEGA_HOSTS: [&str; 3] = ["mega.nz", "mega.co.nz", "mega.io"];

pub fn is_mega_url(url: &Url) -> bool {
    if url.scheme() != "http" && url.scheme() != "https" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let set: HashSet<String> = MEGA_HOSTS.iter().map(|s| (*s).to_string()).collect();
    host_matches(host, &set)
}

pub fn detect_looker_tool(override_path: Option<&str>) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    if let Some(custom) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(custom.to_string());
    }
    if let Ok(env_path) = std::env::var("WINCHR_LOOKER_PATH") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            candidates.push(trimmed.to_string());
        }
    }
    candidates.push("looker".to_string());
    #[cfg(windows)]
    candidates.push("looker.exe".to_string());

    let refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
    find_command_path(&refs)
}

pub fn mega_placeholder_filename(url: &Url) -> String {
    let seg = url
        .path_segments()
        .and_then(|mut s| s.rfind(|part| !part.is_empty()))
        .unwrap_or("mega")
        .split('#')
        .next()
        .unwrap_or("mega");
    let clean: String = seg
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    if clean.is_empty() {
        "mega_download".to_string()
    } else {
        format!("mega_{clean}")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum LookerLineEvent {
    Progress {
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
        speed_bps: u64,
        eta_secs: Option<u64>,
    },
    Done {
        total_bytes: Option<u64>,
        output_path: Option<PathBuf>,
    },
    Failed(String),
}

pub fn parse_looker_progress_line(line: &str) -> Option<LookerLineEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(rest) = trimmed.strip_prefix("[FAILED]") {
        let msg = rest.trim();
        return Some(LookerLineEvent::Failed(if msg.is_empty() {
            "looker transfer failed".to_string()
        } else {
            msg.to_string()
        }));
    }

    if trimmed.starts_with("[CANCELLED]") {
        return Some(LookerLineEvent::Failed(
            "looker transfer cancelled".to_string(),
        ));
    }

    if let Some(rest) = trimmed.strip_prefix("[DONE]") {
        let total_bytes = rest
            .split('(')
            .nth(1)
            .and_then(|s| s.split(')').next())
            .and_then(parse_mb_token);
        let output_path = rest
            .split("->")
            .nth(1)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        return Some(LookerLineEvent::Done {
            total_bytes,
            output_path,
        });
    }

    // Standard looker progress format:
    // [<title>]  42.5% | 12.34/29.00 MB |  5.12 MB/s | DIRECT
    if trimmed.starts_with('[') {
        if let Some(bracket_end) = trimmed.find(']') {
            let metrics = trimmed[bracket_end + 1..].trim();
            let pct = metrics
                .split('|')
                .next()
                .and_then(|p| p.trim().strip_suffix('%'))
                .and_then(|p| p.trim().parse::<f64>().ok());

            let parts: Vec<&str> = metrics.split('|').map(str::trim).collect();
            let mut downloaded_bytes = 0u64;
            let mut total_bytes = None;
            let mut speed_bps = 0u64;

            for part in &parts {
                if let Some(speed_prefix) = part.strip_suffix("/s") {
                    if let Some(bps) = parse_mb_token(speed_prefix) {
                        speed_bps = bps;
                    }
                } else if let Some((dl_str, tot_str)) = part.split_once('/') {
                    if let Some(tot) = parse_mb_token(tot_str) {
                        total_bytes = Some(tot);
                        downloaded_bytes = parse_mb_token(dl_str).unwrap_or_else(|| {
                            pct.map(|p| ((p.clamp(0.0, 100.0) / 100.0) * tot as f64).round() as u64)
                                .unwrap_or(0)
                        });
                    }
                }
            }

            if pct.is_some() || total_bytes.is_some() || speed_bps > 0 {
                let eta_secs = match (total_bytes, speed_bps) {
                    (Some(tot), spd) if spd > 0 && downloaded_bytes < tot => {
                        Some((tot - downloaded_bytes).div_ceil(spd))
                    }
                    _ => None,
                };
                return Some(LookerLineEvent::Progress {
                    downloaded_bytes,
                    total_bytes,
                    speed_bps,
                    eta_secs,
                });
            }
        }
    }

    None
}

fn parse_mb_token(raw: &str) -> Option<u64> {
    let t = raw.trim();
    let num_end = t
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(t.len());
    if num_end == 0 {
        return None;
    }
    let val: f64 = t[..num_end].parse().ok()?;
    let unit = t[num_end..].trim().to_ascii_lowercase();
    let mult = match unit.as_str() {
        "" | "mb" | "mib" => 1024.0 * 1024.0,
        "b" => 1.0,
        "kb" | "kib" => 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((val * mult).round() as u64)
}

pub async fn run_looker_download(
    download: &Download,
    work_dir: &Path,
    looker_bin: &str,
    tx: &broadcast::Sender<ProgressEvent>,
    token: &CancellationToken,
) -> CoreResult<(u64, Option<u64>, Option<PathBuf>)> {
    tokio::fs::create_dir_all(work_dir).await?;

    let mut cmd = Command::new(looker_bin);
    cmd.args(["dl", &download.url, "-o"])
        .arg(work_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| {
        CoreError::Protocol(format!("failed launching looker CLI '{looker_bin}': {e}"))
    })?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CoreError::Protocol("looker stdout unavailable".to_string()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| CoreError::Protocol("looker stderr unavailable".to_string()))?;

    let mut out_lines = BufReader::new(stdout).lines();
    let mut err_lines = BufReader::new(stderr).lines();
    let mut out_eof = false;
    let mut err_eof = false;

    let mut last_downloaded = download.downloaded_bytes;
    let mut last_total = download.total_bytes;
    let mut done_path: Option<PathBuf> = None;
    let mut last_failed: Option<String> = None;
    let mut stderr_tail: Vec<String> = Vec::new();
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    loop {
        if token.is_cancelled() {
            let _ = child.kill().await;
            return Ok((last_downloaded, last_total, None));
        }

        if out_eof && err_eof {
            break;
        }

        tokio::select! {
            _ = token.cancelled() => {
                let _ = child.kill().await;
                return Ok((last_downloaded, last_total, None));
            }
            res = out_lines.next_line(), if !out_eof => {
                match res {
                    Ok(Some(line)) => {
                        match parse_looker_progress_line(&line) {
                            Some(LookerLineEvent::Progress {
                                downloaded_bytes,
                                total_bytes,
                                speed_bps,
                                eta_secs,
                            }) => {
                                last_downloaded = downloaded_bytes;
                                if total_bytes.is_some() {
                                    last_total = total_bytes;
                                }
                                if last_emit.elapsed() >= Duration::from_millis(200) {
                                    last_emit = Instant::now();
                                    let _ = tx.send(ProgressEvent {
                                        download_id: download.id.clone(),
                                        downloaded_bytes: last_downloaded,
                                        total_bytes: last_total,
                                        speed_bps,
                                        eta_secs,
                                        status: DownloadStatus::Downloading,
                                        error: None,
                                        url: None,
                                        checksum_status: None,
                                    });
                                }
                            }
                            Some(LookerLineEvent::Done { total_bytes, output_path }) => {
                                if let Some(tot) = total_bytes {
                                    last_total = Some(tot);
                                    last_downloaded = tot;
                                }
                                done_path = output_path;
                            }
                            Some(LookerLineEvent::Failed(msg)) => {
                                last_failed = Some(msg);
                            }
                            None => {}
                        }
                    }
                    Ok(None) | Err(_) => out_eof = true,
                }
            }
            res = err_lines.next_line(), if !err_eof => {
                match res {
                    Ok(Some(line)) => {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            if let Some(LookerLineEvent::Failed(msg)) = parse_looker_progress_line(trimmed) {
                                last_failed = Some(msg);
                            }
                            stderr_tail.push(trimmed.to_string());
                            if stderr_tail.len() > 8 {
                                stderr_tail.remove(0);
                            }
                        }
                    }
                    Ok(None) | Err(_) => err_eof = true,
                }
            }
        }
    }

    let status = child.wait().await?;
    if !status.success() {
        let msg = last_failed
            .or_else(|| stderr_tail.pop())
            .unwrap_or_else(|| format!("looker exited with status {status}"));
        return Err(CoreError::Protocol(format!("looker failed: {msg}")));
    }

    Ok((last_downloaded, last_total, done_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_mega_hosts_and_parses_looker_cli_lines() {
        assert!(is_mega_url(
            &Url::parse("https://mega.nz/file/abc#key").unwrap()
        ));
        assert!(is_mega_url(
            &Url::parse("https://mega.co.nz/#!abc!key").unwrap()
        ));
        assert!(!is_mega_url(
            &Url::parse("https://example.org/file.bin").unwrap()
        ));

        match parse_looker_progress_line(
            "[Archive.zip]  50.0% | 10.00/20.00 MB |  5.00 MB/s | DIRECT",
        )
        .unwrap()
        {
            LookerLineEvent::Progress {
                downloaded_bytes,
                total_bytes,
                speed_bps,
                eta_secs,
            } => {
                assert_eq!(downloaded_bytes, 10 * 1024 * 1024);
                assert_eq!(total_bytes, Some(20 * 1024 * 1024));
                assert_eq!(speed_bps, 5 * 1024 * 1024);
                assert_eq!(eta_secs, Some(2));
            }
            other => panic!("unexpected parse result: {other:?}"),
        }

        match parse_looker_progress_line(
            "[DONE] Archive.zip | 100.0% (20.00 MB) -> C:\\out\\Archive.zip",
        )
        .unwrap()
        {
            LookerLineEvent::Done {
                total_bytes,
                output_path,
            } => {
                assert_eq!(total_bytes, Some(20 * 1024 * 1024));
                assert_eq!(output_path, Some(PathBuf::from("C:\\out\\Archive.zip")));
            }
            other => panic!("unexpected DONE parse: {other:?}"),
        }

        assert_eq!(
            parse_looker_progress_line("[FAILED] Archive.zip: 509 bandwidth exceeded"),
            Some(LookerLineEvent::Failed(
                "Archive.zip: 509 bandwidth exceeded".to_string()
            ))
        );
    }

    #[tokio::test]
    async fn run_looker_download_returns_clean_error_when_missing() {
        let dl = Download {
            id: "d-mega".to_string(),
            package_id: "p-mega".to_string(),
            url: "https://mega.nz/file/demo#key".to_string(),
            source_url: None,
            filename: "mega_demo".to_string(),
            total_bytes: None,
            downloaded_bytes: 0,
            status: DownloadStatus::Queued,
            supports_range: false,
            error: None,
            checksum_status: None,
            created_at: 0,
            headers: None,
            is_media: false,
            media_formats: Vec::new(),
            selected_format: None,
            auto_extract: false,
            priority: crate::models::DownloadPriority::Normal,
            disabled: false,
            mirrors: Vec::new(),
        };
        let (tx, _rx) = broadcast::channel(8);
        let token = CancellationToken::new();
        let err = run_looker_download(
            &dl,
            Path::new("."),
            "__nonexistent_winchr_looker_binary__",
            &tx,
            &token,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("looker"));
    }
}
