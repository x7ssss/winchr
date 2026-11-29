use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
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
use crate::models::{Download, DownloadStatus, ProgressEvent};

const MEGA_HOSTS: [&str; 3] = ["mega.nz", "mega.co.nz", "mega.io"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExternalToolKind {
    Looker,
    SevenZip,
    Unrar,
    YtDlp,
    Ffmpeg,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ToolSearchEnv {
    pub path_var: Option<OsString>,
    pub winchr_looker_path: Option<String>,
    pub local_app_data: Option<String>,
    pub user_profile: Option<String>,
    pub include_windows_fallbacks: bool,
}

impl ToolSearchEnv {
    pub(crate) fn from_process() -> Self {
        let local_app_data = std::env::var("LOCALAPPDATA")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                #[cfg(windows)]
                {
                    dirs_next::data_local_dir().map(|p| p.to_string_lossy().into_owned())
                }
                #[cfg(not(windows))]
                {
                    None
                }
            });
        let user_profile = std::env::var("USERPROFILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                #[cfg(windows)]
                {
                    dirs_next::home_dir().map(|p| p.to_string_lossy().into_owned())
                }
                #[cfg(not(windows))]
                {
                    None
                }
            });
        let winchr_looker_path = std::env::var("WINCHR_LOOKER_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Self {
            path_var: std::env::var_os("PATH"),
            winchr_looker_path,
            local_app_data,
            user_profile,
            include_windows_fallbacks: cfg!(windows),
        }
    }
}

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

#[cfg(any(windows, test))]
pub(crate) fn windows_fallback_paths(
    kind: ExternalToolKind,
    local_app_data: Option<&str>,
    user_profile: Option<&str>,
) -> Vec<PathBuf> {
    let local_app_dir = local_app_data
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let user_home_dir = user_profile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let mut out = Vec::new();
    match kind {
        ExternalToolKind::Looker => {
            if let Some(ref base) = local_app_dir {
                out.push(base.join("Looker").join("looker.exe"));
                out.push(base.join("Programs").join("Looker").join("looker.exe"));
            }
            out.push(PathBuf::from(r"C:\Program Files\Looker\looker.exe"));
            if let Some(ref home) = user_home_dir {
                out.push(home.join(".local").join("bin").join("looker.exe"));
            }
        }
        ExternalToolKind::SevenZip => {
            out.push(PathBuf::from(r"C:\Program Files\7-Zip\7z.exe"));
            out.push(PathBuf::from(r"C:\Program Files (x86)\7-Zip\7z.exe"));
        }
        ExternalToolKind::Unrar => {
            out.push(PathBuf::from(r"C:\Program Files\WinRAR\UnRAR.exe"));
            out.push(PathBuf::from(r"C:\Program Files (x86)\WinRAR\UnRAR.exe"));
        }
        ExternalToolKind::YtDlp => {
            if let Some(ref base) = local_app_dir {
                out.push(
                    base.join("Microsoft")
                        .join("WinGet")
                        .join("Links")
                        .join("yt-dlp.exe"),
                );
            }
            if let Some(ref home) = user_home_dir {
                out.push(home.join("scoop").join("shims").join("yt-dlp.exe"));
            }
        }
        ExternalToolKind::Ffmpeg => {
            if let Some(ref base) = local_app_dir {
                out.push(
                    base.join("Microsoft")
                        .join("WinGet")
                        .join("Links")
                        .join("ffmpeg.exe"),
                );
            }
            if let Some(ref home) = user_home_dir {
                out.push(home.join("scoop").join("shims").join("ffmpeg.exe"));
            }
        }
    }
    out
}

pub(crate) fn find_command_in_path(
    candidate: &str,
    path_var: Option<&OsStr>,
    windows_style: bool,
) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if p.components().count() > 1 || p.is_absolute() {
        if p.is_file() {
            return Some(p.to_string_lossy().into_owned());
        }
        return None;
    }

    let paths = path_var?;
    for dir in std::env::split_paths(paths) {
        if windows_style && !trimmed.to_ascii_lowercase().ends_with(".exe") {
            let exe = dir.join(format!("{trimmed}.exe"));
            if exe.is_file() {
                return Some(exe.to_string_lossy().into_owned());
            }
        }
        let full = dir.join(trimmed);
        if full.is_file() {
            return Some(full.to_string_lossy().into_owned());
        }
    }
    None
}

pub(crate) fn resolve_tool_candidates_with_env(
    kind: ExternalToolKind,
    override_path: Option<&str>,
    env: &ToolSearchEnv,
) -> Vec<String> {
    let custom = override_path.map(str::trim).filter(|s| !s.is_empty());
    let mut resolved = Vec::new();
    let mut seen = HashSet::new();

    let mut push_if_found = |candidate: &str| {
        if let Some(path) = find_command_in_path(
            candidate,
            env.path_var.as_deref(),
            env.include_windows_fallbacks,
        ) {
            if seen.insert(path.to_ascii_lowercase()) {
                resolved.push(path);
            }
        }
    };

    // Respect explicit custom path settings cleanly for yt-dlp / ffmpeg instead of falling
    // back to global installs when the user configured a specific executable path.
    if let Some(explicit) = custom {
        push_if_found(explicit);
        if matches!(kind, ExternalToolKind::YtDlp | ExternalToolKind::Ffmpeg) {
            return resolved;
        }
    }

    if kind == ExternalToolKind::Looker {
        if let Some(ref env_path) = env.winchr_looker_path {
            push_if_found(env_path);
        }
    }

    // 1. Check PATH first for every tool.
    match kind {
        ExternalToolKind::Looker => {
            push_if_found("looker");
        }
        ExternalToolKind::SevenZip => {
            push_if_found("7z");
            push_if_found("7zz");
        }
        ExternalToolKind::Unrar => {
            push_if_found("unrar");
        }
        ExternalToolKind::YtDlp => {
            push_if_found("yt-dlp");
        }
        ExternalToolKind::Ffmpeg => {
            push_if_found("ffmpeg");
        }
    }

    // 2. Windows default install fallbacks when not found (or for additional candidates).
    if env.include_windows_fallbacks {
        #[cfg(any(windows, test))]
        {
            for path in windows_fallback_paths(
                kind,
                env.local_app_data.as_deref(),
                env.user_profile.as_deref(),
            ) {
                if path.is_file() {
                    let s = path.to_string_lossy().into_owned();
                    if seen.insert(s.to_ascii_lowercase()) {
                        resolved.push(s);
                    }
                }
            }
        }
    }

    resolved
}

pub(crate) fn detect_tool_with_env(
    kind: ExternalToolKind,
    override_path: Option<&str>,
    env: &ToolSearchEnv,
) -> Option<String> {
    resolve_tool_candidates_with_env(kind, override_path, env)
        .into_iter()
        .next()
}

pub fn detect_looker_tool(override_path: Option<&str>) -> Option<String> {
    detect_tool_with_env(
        ExternalToolKind::Looker,
        override_path,
        &ToolSearchEnv::from_process(),
    )
}

pub(crate) fn detect_seven_zip_tool() -> Option<String> {
    detect_tool_with_env(
        ExternalToolKind::SevenZip,
        None,
        &ToolSearchEnv::from_process(),
    )
}

pub(crate) fn detect_unrar_tool() -> Option<String> {
    detect_tool_with_env(
        ExternalToolKind::Unrar,
        None,
        &ToolSearchEnv::from_process(),
    )
}

pub(crate) fn resolve_seven_zip_candidates() -> Vec<String> {
    resolve_tool_candidates_with_env(
        ExternalToolKind::SevenZip,
        None,
        &ToolSearchEnv::from_process(),
    )
}

pub(crate) fn resolve_unrar_candidates() -> Vec<String> {
    resolve_tool_candidates_with_env(
        ExternalToolKind::Unrar,
        None,
        &ToolSearchEnv::from_process(),
    )
}

pub(crate) fn detect_ytdlp_tool(override_path: Option<&str>) -> Option<String> {
    detect_tool_with_env(
        ExternalToolKind::YtDlp,
        override_path,
        &ToolSearchEnv::from_process(),
    )
}

pub(crate) fn detect_ffmpeg_tool(override_path: Option<&str>) -> Option<String> {
    detect_tool_with_env(
        ExternalToolKind::Ffmpeg,
        override_path,
        &ToolSearchEnv::from_process(),
    )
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

    #[test]
    fn windows_fallbacks_resolve_after_path_for_all_tools() {
        let root = std::env::temp_dir().join(format!("winchr_tools_test_{}", uuid::Uuid::new_v4()));
        let path_dir = root.join("path_bin");
        let local_app = root.join("LocalAppData");
        let user_prof = root.join("UserProfile");

        let looker_local = local_app.join("Looker").join("looker.exe");
        let looker_programs = local_app.join("Programs").join("Looker").join("looker.exe");
        let looker_user = user_prof.join(".local").join("bin").join("looker.exe");
        let ytdlp_winget = local_app
            .join("Microsoft")
            .join("WinGet")
            .join("Links")
            .join("yt-dlp.exe");
        let ytdlp_scoop = user_prof.join("scoop").join("shims").join("yt-dlp.exe");
        let ffmpeg_winget = local_app
            .join("Microsoft")
            .join("WinGet")
            .join("Links")
            .join("ffmpeg.exe");
        let ffmpeg_scoop = user_prof.join("scoop").join("shims").join("ffmpeg.exe");

        for p in [
            &looker_local,
            &looker_programs,
            &looker_user,
            &ytdlp_winget,
            &ytdlp_scoop,
            &ffmpeg_winget,
            &ffmpeg_scoop,
        ] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"exe").unwrap();
        }
        std::fs::create_dir_all(&path_dir).unwrap();

        let local_str = local_app.to_string_lossy().into_owned();
        let user_str = user_prof.to_string_lossy().into_owned();

        // 1. Verify exact fallback path tables for all 5 tools
        assert_eq!(
            windows_fallback_paths(ExternalToolKind::Looker, Some(&local_str), Some(&user_str)),
            vec![
                looker_local.clone(),
                looker_programs.clone(),
                PathBuf::from(r"C:\Program Files\Looker\looker.exe"),
                looker_user.clone(),
            ]
        );
        assert_eq!(
            windows_fallback_paths(ExternalToolKind::SevenZip, None, None),
            vec![
                PathBuf::from(r"C:\Program Files\7-Zip\7z.exe"),
                PathBuf::from(r"C:\Program Files (x86)\7-Zip\7z.exe"),
            ]
        );
        assert_eq!(
            windows_fallback_paths(ExternalToolKind::Unrar, None, None),
            vec![
                PathBuf::from(r"C:\Program Files\WinRAR\UnRAR.exe"),
                PathBuf::from(r"C:\Program Files (x86)\WinRAR\UnRAR.exe"),
            ]
        );
        assert_eq!(
            windows_fallback_paths(ExternalToolKind::YtDlp, Some(&local_str), Some(&user_str)),
            vec![ytdlp_winget.clone(), ytdlp_scoop.clone()]
        );
        assert_eq!(
            windows_fallback_paths(ExternalToolKind::Ffmpeg, Some(&local_str), Some(&user_str)),
            vec![ffmpeg_winget.clone(), ffmpeg_scoop.clone()]
        );
        // Empty env vars must never synthesize relative fallback paths
        assert!(windows_fallback_paths(ExternalToolKind::YtDlp, Some(""), Some("  ")).is_empty());

        // 2. Empty PATH falls back through Windows default locations in order
        let env_no_path = ToolSearchEnv {
            path_var: None,
            winchr_looker_path: None,
            local_app_data: Some(local_str.clone()),
            user_profile: Some(user_str.clone()),
            include_windows_fallbacks: true,
        };
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::Looker, None, &env_no_path).as_deref(),
            Some(looker_local.to_string_lossy().as_ref())
        );
        std::fs::remove_file(&looker_local).unwrap();
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::Looker, None, &env_no_path).as_deref(),
            Some(looker_programs.to_string_lossy().as_ref())
        );
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::YtDlp, None, &env_no_path).as_deref(),
            Some(ytdlp_winget.to_string_lossy().as_ref())
        );
        std::fs::remove_file(&ytdlp_winget).unwrap();
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::YtDlp, None, &env_no_path).as_deref(),
            Some(ytdlp_scoop.to_string_lossy().as_ref())
        );
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::Ffmpeg, None, &env_no_path).as_deref(),
            Some(ffmpeg_winget.to_string_lossy().as_ref())
        );
        std::fs::remove_file(&ffmpeg_winget).unwrap();
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::Ffmpeg, None, &env_no_path).as_deref(),
            Some(ffmpeg_scoop.to_string_lossy().as_ref())
        );

        // Explicit custom yt-dlp override must not fall back to WinGet/Scoop when nonexistent
        assert_eq!(
            detect_tool_with_env(
                ExternalToolKind::YtDlp,
                Some("nonexistent-custom-ytdlp"),
                &env_no_path
            ),
            None
        );

        // 3. PATH entries always take precedence over Windows fallback paths
        let path_looker = path_dir.join("looker.exe");
        let path_7z = path_dir.join("7z.exe");
        let path_unrar = path_dir.join("unrar.exe");
        let path_ytdlp = path_dir.join("yt-dlp.exe");
        let path_ffmpeg = path_dir.join("ffmpeg.exe");
        for p in [
            &path_looker,
            &path_7z,
            &path_unrar,
            &path_ytdlp,
            &path_ffmpeg,
        ] {
            std::fs::write(p, b"path-exe").unwrap();
        }
        let joined_path = std::env::join_paths([&path_dir]).unwrap();
        let env_with_path = ToolSearchEnv {
            path_var: Some(joined_path),
            winchr_looker_path: None,
            local_app_data: Some(local_str),
            user_profile: Some(user_str),
            include_windows_fallbacks: true,
        };
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::Looker, None, &env_with_path).as_deref(),
            Some(path_looker.to_string_lossy().as_ref())
        );
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::SevenZip, None, &env_with_path).as_deref(),
            Some(path_7z.to_string_lossy().as_ref())
        );
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::Unrar, None, &env_with_path).as_deref(),
            Some(path_unrar.to_string_lossy().as_ref())
        );
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::YtDlp, None, &env_with_path).as_deref(),
            Some(path_ytdlp.to_string_lossy().as_ref())
        );
        assert_eq!(
            detect_tool_with_env(ExternalToolKind::Ffmpeg, None, &env_with_path).as_deref(),
            Some(path_ffmpeg.to_string_lossy().as_ref())
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
