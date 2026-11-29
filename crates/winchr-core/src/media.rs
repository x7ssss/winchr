use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;
use uuid::Uuid;

use crate::cookies::CookieJar;
use crate::debrid::host_matches;
use crate::error::{CoreError, CoreResult};
use crate::extractor::find_command_path;
use crate::grabber::sanitize_filename;
use crate::models::{Download, DownloadStatus, MediaFormatOption, ProbedUrl, ProgressEvent};

const MEDIA_HOSTS: [&str; 14] = [
    "youtube.com",
    "youtu.be",
    "music.youtube.com",
    "vimeo.com",
    "twitch.tv",
    "clips.twitch.tv",
    "dailymotion.com",
    "soundcloud.com",
    "bandcamp.com",
    "bilibili.com",
    "tiktok.com",
    "rumble.com",
    "odysee.com",
    "peertube.social",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaToolsStatus {
    pub ytdlp: Option<String>,
    pub ffmpeg: Option<String>,
}

pub fn detect_media_tools(
    ytdlp_override: Option<&str>,
    ffmpeg_override: Option<&str>,
) -> MediaToolsStatus {
    let mut ytdlp_candidates: Vec<&str> = Vec::new();
    if let Some(custom) = ytdlp_override.map(str::trim).filter(|s| !s.is_empty()) {
        ytdlp_candidates.push(custom);
    }
    ytdlp_candidates.extend_from_slice(&[
        "yt-dlp",
        #[cfg(windows)]
        "yt-dlp.exe",
    ]);

    let mut ffmpeg_candidates: Vec<&str> = Vec::new();
    if let Some(custom) = ffmpeg_override.map(str::trim).filter(|s| !s.is_empty()) {
        ffmpeg_candidates.push(custom);
    }
    ffmpeg_candidates.extend_from_slice(&[
        "ffmpeg",
        #[cfg(windows)]
        "ffmpeg.exe",
    ]);

    MediaToolsStatus {
        ytdlp: find_command_path(&ytdlp_candidates),
        ffmpeg: find_command_path(&ffmpeg_candidates),
    }
}

pub fn is_known_media_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let set: HashSet<String> = MEDIA_HOSTS.iter().map(|s| (*s).to_string()).collect();
    host_matches(host, &set)
}

#[derive(Debug, Deserialize)]
struct YtDlpJson {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    ext: Option<String>,
    #[serde(default)]
    filesize: Option<u64>,
    #[serde(default)]
    filesize_approx: Option<u64>,
    #[serde(default)]
    formats: Vec<YtDlpRawFormat>,
}

#[derive(Debug, Deserialize)]
struct YtDlpRawFormat {
    #[serde(default)]
    format_id: String,
    #[serde(default)]
    ext: Option<String>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    vcodec: Option<String>,
    #[serde(default)]
    acodec: Option<String>,
    #[serde(default)]
    format_note: Option<String>,
    #[serde(default)]
    filesize: Option<u64>,
    #[serde(default)]
    filesize_approx: Option<u64>,
}

pub fn parse_ytdlp_metadata(json_str: &str, source_url: &str) -> CoreResult<ProbedUrl> {
    let meta: YtDlpJson = serde_json::from_str(json_str)
        .map_err(|e| CoreError::Protocol(format!("failed to parse yt-dlp metadata JSON: {e}")))?;

    let raw_title = meta
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("video");
    let normalized_title = raw_title.replace(['/', '\\'], "_");
    let clean_title = sanitize_filename(&normalized_title);
    let stem = if clean_title.is_empty() {
        "video".to_string()
    } else {
        clean_title
    };
    let ext = meta
        .ext
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mp4");
    let filename = format!("{stem}.{ext}");

    let mut options = Vec::new();
    let mut seen_ids = HashSet::new();

    let max_height = meta
        .formats
        .iter()
        .filter_map(|f| f.height)
        .max()
        .unwrap_or(0);

    let best_audio_size = meta
        .formats
        .iter()
        .filter(|f| f.vcodec.as_deref() == Some("none") && f.acodec.as_deref() != Some("none"))
        .filter_map(|f| f.filesize.or(f.filesize_approx))
        .max();

    let best_preset_id = "bv*[ext=mp4]+ba[ext=m4a]/b[ext=mp4]/bv*+ba/b".to_string();
    seen_ids.insert(best_preset_id.clone());
    options.push(MediaFormatOption {
        format_id: best_preset_id,
        label: "Best Video+Audio MP4".to_string(),
        ext: "mp4".to_string(),
        filesize: meta.filesize.or(meta.filesize_approx),
    });

    for tier in [2160u32, 1440, 1080, 720, 480, 360] {
        if max_height > 0 && max_height < tier {
            continue;
        }
        if max_height == 0 && tier > 1080 {
            continue;
        }
        let video_size = meta
            .formats
            .iter()
            .filter(|f| f.height == Some(tier) && f.vcodec.as_deref() != Some("none"))
            .filter_map(|f| f.filesize.or(f.filesize_approx))
            .max();
        let est_size = match (video_size, best_audio_size) {
            (Some(v), Some(a)) => Some(v + a),
            (Some(v), None) => Some(v),
            _ => None,
        };
        let fid = format!(
            "bv*[height<={tier}][ext=mp4]+ba[ext=m4a]/b[height<={tier}][ext=mp4]/bv*[height<={tier}]+ba/b[height<={tier}]"
        );
        if seen_ids.insert(fid.clone()) {
            options.push(MediaFormatOption {
                format_id: fid,
                label: format!("{tier}p MP4"),
                ext: "mp4".to_string(),
                filesize: est_size,
            });
        }
    }

    let audio_fid = "ba[ext=m4a]/ba/bestaudio".to_string();
    seen_ids.insert(audio_fid.clone());
    options.push(MediaFormatOption {
        format_id: audio_fid,
        label: "Best Audio (M4A/Opus)".to_string(),
        ext: "m4a".to_string(),
        filesize: best_audio_size,
    });

    for f in &meta.formats {
        let fid = f.format_id.trim();
        if fid.is_empty() || !seen_ids.insert(fid.to_string()) {
            continue;
        }
        let vnone = f.vcodec.as_deref() == Some("none");
        let anone = f.acodec.as_deref() == Some("none");
        if vnone && anone {
            continue;
        }
        let f_ext = f.ext.as_deref().unwrap_or("bin").to_string();
        if f_ext == "mhtml" {
            continue;
        }

        let mut parts = vec![fid.to_string()];
        if let Some(h) = f.height {
            parts.push(format!("{h}p"));
        } else if vnone {
            parts.push("audio".to_string());
        }
        parts.push(f_ext.clone());
        if let Some(note) = f.format_note.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(format!("({note})"));
        }

        options.push(MediaFormatOption {
            format_id: fid.to_string(),
            label: parts.join(" "),
            ext: f_ext,
            filesize: f.filesize.or(f.filesize_approx),
        });
    }

    let selected_format = options.first().map(|o| o.format_id.clone());
    let total_bytes = options.first().and_then(|o| o.filesize);

    Ok(ProbedUrl {
        url: source_url.to_string(),
        source_url: Some(source_url.to_string()),
        filename,
        total_bytes,
        supports_range: false,
        online: true,
        error: None,
        debrid_failed: false,
        headers: None,
        is_media: true,
        media_formats: options,
        selected_format,
        mirrors: Vec::new(),
    })
}

pub async fn probe_media_url(
    ytdlp_bin: &str,
    ffmpeg_bin: Option<&str>,
    url: &Url,
    cookie_jar: &CookieJar,
) -> CoreResult<ProbedUrl> {
    let temp_cookies = TempCookieFile::create_for_url(cookie_jar, url)?;

    let mut cmd = Command::new(ytdlp_bin);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);
    cmd.arg("-J").arg("--no-playlist").arg("--no-warnings");
    if let Some(ffmpeg) = ffmpeg_bin {
        cmd.arg("--ffmpeg-location").arg(ffmpeg);
    }
    if let Some(ref cfile) = temp_cookies {
        cmd.arg("--cookies").arg(&cfile.path);
    }
    cmd.arg(url.as_str());

    let output = tokio::time::timeout(Duration::from_secs(45), cmd.output())
        .await
        .map_err(|_| CoreError::Protocol("yt-dlp metadata probe timed out".to_string()))??;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty())
            .unwrap_or("yt-dlp failed to probe media URL");
        return Err(CoreError::Protocol(msg.to_string()));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_ytdlp_metadata(&stdout, url.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YtDlpProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub speed_bps: u64,
    pub eta_secs: Option<u64>,
}

pub fn parse_ytdlp_progress_line(line: &str) -> Option<YtDlpProgress> {
    let trimmed = line.trim();
    if let Some(payload) = trimmed.strip_prefix("WINCHR_PROG:") {
        let parts: Vec<&str> = payload.split('|').collect();
        if parts.len() < 5 {
            return None;
        }
        let downloaded = parse_opt_num(parts[0]).unwrap_or(0);
        let total = parse_opt_num(parts[1]).or_else(|| parse_opt_num(parts[2]));
        let speed = parse_opt_num(parts[3]).unwrap_or(0);
        let eta = parse_opt_num(parts[4]);
        return Some(YtDlpProgress {
            downloaded_bytes: downloaded,
            total_bytes: total,
            speed_bps: speed,
            eta_secs: eta,
        });
    }

    // Fallback parser for default yt-dlp `[download]  42.3% of ~ 12.34MiB at  2.50MiB/s ETA 00:05`
    if let Some(rest) = trimmed.strip_prefix("[download]") {
        let rest = rest.trim();
        let pct_idx = rest.find('%')?;
        let pct: f64 = rest[..pct_idx].trim().parse().ok()?;
        let after_of = rest[pct_idx + 1..].trim().strip_prefix("of")?.trim();
        let after_tilde = after_of.trim_start_matches('~').trim();
        let size_token = after_tilde.split_whitespace().next()?;
        let total_bytes = parse_human_bytes(size_token)?;
        let downloaded_bytes =
            ((pct.clamp(0.0, 100.0) / 100.0) * total_bytes as f64).round() as u64;

        let speed_bps = rest
            .split(" at ")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .and_then(|s| s.strip_suffix("/s"))
            .and_then(parse_human_bytes)
            .unwrap_or(0);

        let eta_secs = rest
            .split(" ETA ")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .and_then(parse_hms_eta);

        return Some(YtDlpProgress {
            downloaded_bytes,
            total_bytes: Some(total_bytes),
            speed_bps,
            eta_secs,
        });
    }

    None
}

fn parse_opt_num(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("na") || t.eq_ignore_ascii_case("none") {
        return None;
    }
    if let Ok(v) = t.parse::<u64>() {
        return Some(v);
    }
    t.parse::<f64>()
        .ok()
        .filter(|v| *v >= 0.0)
        .map(|v| v.round() as u64)
}

fn parse_human_bytes(token: &str) -> Option<u64> {
    let t = token.trim();
    let split_pos = t
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(t.len());
    let num: f64 = t[..split_pos].parse().ok()?;
    let unit = t[split_pos..].trim();
    let mult: f64 = match unit {
        "" | "B" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "TiB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "KB" | "kB" => 1000.0,
        "MB" => 1_000_000.0,
        "GB" => 1_000_000_000.0,
        _ => return None,
    };
    Some((num * mult).round() as u64)
}

fn parse_hms_eta(token: &str) -> Option<u64> {
    let parts: Vec<&str> = token.trim().split(':').collect();
    match parts.len() {
        2 => {
            let m: u64 = parts[0].parse().ok()?;
            let s: u64 = parts[1].parse().ok()?;
            Some(m * 60 + s)
        }
        3 => {
            let h: u64 = parts[0].parse().ok()?;
            let m: u64 = parts[1].parse().ok()?;
            let s: u64 = parts[2].parse().ok()?;
            Some(h * 3600 + m * 60 + s)
        }
        _ => None,
    }
}

pub async fn run_ytdlp_download(
    download: &Download,
    save_dir: &Path,
    ytdlp_bin: &str,
    ffmpeg_bin: Option<&str>,
    cookie_jar: &CookieJar,
    tx: &broadcast::Sender<ProgressEvent>,
    token: &CancellationToken,
) -> CoreResult<(u64, Option<u64>)> {
    tokio::fs::create_dir_all(save_dir).await?;
    let parsed_url = Url::parse(&download.url)?;
    let temp_cookies = TempCookieFile::create_for_url(cookie_jar, &parsed_url)?;

    let stem = Path::new(&download.filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(sanitize_filename)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "media".to_string());
    let output_template = save_dir.join(format!("{stem}.%(ext)s"));

    let mut cmd = Command::new(ytdlp_bin);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);
    cmd.arg("--newline")
        .arg("--no-playlist")
        .arg("--continue")
        .arg("--progress-template")
        .arg("download:WINCHR_PROG:%(progress.downloaded_bytes)s|%(progress.total_bytes)s|%(progress.total_bytes_estimate)s|%(progress.speed)s|%(progress.eta)s");

    if let Some(ref fmt) = download.selected_format {
        let fmt_trimmed = fmt.trim();
        if !fmt_trimmed.is_empty() {
            cmd.arg("-f").arg(fmt_trimmed);
        }
    }
    if let Some(ffmpeg) = ffmpeg_bin {
        cmd.arg("--ffmpeg-location").arg(ffmpeg);
    }
    if let Some(ref cfile) = temp_cookies {
        cmd.arg("--cookies").arg(&cfile.path);
    }
    cmd.arg("-o").arg(&output_template);
    cmd.arg(&download.url);

    let mut child = cmd.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CoreError::Protocol("failed to capture yt-dlp stdout".to_string()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| CoreError::Protocol("failed to capture yt-dlp stderr".to_string()))?;

    let stderr_handle = tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        let mut last_lines = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            if !line.trim().is_empty() {
                last_lines.push(line);
                if last_lines.len() > 10 {
                    last_lines.remove(0);
                }
            }
        }
        last_lines
    });

    let mut stdout_lines = BufReader::new(stdout).lines();
    let mut last_downloaded = download.downloaded_bytes;
    let mut last_total = download.total_bytes;

    loop {
        tokio::select! {
            _ = token.cancelled() => {
                debug!("cancelling yt-dlp process for {}", download.id);
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = stderr_handle.await;
                return Ok((last_downloaded, last_total));
            }
            line_res = stdout_lines.next_line() => {
                match line_res {
                    Ok(Some(line)) => {
                        if let Some(prog) = parse_ytdlp_progress_line(&line) {
                            last_downloaded = prog.downloaded_bytes;
                            if prog.total_bytes.is_some() {
                                last_total = prog.total_bytes;
                            }
                            let _ = tx.send(ProgressEvent {
                                download_id: download.id.clone(),
                                downloaded_bytes: last_downloaded,
                                total_bytes: last_total,
                                speed_bps: prog.speed_bps,
                                eta_secs: prog.eta_secs,
                                status: DownloadStatus::Downloading,
                                error: None,
                                url: None,
                                checksum_status: None,
                            });
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        warn!("yt-dlp stdout read error: {err}");
                        break;
                    }
                }
            }
        }
    }

    let status = tokio::select! {
        _ = token.cancelled() => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = stderr_handle.await;
            return Ok((last_downloaded, last_total));
        }
        res = child.wait() => res?,
    };

    let stderr_lines = stderr_handle.await.unwrap_or_default();
    if !status.success() {
        let detail = stderr_lines
            .last()
            .cloned()
            .unwrap_or_else(|| format!("yt-dlp exited with status {status}"));
        return Err(CoreError::Protocol(detail));
    }

    let final_total = last_total.or(Some(last_downloaded));
    let final_downloaded = final_total.unwrap_or(last_downloaded);
    Ok((final_downloaded, final_total))
}

struct TempCookieFile {
    path: PathBuf,
}

impl TempCookieFile {
    fn create_for_url(jar: &CookieJar, url: &Url) -> CoreResult<Option<Self>> {
        let netscape_body = jar.export_netscape_for_url(url);
        let Some(body) = netscape_body else {
            return Ok(None);
        };
        let path = std::env::temp_dir().join(format!("winchr_ytdlp_{}.txt", Uuid::new_v4()));
        std::fs::write(&path, body)?;
        Ok(Some(Self { path }))
    }
}

impl Drop for TempCookieFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ytdlp_json_and_deduplicates_formats() {
        let sample = r#"{
            "title": "Demo: Video / Test?",
            "ext": "mp4",
            "filesize_approx": 50000000,
            "formats": [
                { "format_id": "sb0", "ext": "mhtml", "vcodec": "none", "acodec": "none" },
                { "format_id": "140", "ext": "m4a", "vcodec": "none", "acodec": "mp4a.40.2", "filesize": 3000000, "format_note": "medium" },
                { "format_id": "136", "ext": "mp4", "height": 720, "vcodec": "avc1", "acodec": "none", "filesize": 20000000 },
                { "format_id": "137", "ext": "mp4", "height": 1080, "vcodec": "avc1", "acodec": "none", "filesize": 45000000 }
            ]
        }"#;

        let probed = parse_ytdlp_metadata(sample, "https://youtube.com/watch?v=test").unwrap();
        assert!(probed.is_media);
        assert!(probed.online);
        assert_eq!(probed.filename, "Demo_ Video _ Test_.mp4");
        assert!(probed
            .media_formats
            .iter()
            .any(|f| f.label == "Best Video+Audio MP4"));
        assert!(probed.media_formats.iter().any(|f| f.label == "1080p MP4"));
        assert!(probed.media_formats.iter().any(|f| f.label == "720p MP4"));
        assert!(!probed.media_formats.iter().any(|f| f.label == "2160p MP4"));
        assert!(!probed.media_formats.iter().any(|f| f.format_id == "sb0"));
        assert!(probed.media_formats.iter().any(|f| f.format_id == "137"));
        assert!(probed.media_formats.iter().any(|f| f.format_id == "140"));
    }

    #[test]
    fn parses_ytdlp_template_and_default_progress_lines() {
        let p1 = parse_ytdlp_progress_line("WINCHR_PROG:1048576|NA|4194304|524288.5|6")
            .expect("should parse template progress");
        assert_eq!(p1.downloaded_bytes, 1_048_576);
        assert_eq!(p1.total_bytes, Some(4_194_304));
        assert_eq!(p1.speed_bps, 524_289);
        assert_eq!(p1.eta_secs, Some(6));

        let p2 =
            parse_ytdlp_progress_line("[download]  50.0% of ~ 10.00MiB at  2.00MiB/s ETA 00:05")
                .expect("should parse standard progress");
        assert_eq!(p2.total_bytes, Some(10_485_760));
        assert_eq!(p2.downloaded_bytes, 5_242_880);
        assert_eq!(p2.speed_bps, 2_097_152);
        assert_eq!(p2.eta_secs, Some(5));
    }
}
