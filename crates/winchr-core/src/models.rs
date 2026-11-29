use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;

use crate::error::CoreError;
use crate::http::TlsProfile;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadStatus {
    Grabbed,
    Offline,
    DebridFailed,
    Queued,
    Downloading,
    Paused,
    Completed,
    Extracting,
    Extracted,
    ExtractFailed,
    Failed,
    Removed,
}

impl DownloadStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Grabbed => "grabbed",
            Self::Offline => "offline",
            Self::DebridFailed => "debrid_failed",
            Self::Queued => "queued",
            Self::Downloading => "downloading",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Extracting => "extracting",
            Self::Extracted => "extracted",
            Self::ExtractFailed => "extract_failed",
            Self::Failed => "failed",
            Self::Removed => "removed",
        }
    }
}

impl FromStr for DownloadStatus {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "grabbed" => Ok(Self::Grabbed),
            "offline" => Ok(Self::Offline),
            "debrid_failed" => Ok(Self::DebridFailed),
            "queued" => Ok(Self::Queued),
            "downloading" => Ok(Self::Downloading),
            "paused" => Ok(Self::Paused),
            "completed" => Ok(Self::Completed),
            "extracting" => Ok(Self::Extracting),
            "extracted" => Ok(Self::Extracted),
            "extract_failed" => Ok(Self::ExtractFailed),
            "failed" => Ok(Self::Failed),
            "removed" => Ok(Self::Removed),
            other => Err(CoreError::InvalidState(format!(
                "unknown download status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub save_dir: String,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub explicit_passwords: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaFormatOption {
    pub format_id: String,
    pub label: String,
    pub ext: String,
    pub filesize: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DownloadPriority {
    Low,
    #[default]
    Normal,
    High,
}

impl DownloadPriority {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
        }
    }
}

impl FromStr for DownloadPriority {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "normal" | "" => Ok(Self::Normal),
            "high" => Ok(Self::High),
            other => Err(CoreError::InvalidInput(format!(
                "unknown download priority: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Download {
    pub id: String,
    pub package_id: String,
    pub url: String,
    pub filename: String,
    pub total_bytes: Option<u64>,
    pub downloaded_bytes: u64,
    pub status: DownloadStatus,
    pub supports_range: bool,
    pub error: Option<String>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub is_media: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media_formats: Vec<MediaFormatOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_format: Option<String>,
    #[serde(default = "default_true")]
    pub auto_extract: bool,
    #[serde(default)]
    pub priority: DownloadPriority,
    #[serde(default)]
    pub disabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageWithDownloads {
    #[serde(flatten)]
    pub package: Package,
    pub downloads: Vec<Download>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkRecord {
    pub id: String,
    pub download_id: String,
    pub chunk_index: u32,
    pub start_byte: u64,
    pub end_byte: Option<u64>,
    pub current_byte: u64,
    pub done: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbedUrl {
    pub url: String,
    pub filename: String,
    pub total_bytes: Option<u64>,
    pub supports_range: bool,
    pub online: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub debrid_failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub is_media: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media_formats: Vec<MediaFormatOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_format: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub download_id: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub speed_bps: u64,
    pub eta_secs: Option<u64>,
    pub status: DownloadStatus,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CookieRecord {
    pub id: String,
    pub domain: String,
    pub include_subdomains: bool,
    pub path: String,
    pub secure: bool,
    pub expires: i64,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSettings {
    pub download_dir: Option<String>,
    pub incomplete_dir: Option<String>,
    pub default_chunks: Option<usize>,
    pub real_debrid_key: Option<String>,
    pub torbox_key: Option<String>,
    pub alldebrid_key: Option<String>,
    pub debrid_priority: String,
    pub debrid_no_free_fallback: bool,
    pub delete_after_extract: bool,
    pub ytdlp_path: Option<String>,
    pub ffmpeg_path: Option<String>,
    pub clipboard_watch: bool,
    pub enable_cnl: bool,
    pub tls_profile: TlsProfile,
}

impl Default for StoredSettings {
    fn default() -> Self {
        Self {
            download_dir: None,
            incomplete_dir: None,
            default_chunks: None,
            real_debrid_key: None,
            torbox_key: None,
            alldebrid_key: None,
            debrid_priority: "real_debrid,torbox,alldebrid".to_string(),
            debrid_no_free_fallback: false,
            delete_after_extract: false,
            ytdlp_path: None,
            ffmpeg_path: None,
            clipboard_watch: true,
            enable_cnl: false,
            tls_profile: TlsProfile::default_for_build(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsView {
    pub download_dir: String,
    pub incomplete_dir: Option<String>,
    pub default_chunks: usize,
    pub real_debrid_configured: bool,
    pub real_debrid_hint: Option<String>,
    pub torbox_configured: bool,
    pub torbox_hint: Option<String>,
    pub alldebrid_configured: bool,
    pub alldebrid_hint: Option<String>,
    pub debrid_priority: String,
    pub debrid_no_free_fallback: bool,
    pub cookies_count: usize,
    pub delete_after_extract: bool,
    pub ytdlp_path: Option<String>,
    pub ffmpeg_path: Option<String>,
    pub clipboard_watch: bool,
    pub enable_cnl: bool,
    pub tls_profile: TlsProfile,
    pub browser_tls_compiled: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SettingsUpdate {
    pub download_dir: Option<String>,
    pub incomplete_dir: Option<String>,
    pub default_chunks: Option<usize>,
    pub real_debrid_key: Option<String>,
    pub torbox_key: Option<String>,
    pub alldebrid_key: Option<String>,
    pub debrid_priority: Option<String>,
    pub debrid_no_free_fallback: Option<bool>,
    pub delete_after_extract: Option<bool>,
    pub ytdlp_path: Option<String>,
    pub ffmpeg_path: Option<String>,
    pub clipboard_watch: Option<bool>,
    pub enable_cnl: Option<bool>,
    pub tls_profile: Option<TlsProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolsStatus {
    #[serde(rename = "7z")]
    pub seven_zip: Option<String>,
    pub unrar: Option<String>,
    #[serde(rename = "yt-dlp")]
    pub ytdlp: Option<String>,
    pub ffmpeg: Option<String>,
    pub browser_tls_compiled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordEntry {
    pub id: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginInfo {
    pub name: String,
    pub domains: Vec<String>,
    pub filename: String,
}
