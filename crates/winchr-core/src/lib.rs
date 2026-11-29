pub mod checksum;
pub mod containers;
pub mod cookies;
pub mod db;
pub mod debrid;
pub mod downloader;
pub mod error;
pub mod extractor;
pub mod folder_watch;
pub mod grabber;
pub mod hooks;
pub mod http;
pub mod media;
pub mod mirrors;
pub mod models;
pub mod packagizer;
pub mod plugins;
pub mod proxy;
pub mod tools;

pub use containers::ContainerContents;
pub use cookies::CookieJar;
pub use db::Database;
pub use debrid::{
    debrid_display_name, is_magnet_url, normalize_debrid_id, AllDebridProvider, DebridLinkProvider,
    DebridProvider, OffcloudProvider, PremiumizeProvider, RealDebridProvider, TorBoxProvider,
    UnrestrictedLink, ALL_DEBRID_PROVIDERS,
};
pub use downloader::{CoreConfig, CoreEngine};
pub use error::{CoreError, CoreResult};
pub use folder_watch::{
    parse_crawljob, parse_txt_urls, scan_watch_dir_once, CrawlJob, WatchScanReport,
};
pub use grabber::normalize_url_for_dedup;
pub use hooks::{HookEntry, HookEvent, HookExecutionResult, HookInput, HookPayload, HookType};
pub use http::{is_browser_tls_compiled, HttpClient, TlsProfile};
pub use models::{
    ChunkRecord, CookieRecord, DebridAccountInput, DebridAccountRecord, DebridAccountView,
    DebridTorrentJob, DebridTorrentStatus, Download, DownloadPriority, DownloadStatus,
    MediaFormatOption, MirrorEntry, Package, PackageWithDownloads, PasswordEntry, PluginInfo,
    ProbedUrl, ProgressEvent, ResolvedTorrentFile, SettingsUpdate, SettingsView, StoredSettings,
    ToolsStatus,
};
pub use packagizer::{
    PackagizerEvaluation, PackagizerRule, PackagizerRuleInput, RuleActions, RuleConditions,
};
pub use plugins::PluginManager;
