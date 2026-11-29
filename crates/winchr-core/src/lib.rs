pub mod containers;
pub mod cookies;
pub mod db;
pub mod debrid;
pub mod downloader;
pub mod error;
pub mod extractor;
pub mod grabber;
pub mod hooks;
pub mod http;
pub mod media;
pub mod models;
pub mod packagizer;
pub mod plugins;

pub use containers::ContainerContents;
pub use cookies::CookieJar;
pub use db::Database;
pub use debrid::{
    AllDebridProvider, DebridProvider, RealDebridProvider, TorBoxProvider, UnrestrictedLink,
};
pub use downloader::{CoreConfig, CoreEngine};
pub use error::{CoreError, CoreResult};
pub use hooks::{HookEntry, HookEvent, HookExecutionResult, HookInput, HookPayload, HookType};
pub use http::{is_browser_tls_compiled, HttpClient, TlsProfile};
pub use models::{
    ChunkRecord, CookieRecord, Download, DownloadPriority, DownloadStatus, MediaFormatOption,
    Package, PackageWithDownloads, PasswordEntry, PluginInfo, ProbedUrl, ProgressEvent,
    SettingsUpdate, SettingsView, StoredSettings, ToolsStatus,
};
pub use packagizer::{
    PackagizerEvaluation, PackagizerRule, PackagizerRuleInput, RuleActions, RuleConditions,
};
pub use plugins::PluginManager;
