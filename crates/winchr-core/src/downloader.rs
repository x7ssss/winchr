use std::collections::{HashMap, HashSet, VecDeque};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use reqwest::StatusCode;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{broadcast, watch, Mutex, Notify};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;
use uuid::Uuid;

use crate::checksum;
use crate::containers;
use crate::cookies::{self, CookieJar};
use crate::db::Database;
use crate::debrid::{
    debrid_display_name, is_magnet_url, parse_debrid_priority, AllDebridProvider,
    DebridLinkProvider, DebridProvider, OffcloudProvider, PremiumizeProvider, RealDebridProvider,
    TorBoxProvider, ALL_DEBRID_PROVIDERS,
};
use crate::error::{CoreError, CoreResult};
use crate::extractor;
use crate::folder_watch;
use crate::grabber::{self, MediaProbeOptions};
use crate::hooks::{
    self, HookEntry, HookEvent, HookExecutionResult, HookInput, HookPayload, DEFAULT_SHELL_TIMEOUT,
};
use crate::http::{is_browser_tls_compiled, HttpClient};
use crate::media;
use crate::mirrors;
use crate::models::{
    ChunkRecord, DebridAccountInput, DebridAccountRecord, DebridAccountView, DebridTorrentStatus,
    Download, DownloadPriority, DownloadStatus, Package, PackageWithDownloads, PasswordEntry,
    PluginInfo, ProbedUrl, ProgressEvent, ResolvedTorrentFile, SettingsUpdate, SettingsView,
    StoredSettings, ToolsStatus,
};
use crate::packagizer::{self, PackagizerEvaluation, PackagizerRule, PackagizerRuleInput};
use crate::plugins::PluginManager;
use crate::proxy::ProxyPool;
use crate::tools;

const CANCEL_NONE: u8 = 0;
const CANCEL_PAUSE: u8 = 1;
const CANCEL_REMOVE: u8 = 2;

const MIN_CHUNKED_SIZE: u64 = 1024;
const SPEED_WINDOW_SECS: f64 = 2.0;
const MAX_RATE_LIMIT_RETRIES: u32 = 8;
const CHUNK_STAGGER_MIN_BYTES: i64 = 1_048_576;
const CHUNK_STAGGER_STEP_MS: u64 = 200;
const CHUNK_THROTTLE_SLICE_BYTES: usize = 16 * 1024;
const MAX_EXPIRED_URL_REFRESHES: usize = 2;

pub struct BandwidthLimiter {
    rate_bps: AtomicU64,
    notify: Notify,
    bucket: Mutex<TokenBucketState>,
}

struct TokenBucketState {
    available_bytes: f64,
    last_refill: Instant,
}

impl BandwidthLimiter {
    pub fn new(kbps: u64) -> Self {
        let rate_bps = kbps.saturating_mul(1024);
        Self {
            rate_bps: AtomicU64::new(rate_bps),
            notify: Notify::new(),
            bucket: Mutex::new(TokenBucketState {
                available_bytes: rate_bps as f64,
                last_refill: Instant::now(),
            }),
        }
    }

    pub fn set_limit_kbps(&self, kbps: u64) {
        self.rate_bps
            .store(kbps.saturating_mul(1024), Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn limit_bps(&self) -> u64 {
        self.rate_bps.load(Ordering::Acquire)
    }

    pub async fn consume(&self, bytes: usize, token: &CancellationToken) -> bool {
        if bytes == 0 || token.is_cancelled() {
            return !token.is_cancelled();
        }
        let rate = self.rate_bps.load(Ordering::Acquire);
        if rate == 0 {
            return true;
        }

        let wait_dur = {
            let mut guard = self.bucket.lock().await;
            let now = Instant::now();
            let elapsed = now.duration_since(guard.last_refill).as_secs_f64();
            guard.last_refill = now;
            let max_burst = (rate as f64).max(64.0 * 1024.0);
            guard.available_bytes = (guard.available_bytes + elapsed * rate as f64).min(max_burst);

            let needed = bytes as f64;
            if guard.available_bytes >= needed {
                guard.available_bytes -= needed;
                None
            } else {
                let deficit = needed - guard.available_bytes;
                guard.available_bytes -= needed;
                let secs = (deficit / rate as f64).clamp(0.001, 5.0);
                Some(Duration::from_secs_f64(secs))
            }
        };

        let Some(delay) = wait_dur else {
            return true;
        };

        tokio::select! {
            _ = token.cancelled() => false,
            _ = self.notify.notified() => true,
            _ = tokio::time::sleep(delay) => true,
        }
    }
}

pub fn available_disk_space_bytes(path: &Path) -> CoreResult<u64> {
    let probe_path = path
        .ancestors()
        .find(|p| p.exists())
        .unwrap_or_else(|| Path::new("."));
    Ok(fs2::available_space(probe_path)?)
}

pub fn check_disk_space_threshold(path: &Path, min_free_disk_mb: u64) -> CoreResult<()> {
    if min_free_disk_mb == 0 {
        return Ok(());
    }
    let min_bytes = min_free_disk_mb.saturating_mul(1024 * 1024);
    let free_bytes = available_disk_space_bytes(path)?;
    if free_bytes < min_bytes {
        let free_mb = free_bytes / (1024 * 1024);
        return Err(CoreError::InvalidState(format!(
            "free disk space ({free_mb} MB) is below minimum threshold ({min_free_disk_mb} MB)"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct CoreConfig {
    pub db_path: PathBuf,
    pub default_save_dir: PathBuf,
    pub incomplete_dir: Option<PathBuf>,
    pub plugins_dir: PathBuf,
    pub default_chunks: usize,
    pub progress_interval_ms: u64,
    pub persist_every_ticks: u64,
    pub hook_shell_timeout: Duration,
}

impl CoreConfig {
    pub fn default_config_dir() -> PathBuf {
        dirs_next::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("winchr")
    }

    pub fn config_dir_for_db(db_path: &Path) -> Option<PathBuf> {
        if db_path == Path::new(":memory:") {
            return None;
        }
        match db_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => Some(parent.to_path_buf()),
            _ => Some(PathBuf::from(".")),
        }
    }
}

impl Default for CoreConfig {
    fn default() -> Self {
        let data_dir = Self::default_config_dir();
        let download_dir = dirs_next::download_dir().unwrap_or_else(|| data_dir.join("downloads"));
        let incomplete_dir = std::env::var("WINCHR_INCOMPLETE_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let plugins_dir = if let Ok(env_dir) = std::env::var("WINCHR_PLUGINS_DIR") {
            PathBuf::from(env_dir)
        } else if Path::new("plugins").is_dir() {
            PathBuf::from("plugins")
        } else {
            data_dir.join("plugins")
        };

        Self {
            db_path: data_dir.join("winchr.db"),
            default_save_dir: download_dir,
            incomplete_dir,
            plugins_dir,
            default_chunks: 4,
            progress_interval_ms: 250,
            persist_every_ticks: 2,
            hook_shell_timeout: DEFAULT_SHELL_TIMEOUT,
        }
    }
}

#[derive(Default)]
struct HookCoordinator {
    lock: Mutex<()>,
    fired: Mutex<HashSet<(String, &'static str)>>,
    pkg_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl HookCoordinator {
    async fn package_lock(&self, package_id: &str) -> Arc<Mutex<()>> {
        let mut guard = self.pkg_locks.lock().await;
        Arc::clone(
            guard
                .entry(package_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }
}

struct ActiveHandle {
    run_id: Uuid,
    token: CancellationToken,
    cancel_reason: Arc<AtomicU8>,
    finished_rx: watch::Receiver<bool>,
}

struct LiveChunkState {
    record: ChunkRecord,
    current_byte: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
}

impl LiveChunkState {
    fn snapshot(&self) -> ChunkRecord {
        let mut rec = self.record.clone();
        rec.current_byte = self.current_byte.load(Ordering::Acquire);
        rec.done = self.done.load(Ordering::Acquire);
        rec
    }
}

pub struct CoreEngine {
    config: CoreConfig,
    db: Database,
    http_client: HttpClient,
    tx: broadcast::Sender<ProgressEvent>,
    active: Arc<Mutex<HashMap<String, ActiveHandle>>>,
    cookie_jar: Arc<CookieJar>,
    debrid_providers: Arc<RwLock<Vec<Arc<dyn DebridProvider>>>>,
    plugin_manager: Arc<PluginManager>,
    extracting_groups: Arc<Mutex<HashSet<String>>>,
    hook_coordinator: Arc<HookCoordinator>,
    clipboard_watch: Arc<AtomicBool>,
    enable_cnl: Arc<AtomicBool>,
    bandwidth_limiter: Arc<BandwidthLimiter>,
    min_free_disk_mb: Arc<AtomicU64>,
    folder_watch_cancel: CancellationToken,
    folder_watch_notify: Arc<Notify>,
    folder_watch_handle: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    in_flight_grabs: Arc<StdMutex<HashSet<String>>>,
}

struct InFlightGrabGuard {
    slot: Arc<StdMutex<HashSet<String>>>,
    urls: Vec<String>,
}

impl Drop for InFlightGrabGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.slot.lock() {
            for url in &self.urls {
                guard.remove(url);
            }
        }
    }
}

impl CoreEngine {
    pub fn new(config: CoreConfig) -> CoreResult<Self> {
        let db = Database::open(&config.db_path)?;
        let recovered = db.recover_interrupted_downloads()?;
        if recovered > 0 {
            info!("recovered {recovered} interrupted download(s)");
        }

        let stored_settings = db.get_stored_settings_sync()?;
        let effective_save_dir = stored_settings
            .download_dir
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| config.default_save_dir.clone());
        std::fs::create_dir_all(&effective_save_dir)?;

        if let Some(effective_inc_dir) = stored_settings
            .incomplete_dir
            .as_deref()
            .map(PathBuf::from)
            .or_else(|| config.incomplete_dir.clone())
        {
            std::fs::create_dir_all(effective_inc_dir)?;
        }

        let initial_cookies = db.list_cookies_sync()?;
        let cookie_jar = Arc::new(CookieJar::new(initial_cookies));

        let client = reqwest::Client::builder()
            .user_agent("winchr/0.1")
            .redirect(reqwest::redirect::Policy::limited(10))
            .connect_timeout(Duration::from_secs(15))
            .tcp_keepalive(Duration::from_secs(30))
            .build()?;

        let proxy_pool = Arc::new(ProxyPool::new(&stored_settings.proxy_list)?);
        let http_client = HttpClient::new_with_proxy(
            client,
            Arc::clone(&cookie_jar),
            stored_settings.tls_profile,
            proxy_pool,
        )?;
        let accounts = db.list_debrid_accounts_sync()?;
        let providers = build_debrid_providers(&http_client, &stored_settings, &accounts);
        let plugin_manager = Arc::new(PluginManager::load_from_dir(
            &config.plugins_dir,
            http_client.clone(),
        )?);
        let clipboard_watch = Arc::new(AtomicBool::new(stored_settings.clipboard_watch));
        let enable_cnl = Arc::new(AtomicBool::new(stored_settings.enable_cnl));
        let bandwidth_limiter = Arc::new(BandwidthLimiter::new(stored_settings.max_speed_kbps));
        let min_free_disk_mb = Arc::new(AtomicU64::new(stored_settings.min_free_disk_mb));
        let (tx, _) = broadcast::channel(512);

        Ok(Self {
            config,
            db,
            http_client,
            tx,
            active: Arc::new(Mutex::new(HashMap::new())),
            cookie_jar,
            debrid_providers: Arc::new(RwLock::new(providers)),
            plugin_manager,
            extracting_groups: Arc::new(Mutex::new(HashSet::new())),
            hook_coordinator: Arc::new(HookCoordinator::default()),
            clipboard_watch,
            enable_cnl,
            bandwidth_limiter,
            min_free_disk_mb,
            folder_watch_cancel: CancellationToken::new(),
            folder_watch_notify: Arc::new(Notify::new()),
            folder_watch_handle: StdMutex::new(None),
            in_flight_grabs: Arc::new(StdMutex::new(HashSet::new())),
        })
    }

    /// Returns only the URLs whose normalized form is neither already staged in LinkGrabber
    /// (`grabbed`, `offline`, or `debrid_failed`) nor currently in-flight for staging.
    pub async fn filter_unstaged_linkgrabber_urls(
        &self,
        urls: Vec<String>,
    ) -> CoreResult<Vec<String>> {
        let mut existing = self.db.list_linkgrabber_urls(true).await?;
        if let Ok(guard) = self.in_flight_grabs.lock() {
            for url in guard.iter() {
                existing.insert(url.clone());
            }
        }
        Ok(grabber::filter_duplicate_urls(urls, &existing))
    }

    pub fn start_folder_watch(self: &Arc<Self>) {
        if self.folder_watch_cancel.is_cancelled() || tokio::runtime::Handle::try_current().is_err()
        {
            return;
        }
        if let Ok(mut guard) = self.folder_watch_handle.lock() {
            if guard.is_none() {
                *guard = Some(folder_watch::spawn_folder_watch_loop(
                    Arc::clone(self),
                    self.folder_watch_cancel.clone(),
                    Arc::clone(&self.folder_watch_notify),
                ));
            }
        }
    }

    pub async fn watch_settings(&self) -> (Option<String>, u64) {
        match self.db.get_stored_settings().await {
            Ok(s) => (s.watch_dir, s.watch_interval_secs.max(1)),
            Err(_) => (None, folder_watch::DEFAULT_WATCH_INTERVAL_SECS),
        }
    }

    pub fn client(&self) -> &reqwest::Client {
        self.http_client.standard_client()
    }

    pub fn db_path(&self) -> &Path {
        &self.config.db_path
    }

    pub fn config_dir(&self) -> Option<PathBuf> {
        CoreConfig::config_dir_for_db(&self.config.db_path)
    }

    pub fn http_client(&self) -> &HttpClient {
        &self.http_client
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ProgressEvent> {
        self.tx.subscribe()
    }

    pub fn is_clipboard_watch_enabled(&self) -> bool {
        self.clipboard_watch.load(Ordering::Acquire)
    }

    pub fn is_cnl_enabled(&self) -> bool {
        self.enable_cnl.load(Ordering::Acquire)
    }

    pub async fn set_clipboard_watch(&self, enabled: bool) -> CoreResult<bool> {
        self.update_settings(SettingsUpdate {
            clipboard_watch: Some(enabled),
            ..SettingsUpdate::default()
        })
        .await?;
        Ok(enabled)
    }

    pub fn default_download_root(&self) -> PathBuf {
        self.db
            .get_stored_settings_sync()
            .ok()
            .and_then(|s| s.download_dir.map(PathBuf::from))
            .unwrap_or_else(|| self.config.default_save_dir.clone())
    }

    pub async fn detect_tools(&self) -> CoreResult<ToolsStatus> {
        let stored = self.db.get_stored_settings().await?;
        let (seven_zip, unrar) = extractor::detect_archive_tools();
        let media_tools =
            media::detect_media_tools(stored.ytdlp_path.as_deref(), stored.ffmpeg_path.as_deref());
        let looker = tools::detect_looker_tool(None);
        Ok(ToolsStatus {
            seven_zip,
            unrar,
            ytdlp: media_tools.ytdlp,
            ffmpeg: media_tools.ffmpeg,
            looker,
            browser_tls_compiled: is_browser_tls_compiled(),
        })
    }

    pub fn list_plugins(&self) -> Vec<PluginInfo> {
        self.plugin_manager.list_plugins()
    }

    pub fn reload_plugins(&self) -> CoreResult<usize> {
        self.plugin_manager.reload()
    }

    pub fn install_starter_plugins(&self) -> CoreResult<usize> {
        self.plugin_manager.install_starter_plugins()
    }

    pub async fn install_plugin_from_url(&self, url: &str) -> CoreResult<PluginInfo> {
        self.plugin_manager.install_from_url(url).await
    }

    pub fn delete_plugin(&self, filename: &str) -> CoreResult<bool> {
        self.plugin_manager.delete_plugin(filename)
    }

    #[cfg(test)]
    pub(crate) fn set_test_debrid_providers(&self, providers: Vec<Arc<dyn DebridProvider>>) {
        if let Ok(mut guard) = self.debrid_providers.write() {
            *guard = providers;
        }
    }

    pub async fn list_passwords(&self) -> CoreResult<Vec<PasswordEntry>> {
        self.db.list_passwords().await
    }

    pub async fn add_password(&self, password: String) -> CoreResult<PasswordEntry> {
        self.db.add_password(password).await
    }

    pub async fn remove_password(&self, id: &str) -> CoreResult<bool> {
        self.db.remove_password(id.to_string()).await
    }

    pub async fn get_settings(&self) -> CoreResult<SettingsView> {
        let stored = self.db.get_stored_settings().await?;
        let accounts = self.db.list_debrid_accounts().await?;
        Ok(self.settings_to_view(&stored, &accounts))
    }

    pub async fn update_settings(&self, update: SettingsUpdate) -> CoreResult<SettingsView> {
        if let Some(ref dir) = update.download_dir {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                tokio::fs::create_dir_all(trimmed).await?;
            }
        }
        if let Some(ref inc_dir) = update.incomplete_dir {
            let trimmed = inc_dir.trim();
            if !trimmed.is_empty() {
                tokio::fs::create_dir_all(trimmed).await?;
            }
        }
        if let Some(ref watch_dir) = update.watch_dir {
            let trimmed = watch_dir.trim();
            if !trimmed.is_empty() {
                tokio::fs::create_dir_all(trimmed).await?;
            }
        }
        let stored = self.db.update_settings(update).await?;
        self.clipboard_watch
            .store(stored.clipboard_watch, Ordering::Release);
        self.enable_cnl.store(stored.enable_cnl, Ordering::Release);
        self.http_client.set_profile(stored.tls_profile);
        self.http_client.set_proxy_list(&stored.proxy_list)?;
        self.bandwidth_limiter.set_limit_kbps(stored.max_speed_kbps);
        self.min_free_disk_mb
            .store(stored.min_free_disk_mb, Ordering::Release);
        let accounts = self.db.list_debrid_accounts().await?;
        self.refresh_debrid_providers(&stored, &accounts);
        self.folder_watch_notify.notify_one();
        Ok(self.settings_to_view(&stored, &accounts))
    }

    fn refresh_debrid_providers(&self, stored: &StoredSettings, accounts: &[DebridAccountRecord]) {
        let new_providers = build_debrid_providers(&self.http_client, stored, accounts);
        if let Ok(mut guard) = self.debrid_providers.write() {
            *guard = new_providers;
        }
    }

    pub async fn list_debrid_accounts(&self) -> CoreResult<Vec<DebridAccountView>> {
        let accounts = self.db.list_debrid_accounts().await?;
        Ok(accounts.iter().map(account_to_view).collect())
    }

    pub async fn upsert_debrid_account(
        &self,
        input: DebridAccountInput,
    ) -> CoreResult<DebridAccountView> {
        let record = self
            .db
            .upsert_debrid_account(input, unix_timestamp_secs())
            .await?;
        let stored = self.db.get_stored_settings().await?;
        let accounts = self.db.list_debrid_accounts().await?;
        self.refresh_debrid_providers(&stored, &accounts);
        Ok(account_to_view(&record))
    }

    pub async fn delete_debrid_account(&self, id: &str) -> CoreResult<bool> {
        let removed = self.db.delete_debrid_account(id.to_string()).await?;
        if removed {
            let stored = self.db.get_stored_settings().await?;
            let accounts = self.db.list_debrid_accounts().await?;
            self.refresh_debrid_providers(&stored, &accounts);
        }
        Ok(removed)
    }

    pub async fn merge_grab_mirrors(&self, download_ids: Vec<String>) -> CoreResult<Download> {
        let (merged, absorbed_ids) = self.db.merge_grab_mirrors(download_ids).await?;
        for absorbed_id in absorbed_ids {
            let _ = self.tx.send(ProgressEvent {
                download_id: absorbed_id,
                downloaded_bytes: 0,
                total_bytes: None,
                speed_bps: 0,
                eta_secs: None,
                status: DownloadStatus::Removed,
                error: None,
                url: None,
                checksum_status: None,
            });
        }
        Ok(merged)
    }

    pub async fn split_grab_mirror(&self, download_id: &str) -> CoreResult<PackageWithDownloads> {
        self.db.split_grab_mirror(download_id.to_string()).await
    }

    pub async fn import_cookies(&self, raw_netscape_text: &str) -> CoreResult<usize> {
        let parsed = cookies::parse_netscape_cookies(raw_netscape_text);
        let imported = self.db.upsert_cookies(parsed).await?;
        let all = self.db.list_cookies().await?;
        self.cookie_jar.replace(all);
        Ok(imported)
    }

    pub async fn clear_cookies(&self) -> CoreResult<()> {
        self.db.clear_cookies().await?;
        self.cookie_jar.clear();
        Ok(())
    }

    pub fn cookies_count(&self) -> usize {
        self.cookie_jar.len()
    }

    pub async fn list_packages(&self) -> CoreResult<Vec<PackageWithDownloads>> {
        self.db.list_packages_with_downloads().await
    }

    pub async fn list_rules(&self) -> CoreResult<Vec<PackagizerRule>> {
        self.db.list_packagizer_rules().await
    }

    pub async fn create_rule(&self, input: PackagizerRuleInput) -> CoreResult<PackagizerRule> {
        self.db
            .create_packagizer_rule(input, unix_timestamp_secs())
            .await
    }

    pub async fn import_rules(
        &self,
        inputs: Vec<PackagizerRuleInput>,
        replace: bool,
    ) -> CoreResult<Vec<PackagizerRule>> {
        self.db
            .import_packagizer_rules(inputs, replace, unix_timestamp_secs())
            .await
    }

    pub async fn update_rule(
        &self,
        id: &str,
        input: PackagizerRuleInput,
    ) -> CoreResult<PackagizerRule> {
        self.db.update_packagizer_rule(id.to_string(), input).await
    }

    pub async fn delete_rule(&self, id: &str) -> CoreResult<bool> {
        self.db.delete_packagizer_rule(id.to_string()).await
    }

    pub async fn test_rules(
        &self,
        sample_url: &str,
        sample_filename: Option<&str>,
        sample_size: Option<u64>,
    ) -> CoreResult<PackagizerEvaluation> {
        let rules = self.db.list_packagizer_rules().await?;
        let stored = self.db.get_stored_settings().await?;
        let default_dir = stored
            .download_dir
            .unwrap_or_else(|| self.config.default_save_dir.to_string_lossy().into_owned());
        Ok(packagizer::test_rules(
            &rules,
            sample_url,
            sample_filename,
            sample_size,
            &default_dir,
        ))
    }

    pub async fn list_hooks(&self) -> CoreResult<Vec<HookEntry>> {
        self.db.list_hooks().await
    }

    pub async fn create_hook(&self, input: HookInput) -> CoreResult<HookEntry> {
        self.db.create_hook(input).await
    }

    pub async fn delete_hook(&self, id: &str) -> CoreResult<bool> {
        self.db.delete_hook(id.to_string()).await
    }

    pub async fn test_hook(&self, id: &str) -> CoreResult<HookExecutionResult> {
        let hook = self
            .db
            .get_hook(id.to_string())
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("hook {id} not found")))?;
        let payload = HookPayload {
            event: hook.event,
            package_id: "test-package".to_string(),
            package_name: "winchr Hook Test".to_string(),
            save_dir: self.default_download_root().to_string_lossy().into_owned(),
            files: vec!["sample_release.bin".to_string()],
        };
        Ok(hooks::execute_hook(
            self.http_client.standard_client(),
            &hook,
            &payload,
            self.config.hook_shell_timeout,
        )
        .await)
    }

    pub async fn grab_container(
        &self,
        bytes: &[u8],
        filename_hint: Option<&str>,
        auto_start: bool,
    ) -> CoreResult<PackageWithDownloads> {
        if containers::is_torrent_payload(bytes, filename_hint) {
            return self
                .grab_torrent_bytes(bytes, filename_hint, None, None, auto_start, Vec::new())
                .await;
        }
        let parsed = containers::parse_container_bytes(
            self.http_client.standard_client(),
            bytes,
            filename_hint,
        )
        .await?;
        self.grab_urls_with_full_options(
            parsed.urls,
            parsed.package_name,
            None,
            auto_start,
            false,
            parsed.passwords,
        )
        .await
    }

    pub async fn grab_torrent_bytes(
        &self,
        bytes: &[u8],
        filename_hint: Option<&str>,
        package_name: Option<String>,
        save_dir: Option<String>,
        auto_start: bool,
        explicit_passwords: Vec<String>,
    ) -> CoreResult<PackageWithDownloads> {
        if bytes.is_empty() {
            return Err(CoreError::InvalidInput("torrent file is empty".to_string()));
        }
        let hint = filename_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("upload.torrent");
        let (job_name, resolved_files) = self
            .resolve_cloud_torrent_with_failover(CloudTorrentInput::TorrentBytes {
                bytes,
                filename: hint,
            })
            .await?;

        let derived_name = package_name.or(job_name).or_else(|| {
            Path::new(hint)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
        let probed = resolved_torrent_files_to_probed(resolved_files);
        let stored_settings = self.db.get_stored_settings().await?;
        self.stage_probed_urls(
            probed,
            &stored_settings,
            derived_name,
            save_dir,
            auto_start,
            explicit_passwords,
        )
        .await
    }

    fn settings_to_view(
        &self,
        stored: &StoredSettings,
        accounts: &[DebridAccountRecord],
    ) -> SettingsView {
        SettingsView {
            download_dir: stored
                .download_dir
                .clone()
                .unwrap_or_else(|| self.config.default_save_dir.to_string_lossy().into_owned()),
            incomplete_dir: stored.incomplete_dir.clone().or_else(|| {
                self.config
                    .incomplete_dir
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
            }),
            default_chunks: stored.default_chunks.unwrap_or(self.config.default_chunks),
            real_debrid_configured: stored.real_debrid_key.is_some(),
            real_debrid_hint: stored.real_debrid_key.as_deref().map(mask_secret_hint),
            torbox_configured: stored.torbox_key.is_some(),
            torbox_hint: stored.torbox_key.as_deref().map(mask_secret_hint),
            alldebrid_configured: stored.alldebrid_key.is_some(),
            alldebrid_hint: stored.alldebrid_key.as_deref().map(mask_secret_hint),
            premiumize_configured: stored.premiumize_key.is_some(),
            premiumize_hint: stored.premiumize_key.as_deref().map(mask_secret_hint),
            offcloud_configured: stored.offcloud_key.is_some(),
            offcloud_hint: stored.offcloud_key.as_deref().map(mask_secret_hint),
            debrid_link_configured: stored.debrid_link_key.is_some(),
            debrid_link_hint: stored.debrid_link_key.as_deref().map(mask_secret_hint),
            debrid_accounts: accounts.iter().map(account_to_view).collect(),
            debrid_priority: stored.debrid_priority.clone(),
            debrid_no_free_fallback: stored.debrid_no_free_fallback,
            cookies_count: self.cookie_jar.len(),
            delete_after_extract: stored.delete_after_extract,
            delete_archives_after_extract: stored.delete_archives_after_extract,
            ytdlp_path: stored.ytdlp_path.clone(),
            ffmpeg_path: stored.ffmpeg_path.clone(),
            clipboard_watch: stored.clipboard_watch,
            enable_cnl: stored.enable_cnl,
            tls_profile: stored.tls_profile,
            browser_tls_compiled: is_browser_tls_compiled(),
            watch_dir: stored.watch_dir.clone(),
            watch_interval_secs: stored.watch_interval_secs,
            proxy_list: stored.proxy_list.clone(),
            max_speed_kbps: stored.max_speed_kbps,
            min_free_disk_mb: stored.min_free_disk_mb,
        }
    }

    fn snapshot_debrid_providers(&self) -> Vec<Arc<dyn DebridProvider>> {
        self.debrid_providers
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub async fn grab_urls(
        &self,
        urls: Vec<String>,
        package_name: Option<String>,
        save_dir: Option<String>,
        auto_start: bool,
    ) -> CoreResult<PackageWithDownloads> {
        self.grab_urls_with_full_options(
            urls,
            package_name,
            save_dir,
            auto_start,
            false,
            Vec::new(),
        )
        .await
    }

    pub async fn grab_urls_with_options(
        &self,
        urls: Vec<String>,
        package_name: Option<String>,
        save_dir: Option<String>,
        auto_start: bool,
        media: bool,
    ) -> CoreResult<PackageWithDownloads> {
        self.grab_urls_with_full_options(
            urls,
            package_name,
            save_dir,
            auto_start,
            media,
            Vec::new(),
        )
        .await
    }

    pub async fn grab_urls_with_full_options(
        &self,
        urls: Vec<String>,
        package_name: Option<String>,
        save_dir: Option<String>,
        auto_start: bool,
        media: bool,
        explicit_passwords: Vec<String>,
    ) -> CoreResult<PackageWithDownloads> {
        let cleaned_urls: Vec<String> = urls
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();

        if cleaned_urls.is_empty() {
            return Err(CoreError::InvalidInput(
                "at least one URL is required".to_string(),
            ));
        }

        let stored_settings = self.db.get_stored_settings().await?;
        let mut existing = self.db.list_linkgrabber_urls(!auto_start).await?;
        let (deduped_urls, _in_flight_guard) = {
            let mut guard = self
                .in_flight_grabs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for url in guard.iter() {
                existing.insert(url.clone());
            }
            let filtered = grabber::filter_duplicate_urls(cleaned_urls, &existing);
            let mut claimed = Vec::with_capacity(filtered.len());
            for url in &filtered {
                let norm = grabber::normalize_url_for_dedup(url);
                if guard.insert(norm.clone()) {
                    claimed.push(norm);
                }
            }
            (
                filtered,
                InFlightGrabGuard {
                    slot: Arc::clone(&self.in_flight_grabs),
                    urls: claimed,
                },
            )
        };

        if deduped_urls.is_empty() {
            let default_dir = stored_settings
                .download_dir
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| self.config.default_save_dir.clone());
            return Ok(noop_dedup_package(package_name, save_dir, &default_dir));
        }

        let media_opts = MediaProbeOptions {
            force_media: media,
            ytdlp_path: stored_settings.ytdlp_path.clone(),
            ffmpeg_path: stored_settings.ffmpeg_path.clone(),
            debrid_no_free_fallback: stored_settings.debrid_no_free_fallback,
        };

        let mut magnet_urls = Vec::new();
        let mut regular_urls = Vec::new();
        for url in deduped_urls {
            if is_magnet_url(&url) {
                magnet_urls.push(url);
            } else {
                regular_urls.push(url);
            }
        }

        let providers = self.snapshot_debrid_providers();
        let mut probed = if regular_urls.is_empty() {
            Vec::new()
        } else {
            grabber::probe_urls_with_context(
                &self.http_client,
                &regular_urls,
                Some(&self.cookie_jar),
                &providers,
                Some(&self.plugin_manager),
                Some(&media_opts),
            )
            .await
        };

        let mut resolved_pkg_name = package_name;
        for magnet in magnet_urls {
            let (job_name, resolved_files) = self
                .resolve_cloud_torrent_with_failover(CloudTorrentInput::Magnet(&magnet))
                .await?;
            if resolved_pkg_name.is_none() {
                resolved_pkg_name = job_name;
            }
            probed.extend(resolved_torrent_files_to_probed(resolved_files));
        }

        self.stage_probed_urls(
            probed,
            &stored_settings,
            resolved_pkg_name,
            save_dir,
            auto_start,
            explicit_passwords,
        )
        .await
    }

    async fn resolve_cloud_torrent_with_failover(
        &self,
        input: CloudTorrentInput<'_>,
    ) -> CoreResult<(Option<String>, Vec<ResolvedTorrentFile>)> {
        let providers: Vec<Arc<dyn DebridProvider>> = self
            .snapshot_debrid_providers()
            .into_iter()
            .filter(|p| p.supports_torrents())
            .collect();
        if providers.is_empty() {
            return Err(CoreError::InvalidState(
                "cannot resolve magnet/.torrent: no configured Debrid account supports cloud torrents"
                    .to_string(),
            ));
        }

        let mut errors = Vec::new();
        for provider in providers {
            let submit_res = match input {
                CloudTorrentInput::Magnet(magnet) => provider.submit_magnet(magnet).await,
                CloudTorrentInput::TorrentBytes { bytes, filename } => {
                    provider.submit_torrent_bytes(bytes, filename).await
                }
            };
            let job = match submit_res {
                Ok(job) => job,
                Err(err) => {
                    errors.push(format!("{}: {err}", provider.name()));
                    continue;
                }
            };

            let progress_id = format!("cloud:{}:{}", provider.name(), job.job_id);
            let _ = self.tx.send(ProgressEvent {
                download_id: progress_id.clone(),
                downloaded_bytes: 0,
                total_bytes: Some(10_000),
                speed_bps: 0,
                eta_secs: None,
                status: DownloadStatus::Queued,
                error: None,
                url: None,
                checksum_status: None,
            });

            let mut consecutive_errors = 0u32;
            let mut delay = Duration::from_millis(40);
            for _attempt in 0..900 {
                match provider.poll_torrent(&job.job_id).await {
                    Ok(DebridTorrentStatus::Ready(files)) => {
                        let _ = self.tx.send(ProgressEvent {
                            download_id: progress_id.clone(),
                            downloaded_bytes: 10_000,
                            total_bytes: Some(10_000),
                            speed_bps: 0,
                            eta_secs: None,
                            status: DownloadStatus::Completed,
                            error: None,
                            url: None,
                            checksum_status: None,
                        });
                        if files.is_empty() {
                            errors.push(format!(
                                "{}: cloud torrent completed with no downloadable files",
                                provider.name()
                            ));
                            break;
                        }
                        return Ok((job.name, files));
                    }
                    Ok(DebridTorrentStatus::Queued) => {
                        consecutive_errors = 0;
                        let _ = self.tx.send(ProgressEvent {
                            download_id: progress_id.clone(),
                            downloaded_bytes: 0,
                            total_bytes: Some(10_000),
                            speed_bps: 0,
                            eta_secs: None,
                            status: DownloadStatus::Queued,
                            error: None,
                            url: None,
                            checksum_status: None,
                        });
                    }
                    Ok(DebridTorrentStatus::Downloading(pct)) => {
                        consecutive_errors = 0;
                        let scaled = (pct.clamp(0.0, 100.0) * 100.0) as u64;
                        let _ = self.tx.send(ProgressEvent {
                            download_id: progress_id.clone(),
                            downloaded_bytes: scaled,
                            total_bytes: Some(10_000),
                            speed_bps: 0,
                            eta_secs: None,
                            status: DownloadStatus::Downloading,
                            error: None,
                            url: None,
                            checksum_status: None,
                        });
                    }
                    Ok(DebridTorrentStatus::Failed(reason)) => {
                        let _ = self.tx.send(ProgressEvent {
                            download_id: progress_id.clone(),
                            downloaded_bytes: 0,
                            total_bytes: Some(10_000),
                            speed_bps: 0,
                            eta_secs: None,
                            status: DownloadStatus::DebridFailed,
                            error: Some(reason.clone()),
                            url: None,
                            checksum_status: None,
                        });
                        errors.push(format!("{}: {reason}", provider.name()));
                        break;
                    }
                    Err(err) => {
                        consecutive_errors += 1;
                        if consecutive_errors >= 3 {
                            errors.push(format!("{}: {err}", provider.name()));
                            break;
                        }
                    }
                }

                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(2));
            }
        }

        Err(CoreError::Protocol(format!(
            "all Debrid providers failed to resolve cloud torrent: {}",
            errors.join("; ")
        )))
    }

    async fn stage_probed_urls(
        &self,
        probed: Vec<ProbedUrl>,
        stored_settings: &StoredSettings,
        package_name: Option<String>,
        save_dir: Option<String>,
        auto_start: bool,
        explicit_passwords: Vec<String>,
    ) -> CoreResult<PackageWithDownloads> {
        let mut probed = mirrors::collapse_probed_mirrors(probed);

        let default_dir = stored_settings
            .download_dir
            .clone()
            .map(PathBuf::from)
            .unwrap_or_else(|| self.config.default_save_dir.clone());

        let existing = self.db.list_linkgrabber_urls(!auto_start).await?;
        let mut seen_resolved = HashSet::new();
        probed.retain(|item| {
            let norm_url = grabber::normalize_url_for_dedup(&item.url);
            let norm_src = item
                .source_url
                .as_deref()
                .map(grabber::normalize_url_for_dedup);
            if existing.contains(&norm_url)
                || norm_src.as_deref().is_some_and(|s| existing.contains(s))
            {
                return false;
            }
            seen_resolved.insert(norm_url)
        });

        if probed.is_empty() {
            return Ok(noop_dedup_package(package_name, save_dir, &default_dir));
        }

        let initial_pkg_name = grabber::derive_package_name(&probed, package_name.as_deref());
        let base_save_dir = save_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or(default_dir);
        let base_save_dir_str = base_save_dir.to_string_lossy().into_owned();

        let rules = self.db.list_packagizer_rules().await.unwrap_or_default();
        let mut matched_pkg_name: Option<String> = None;
        let mut matched_save_dir: Option<String> = None;
        let mut item_meta: Vec<(bool, DownloadPriority, bool)> = Vec::with_capacity(probed.len());

        for item in &mut probed {
            let eval = packagizer::evaluate_rules(
                &rules,
                &item.url,
                &item.filename,
                &initial_pkg_name,
                &base_save_dir_str,
                item.total_bytes,
            );
            if !eval.matched_rule_ids.is_empty() {
                item.filename = eval.filename;
                if package_name.is_none()
                    && matched_pkg_name.is_none()
                    && eval.package_name != initial_pkg_name
                {
                    matched_pkg_name = Some(eval.package_name);
                }
                if save_dir.is_none()
                    && matched_save_dir.is_none()
                    && eval.save_dir != base_save_dir_str
                {
                    matched_save_dir = Some(eval.save_dir);
                }
            }
            item_meta.push((eval.auto_extract, eval.priority, eval.disabled));
        }
        grabber::deduplicate_filenames(&mut probed);

        let pkg_name = matched_pkg_name.unwrap_or(initial_pkg_name);
        let resolved_save_dir = matched_save_dir.map(PathBuf::from).unwrap_or(base_save_dir);
        if let Err(err) = tokio::fs::create_dir_all(&resolved_save_dir).await {
            warn!(
                "failed creating package save directory {}: {err}",
                resolved_save_dir.display()
            );
        }

        let mut cleaned_passwords = Vec::new();
        for pw in explicit_passwords {
            let trimmed = pw.trim();
            if !trimmed.is_empty() && !cleaned_passwords.iter().any(|p| p == trimmed) {
                cleaned_passwords.push(trimmed.to_string());
            }
        }

        let now = unix_timestamp_secs();
        let package = Package {
            id: Uuid::new_v4().to_string(),
            name: pkg_name,
            save_dir: resolved_save_dir.to_string_lossy().into_owned(),
            created_at: now,
            explicit_passwords: cleaned_passwords,
        };

        let mut downloads = Vec::with_capacity(probed.len());
        for (idx, (item, (auto_extract, priority, disabled))) in
            probed.into_iter().zip(item_meta).enumerate()
        {
            let status = if item.online {
                DownloadStatus::Grabbed
            } else if item.debrid_failed {
                DownloadStatus::DebridFailed
            } else {
                DownloadStatus::Offline
            };
            downloads.push(Download {
                id: Uuid::new_v4().to_string(),
                package_id: package.id.clone(),
                url: item.url,
                source_url: item.source_url,
                filename: item.filename,
                total_bytes: item.total_bytes,
                downloaded_bytes: 0,
                status,
                supports_range: item.supports_range,
                error: item.error,
                checksum_status: None,
                created_at: now + idx as i64,
                headers: item.headers,
                is_media: item.is_media,
                media_formats: item.media_formats,
                selected_format: item.selected_format,
                auto_extract,
                priority,
                disabled,
                mirrors: item.mirrors,
            });
        }

        self.db
            .insert_package_with_downloads(package.clone(), downloads.clone())
            .await?;

        for dl in &downloads {
            let _ = self.tx.send(ProgressEvent {
                download_id: dl.id.clone(),
                downloaded_bytes: dl.downloaded_bytes,
                total_bytes: dl.total_bytes,
                speed_bps: 0,
                eta_secs: None,
                status: dl.status,
                error: dl.error.clone(),
                url: None,
                checksum_status: None,
            });
        }

        if auto_start {
            let mut to_start: Vec<&Download> = downloads
                .iter()
                .filter(|dl| dl.status == DownloadStatus::Grabbed && !dl.disabled)
                .collect();
            to_start.sort_by_key(|a| std::cmp::Reverse(a.priority));
            for dl in to_start {
                if let Err(e) = self.start_download(&dl.id).await {
                    warn!("failed to auto-start {}: {e}", dl.id);
                }
            }
            let updated_packages = self.db.list_packages_with_downloads().await?;
            if let Some(pkg) = updated_packages
                .into_iter()
                .find(|p| p.package.id == package.id)
            {
                return Ok(pkg);
            }
        }

        Ok(PackageWithDownloads { package, downloads })
    }

    pub async fn start_download(&self, download_id: &str) -> CoreResult<()> {
        self.start_download_with_format(download_id, None).await
    }

    pub async fn start_download_with_format(
        &self,
        download_id: &str,
        format_id: Option<String>,
    ) -> CoreResult<()> {
        {
            let guard = self.active.lock().await;
            if guard.contains_key(download_id) {
                return Ok(());
            }
        }

        let (mut download, save_dir) = self
            .db
            .get_download_with_save_dir(download_id.to_string())
            .await?;

        if let Some(fid) = format_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            if download.is_media {
                self.db
                    .update_selected_format(download.id.clone(), fid.clone())
                    .await?;
                download.selected_format = Some(fid);
            }
        }

        if matches!(
            download.status,
            DownloadStatus::Completed | DownloadStatus::Extracted
        ) {
            return Ok(());
        }

        if matches!(
            download.status,
            DownloadStatus::Offline | DownloadStatus::DebridFailed
        ) {
            let stored = self.db.get_stored_settings().await.unwrap_or_default();
            let media_opts = MediaProbeOptions {
                force_media: download.is_media,
                ytdlp_path: stored.ytdlp_path,
                ffmpeg_path: stored.ffmpeg_path,
                debrid_no_free_fallback: stored.debrid_no_free_fallback,
            };
            let providers = self.snapshot_debrid_providers();
            let mut items = grabber::probe_url_expanding_with_context(
                &self.http_client,
                &download.url,
                Some(&self.cookie_jar),
                &providers,
                Some(&self.plugin_manager),
                Some(&media_opts),
            )
            .await;
            let mut reprobed = items.pop().unwrap_or(crate::models::ProbedUrl {
                url: download.url.clone(),
                source_url: Some(download.url.clone()),
                filename: download.filename.clone(),
                total_bytes: None,
                supports_range: false,
                online: false,
                error: Some("download is offline".to_string()),
                debrid_failed: false,
                headers: None,
                is_media: download.is_media,
                media_formats: Vec::new(),
                selected_format: None,
                mirrors: Vec::new(),
            });
            if !reprobed.online && download.mirrors.len() > 1 {
                for idx in 0..download.mirrors.len() {
                    if download.mirrors[idx].active {
                        continue;
                    }
                    let candidate_url = download.mirrors[idx].url.clone();
                    let mut cand_items = grabber::probe_url_expanding_with_context(
                        &self.http_client,
                        &candidate_url,
                        Some(&self.cookie_jar),
                        &providers,
                        Some(&self.plugin_manager),
                        Some(&media_opts),
                    )
                    .await;
                    if let Some(cand) = cand_items.pop().filter(|c| c.online) {
                        for (m_idx, m) in download.mirrors.iter_mut().enumerate() {
                            m.active = m_idx == idx;
                        }
                        download.mirrors[idx].resolved_url = Some(cand.url.clone());
                        download.mirrors[idx].online = true;
                        download.mirrors[idx].error = None;
                        self.db
                            .rotate_download_mirror(
                                download.id.clone(),
                                cand.url.clone(),
                                cand.total_bytes,
                                cand.supports_range,
                                cand.headers.clone(),
                                download.mirrors.clone(),
                            )
                            .await?;
                        download.url = cand.url.clone();
                        download.headers = cand.headers.clone();
                        download.downloaded_bytes = 0;
                        reprobed = cand;
                        break;
                    }
                }
            }
            if !reprobed.online {
                let fail_status = if reprobed.debrid_failed {
                    DownloadStatus::DebridFailed
                } else {
                    DownloadStatus::Offline
                };
                self.db
                    .update_probed_download(
                        download.id.clone(),
                        reprobed.filename,
                        reprobed.total_bytes,
                        reprobed.supports_range,
                        fail_status,
                        reprobed.error.clone(),
                    )
                    .await?;
                return Err(CoreError::InvalidState(
                    reprobed
                        .error
                        .unwrap_or_else(|| "download is offline".to_string()),
                ));
            }
            self.db
                .update_probed_download(
                    download.id.clone(),
                    reprobed.filename.clone(),
                    reprobed.total_bytes,
                    reprobed.supports_range,
                    DownloadStatus::Grabbed,
                    None,
                )
                .await?;
            download.filename = reprobed.filename;
            download.total_bytes = reprobed.total_bytes;
            download.supports_range = reprobed.supports_range;
            download.status = DownloadStatus::Grabbed;
            download.error = None;
        }

        let min_free_mb = self.min_free_disk_mb.load(Ordering::Acquire);
        let disk_probe_path = self
            .config
            .incomplete_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(&save_dir));
        if let Err(err) = check_disk_space_threshold(&disk_probe_path, min_free_mb) {
            let warn_msg = format!("Paused: {err}");
            self.db
                .update_download_status(
                    download.id.clone(),
                    DownloadStatus::Paused,
                    None,
                    None,
                    Some(Some(warn_msg.clone())),
                )
                .await?;
            let _ = self.tx.send(ProgressEvent {
                download_id: download.id.clone(),
                downloaded_bytes: download.downloaded_bytes,
                total_bytes: download.total_bytes,
                speed_bps: 0,
                eta_secs: None,
                status: DownloadStatus::Paused,
                error: Some(warn_msg),
                url: None,
                checksum_status: None,
            });
            return Ok(());
        }

        let mut active_guard = self.active.lock().await;
        if active_guard.contains_key(download_id) {
            return Ok(());
        }

        let run_id = Uuid::new_v4();
        let token = CancellationToken::new();
        let cancel_reason = Arc::new(AtomicU8::new(CANCEL_NONE));
        let (finished_tx, finished_rx) = watch::channel(false);

        active_guard.insert(
            download.id.clone(),
            ActiveHandle {
                run_id,
                token: token.clone(),
                cancel_reason: Arc::clone(&cancel_reason),
                finished_rx,
            },
        );
        drop(active_guard);

        let _ = self
            .db
            .clear_package_checksum_statuses(download.package_id.clone())
            .await;

        self.db
            .update_download_status(
                download.id.clone(),
                DownloadStatus::Queued,
                None,
                None,
                Some(None),
            )
            .await?;

        let _ = self.tx.send(ProgressEvent {
            download_id: download.id.clone(),
            downloaded_bytes: download.downloaded_bytes,
            total_bytes: download.total_bytes,
            speed_bps: 0,
            eta_secs: compute_eta(download.downloaded_bytes, download.total_bytes, 0),
            status: DownloadStatus::Queued,
            error: None,
            url: None,
            checksum_status: None,
        });

        let db = self.db.clone();
        let http_client = self.http_client.clone();
        let tx = self.tx.clone();
        let active_map = Arc::clone(&self.active);
        let cookie_jar = Arc::clone(&self.cookie_jar);
        let debrid_providers = Arc::clone(&self.debrid_providers);
        let plugin_manager = Arc::clone(&self.plugin_manager);
        let extracting_groups = Arc::clone(&self.extracting_groups);
        let hook_coordinator = Arc::clone(&self.hook_coordinator);
        let bandwidth_limiter = Arc::clone(&self.bandwidth_limiter);
        let min_free_disk_mb = Arc::clone(&self.min_free_disk_mb);
        let mut config = self.config.clone();
        if let Ok(stored) = self.db.get_stored_settings().await {
            if let Some(chunks) = stored.default_chunks {
                config.default_chunks = chunks;
            }
            if let Some(inc) = stored.incomplete_dir {
                config.incomplete_dir = Some(PathBuf::from(inc));
            }
        }

        tokio::spawn(async move {
            run_download_task(
                download,
                PathBuf::from(save_dir),
                config,
                db,
                http_client,
                cookie_jar,
                debrid_providers,
                plugin_manager,
                tx,
                token,
                cancel_reason,
                extracting_groups,
                hook_coordinator,
                bandwidth_limiter,
                min_free_disk_mb,
            )
            .await;

            let mut guard = active_map.lock().await;
            guard.retain(|_, h| h.run_id != run_id);
            let _ = finished_tx.send(true);
        });

        Ok(())
    }

    pub async fn pause_download(&self, download_id: &str) -> CoreResult<()> {
        let maybe_rx = {
            let guard = self.active.lock().await;
            if let Some(handle) = guard.get(download_id) {
                handle.cancel_reason.store(CANCEL_PAUSE, Ordering::Release);
                handle.token.cancel();
                Some(handle.finished_rx.clone())
            } else {
                None
            }
        };

        if let Some(mut rx) = maybe_rx {
            let _ = rx.wait_for(|&done| done).await;
            return Ok(());
        }

        let (download, _) = self
            .db
            .get_download_with_save_dir(download_id.to_string())
            .await?;

        if matches!(
            download.status,
            DownloadStatus::Queued | DownloadStatus::Downloading
        ) {
            self.db
                .update_download_status(
                    download_id.to_string(),
                    DownloadStatus::Paused,
                    None,
                    None,
                    None,
                )
                .await?;
            let _ = self.tx.send(ProgressEvent {
                download_id: download.id,
                downloaded_bytes: download.downloaded_bytes,
                total_bytes: download.total_bytes,
                speed_bps: 0,
                eta_secs: None,
                status: DownloadStatus::Paused,
                error: None,
                url: None,
                checksum_status: None,
            });
        }

        Ok(())
    }

    pub async fn remove_download(&self, download_id: &str) -> CoreResult<()> {
        let maybe_rx = {
            let guard = self.active.lock().await;
            if let Some(handle) = guard.get(download_id) {
                handle.cancel_reason.store(CANCEL_REMOVE, Ordering::Release);
                handle.token.cancel();
                Some(handle.finished_rx.clone())
            } else {
                None
            }
        };

        if let Some(mut rx) = maybe_rx {
            let _ = rx.wait_for(|&done| done).await;
        }

        let removed = self.db.remove_download(download_id.to_string()).await?;
        if !removed {
            return Err(CoreError::NotFound(format!(
                "download {download_id} not found"
            )));
        }

        let _ = self.tx.send(ProgressEvent {
            download_id: download_id.to_string(),
            downloaded_bytes: 0,
            total_bytes: None,
            speed_bps: 0,
            eta_secs: None,
            status: DownloadStatus::Removed,
            error: None,
            url: None,
            checksum_status: None,
        });

        Ok(())
    }

    pub async fn shutdown(&self) {
        self.folder_watch_cancel.cancel();
        let watch_handle = self
            .folder_watch_handle
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let Some(handle) = watch_handle {
            let _ = handle.await;
        }

        let receivers: Vec<watch::Receiver<bool>> = {
            let guard = self.active.lock().await;
            guard
                .values()
                .map(|h| {
                    h.cancel_reason.store(CANCEL_PAUSE, Ordering::Release);
                    h.token.cancel();
                    h.finished_rx.clone()
                })
                .collect()
        };

        for mut rx in receivers {
            let _ = rx.wait_for(|&done| done).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_download_task(
    download: Download,
    save_dir: PathBuf,
    config: CoreConfig,
    db: Database,
    http_client: HttpClient,
    cookie_jar: Arc<CookieJar>,
    debrid_providers: Arc<RwLock<Vec<Arc<dyn DebridProvider>>>>,
    plugin_manager: Arc<PluginManager>,
    tx: broadcast::Sender<ProgressEvent>,
    token: CancellationToken,
    cancel_reason: Arc<AtomicU8>,
    extracting_groups: Arc<Mutex<HashSet<String>>>,
    hook_coordinator: Arc<HookCoordinator>,
    bandwidth_limiter: Arc<BandwidthLimiter>,
    min_free_disk_mb: Arc<AtomicU64>,
) {
    let download_id = download.id.clone();

    match execute_download(
        &download,
        &save_dir,
        &config,
        &db,
        &http_client,
        &cookie_jar,
        &debrid_providers,
        &plugin_manager,
        &tx,
        &token,
        &cancel_reason,
        &bandwidth_limiter,
        &min_free_disk_mb,
    )
    .await
    {
        Ok(true) => {
            let pkg_id = download.package_id.clone();
            let extracted_ok = {
                let pkg_lock = hook_coordinator.package_lock(&pkg_id).await;
                let _pkg_guard = pkg_lock.lock().await;
                maybe_verify_package_checksums(&pkg_id, &save_dir, &db, &tx).await;
                let ext_ok = maybe_trigger_extraction(
                    download,
                    save_dir.clone(),
                    db.clone(),
                    tx.clone(),
                    extracting_groups,
                )
                .await;
                maybe_cleanup_verified_archives(&pkg_id, &save_dir, &db).await;
                ext_ok
            };
            maybe_fire_package_hooks(
                &pkg_id,
                &db,
                http_client.standard_client(),
                config.hook_shell_timeout,
                &hook_coordinator,
                extracted_ok,
            )
            .await;
        }
        Ok(false) => {}
        Err(err) => {
            if !token.is_cancelled() {
                warn!("download {download_id} failed: {err}");
                let _ = db
                    .update_download_status(
                        download_id.clone(),
                        DownloadStatus::Failed,
                        None,
                        None,
                        Some(Some(err.to_string())),
                    )
                    .await;
                let current = db.get_download_with_save_dir(download_id.clone()).await;
                let (downloaded_bytes, total_bytes) = match current {
                    Ok((dl, _)) => (dl.downloaded_bytes, dl.total_bytes),
                    Err(_) => (download.downloaded_bytes, download.total_bytes),
                };
                let _ = tx.send(ProgressEvent {
                    download_id,
                    downloaded_bytes,
                    total_bytes,
                    speed_bps: 0,
                    eta_secs: None,
                    status: DownloadStatus::Failed,
                    error: Some(err.to_string()),
                    url: None,
                    checksum_status: None,
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_download(
    download: &Download,
    save_dir: &Path,
    config: &CoreConfig,
    db: &Database,
    http_client: &HttpClient,
    cookie_jar: &Arc<CookieJar>,
    debrid_providers: &Arc<RwLock<Vec<Arc<dyn DebridProvider>>>>,
    plugin_manager: &Arc<PluginManager>,
    tx: &broadcast::Sender<ProgressEvent>,
    token: &CancellationToken,
    cancel_reason: &Arc<AtomicU8>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    min_free_disk_mb: &Arc<AtomicU64>,
) -> CoreResult<bool> {
    if download.is_media {
        let stored = db.get_stored_settings().await.unwrap_or_default();
        let tools =
            media::detect_media_tools(stored.ytdlp_path.as_deref(), stored.ffmpeg_path.as_deref());
        let ytdlp_bin = tools.ytdlp.ok_or_else(|| {
            CoreError::Protocol("yt-dlp executable not found on PATH or in settings".to_string())
        })?;

        db.update_download_status(
            download.id.clone(),
            DownloadStatus::Downloading,
            Some(download.downloaded_bytes),
            None,
            Some(None),
        )
        .await?;
        let _ = tx.send(ProgressEvent {
            download_id: download.id.clone(),
            downloaded_bytes: download.downloaded_bytes,
            total_bytes: download.total_bytes,
            speed_bps: 0,
            eta_secs: None,
            status: DownloadStatus::Downloading,
            error: None,
            url: None,
            checksum_status: None,
        });

        let media_work_dir = match config.incomplete_dir.as_ref() {
            Some(inc) => {
                let d = inc.join(&download.package_id).join(&download.id);
                tokio::fs::create_dir_all(&d).await?;
                d
            }
            None => save_dir.to_path_buf(),
        };

        let (dl_bytes, tot_bytes) = media::run_ytdlp_download(
            download,
            &media_work_dir,
            &ytdlp_bin,
            tools.ffmpeg.as_deref(),
            cookie_jar,
            tx,
            token,
        )
        .await?;

        if token.is_cancelled() {
            let reason = cancel_reason.load(Ordering::Acquire);
            if reason != CANCEL_REMOVE {
                db.update_download_status(
                    download.id.clone(),
                    DownloadStatus::Paused,
                    Some(dl_bytes),
                    Some(tot_bytes),
                    None,
                )
                .await?;
                let _ = tx.send(ProgressEvent {
                    download_id: download.id.clone(),
                    downloaded_bytes: dl_bytes,
                    total_bytes: tot_bytes,
                    speed_bps: 0,
                    eta_secs: None,
                    status: DownloadStatus::Paused,
                    error: None,
                    url: None,
                    checksum_status: None,
                });
            } else if media_work_dir != save_dir {
                let _ = tokio::fs::remove_dir_all(&media_work_dir).await;
            }
            return Ok(false);
        }

        if media_work_dir != save_dir {
            tokio::fs::create_dir_all(save_dir).await?;
            let mut entries = tokio::fs::read_dir(&media_work_dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                if entry.metadata().await.map(|m| m.is_file()).unwrap_or(false) {
                    let dst = save_dir.join(entry.file_name());
                    promote_file_atomically(&entry.path(), &dst).await?;
                }
            }
            let _ = tokio::fs::remove_dir_all(&media_work_dir).await;
            if let Some(pkg_inc_dir) = media_work_dir.parent() {
                let _ = tokio::fs::remove_dir(pkg_inc_dir).await;
            }
        }

        let resolved_total = tot_bytes.or(Some(dl_bytes));
        db.update_download_status(
            download.id.clone(),
            DownloadStatus::Completed,
            Some(dl_bytes),
            Some(resolved_total),
            Some(None),
        )
        .await?;
        let _ = tx.send(ProgressEvent {
            download_id: download.id.clone(),
            downloaded_bytes: dl_bytes,
            total_bytes: resolved_total,
            speed_bps: 0,
            eta_secs: Some(0),
            status: DownloadStatus::Completed,
            error: None,
            url: None,
            checksum_status: None,
        });
        return Ok(true);
    }

    if let Ok(parsed_dl_url) = Url::parse(&download.url) {
        if tools::is_mega_url(&parsed_dl_url) {
            let looker_bin = tools::detect_looker_tool(None).ok_or_else(|| {
                CoreError::Protocol(
                    "looker CLI executable not found on PATH or default install paths for MEGA.nz download"
                        .to_string(),
                )
            })?;

            db.update_download_status(
                download.id.clone(),
                DownloadStatus::Downloading,
                Some(download.downloaded_bytes),
                None,
                Some(None),
            )
            .await?;
            let _ = tx.send(ProgressEvent {
                download_id: download.id.clone(),
                downloaded_bytes: download.downloaded_bytes,
                total_bytes: download.total_bytes,
                speed_bps: 0,
                eta_secs: None,
                status: DownloadStatus::Downloading,
                error: None,
                url: None,
                checksum_status: None,
            });

            let mega_work_dir = match config.incomplete_dir.as_ref() {
                Some(inc) => {
                    let d = inc.join(&download.package_id).join(&download.id);
                    tokio::fs::create_dir_all(&d).await?;
                    d
                }
                None => save_dir.to_path_buf(),
            };

            let (dl_bytes, tot_bytes, _done_path) =
                tools::run_looker_download(download, &mega_work_dir, &looker_bin, tx, token)
                    .await?;

            if token.is_cancelled() {
                let reason = cancel_reason.load(Ordering::Acquire);
                if reason != CANCEL_REMOVE {
                    db.update_download_status(
                        download.id.clone(),
                        DownloadStatus::Paused,
                        Some(dl_bytes),
                        Some(tot_bytes),
                        None,
                    )
                    .await?;
                    let _ = tx.send(ProgressEvent {
                        download_id: download.id.clone(),
                        downloaded_bytes: dl_bytes,
                        total_bytes: tot_bytes,
                        speed_bps: 0,
                        eta_secs: None,
                        status: DownloadStatus::Paused,
                        error: None,
                        url: None,
                        checksum_status: None,
                    });
                } else if mega_work_dir != save_dir {
                    let _ = tokio::fs::remove_dir_all(&mega_work_dir).await;
                }
                return Ok(false);
            }

            if mega_work_dir != save_dir {
                tokio::fs::create_dir_all(save_dir).await?;
                let mut entries = tokio::fs::read_dir(&mega_work_dir).await?;
                while let Some(entry) = entries.next_entry().await? {
                    if entry.metadata().await.map(|m| m.is_file()).unwrap_or(false) {
                        let dst = save_dir.join(entry.file_name());
                        promote_file_atomically(&entry.path(), &dst).await?;
                    }
                }
                let _ = tokio::fs::remove_dir_all(&mega_work_dir).await;
                if let Some(pkg_inc_dir) = mega_work_dir.parent() {
                    let _ = tokio::fs::remove_dir(pkg_inc_dir).await;
                }
            }

            let resolved_total = tot_bytes.or(Some(dl_bytes));
            db.update_download_status(
                download.id.clone(),
                DownloadStatus::Completed,
                Some(dl_bytes),
                Some(resolved_total),
                Some(None),
            )
            .await?;
            let _ = tx.send(ProgressEvent {
                download_id: download.id.clone(),
                downloaded_bytes: dl_bytes,
                total_bytes: resolved_total,
                speed_bps: 0,
                eta_secs: Some(0),
                status: DownloadStatus::Completed,
                error: None,
                url: None,
                checksum_status: None,
            });
            return Ok(true);
        }
    }

    let mut current_download = download.clone();
    let mut tried_mirrors: HashSet<usize> = HashSet::new();
    if !current_download.mirrors.is_empty() {
        let initial_idx = current_download
            .mirrors
            .iter()
            .position(|m| m.active)
            .unwrap_or(0);
        tried_mirrors.insert(initial_idx);
    }
    let mut url_refresh_attempts = 0usize;

    loop {
        match execute_download_with_range_fallback(
            &mut current_download,
            save_dir,
            config,
            db,
            http_client,
            tx,
            token,
            cancel_reason,
            bandwidth_limiter,
            min_free_disk_mb,
        )
        .await
        {
            Ok(done) => return Ok(done),
            Err(CoreError::UrlExpired(exp_err))
                if !token.is_cancelled()
                    && current_download.source_url.is_some()
                    && url_refresh_attempts < MAX_EXPIRED_URL_REFRESHES =>
            {
                url_refresh_attempts += 1;
                let source_url = current_download.source_url.clone().unwrap_or_default();
                info!(
                    "direct URL expired for {} ({exp_err}); refreshing via source_url {}",
                    current_download.id, source_url
                );
                let providers = debrid_providers
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let stored = db.get_stored_settings().await.unwrap_or_default();
                let media_opts = MediaProbeOptions {
                    force_media: false,
                    ytdlp_path: stored.ytdlp_path,
                    ffmpeg_path: stored.ffmpeg_path,
                    debrid_no_free_fallback: stored.debrid_no_free_fallback,
                };
                let refreshed = grabber::probe_url_expanding_with_context(
                    http_client,
                    &source_url,
                    Some(cookie_jar),
                    &providers,
                    Some(plugin_manager),
                    Some(&media_opts),
                )
                .await;
                let maybe_match = refreshed
                    .iter()
                    .find(|p| p.online && p.filename == current_download.filename)
                    .cloned()
                    .or_else(|| refreshed.into_iter().find(|p| p.online));

                if let Some(probed) = maybe_match {
                    current_download.url = probed.url.clone();
                    current_download.headers = probed.headers.clone();
                    db.update_download_direct_url(
                        current_download.id.clone(),
                        current_download.url.clone(),
                        current_download.headers.clone(),
                    )
                    .await?;
                    let _ = tx.send(ProgressEvent {
                        download_id: current_download.id.clone(),
                        downloaded_bytes: current_download.downloaded_bytes,
                        total_bytes: current_download.total_bytes,
                        speed_bps: 0,
                        eta_secs: None,
                        status: DownloadStatus::Downloading,
                        error: None,
                        url: Some(current_download.url.clone()),
                        checksum_status: None,
                    });
                    continue;
                }

                if current_download.mirrors.len() < 2 {
                    return Err(CoreError::UrlExpired(exp_err));
                }
                let err = CoreError::UrlExpired(exp_err);
                if !rotate_backup_mirror(
                    &mut current_download,
                    &mut tried_mirrors,
                    db,
                    http_client,
                    cookie_jar,
                    debrid_providers,
                    plugin_manager,
                    tx,
                    token,
                    &err,
                )
                .await?
                {
                    return Err(err);
                }
            }
            Err(err) => {
                if token.is_cancelled()
                    || !is_mirror_failover_eligible(&err)
                    || current_download.mirrors.len() < 2
                {
                    return Err(err);
                }

                if !rotate_backup_mirror(
                    &mut current_download,
                    &mut tried_mirrors,
                    db,
                    http_client,
                    cookie_jar,
                    debrid_providers,
                    plugin_manager,
                    tx,
                    token,
                    &err,
                )
                .await?
                {
                    return Err(err);
                }
                url_refresh_attempts = 0;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn rotate_backup_mirror(
    current_download: &mut Download,
    tried_mirrors: &mut HashSet<usize>,
    db: &Database,
    http_client: &HttpClient,
    cookie_jar: &Arc<CookieJar>,
    debrid_providers: &Arc<RwLock<Vec<Arc<dyn DebridProvider>>>>,
    plugin_manager: &Arc<PluginManager>,
    tx: &broadcast::Sender<ProgressEvent>,
    token: &CancellationToken,
    err: &CoreError,
) -> CoreResult<bool> {
    let mirror_count = current_download.mirrors.len();
    let providers = debrid_providers
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let stored = db.get_stored_settings().await.unwrap_or_default();
    let media_opts = MediaProbeOptions {
        force_media: false,
        ytdlp_path: stored.ytdlp_path,
        ffmpeg_path: stored.ffmpeg_path,
        debrid_no_free_fallback: stored.debrid_no_free_fallback,
    };

    for idx in 0..mirror_count {
        if !tried_mirrors.insert(idx) {
            continue;
        }
        if token.is_cancelled() {
            return Ok(false);
        }
        let backup_url = current_download.mirrors[idx].url.clone();
        info!(
            "mirror failed for {} ({err}); probing backup mirror {} ({})",
            current_download.id, idx, backup_url
        );
        let mut probed_items = grabber::probe_url_expanding_with_context(
            http_client,
            &backup_url,
            Some(cookie_jar),
            &providers,
            Some(plugin_manager),
            Some(&media_opts),
        )
        .await;
        let Some(probed) = probed_items.pop().filter(|p| p.online) else {
            warn!(
                "backup mirror {backup_url} for {} is offline",
                current_download.id
            );
            continue;
        };

        for (m_idx, m) in current_download.mirrors.iter_mut().enumerate() {
            m.active = m_idx == idx;
        }
        current_download.mirrors[idx].resolved_url = Some(probed.url.clone());
        current_download.mirrors[idx].online = true;
        current_download.mirrors[idx].error = None;
        current_download.url = probed.url.clone();
        current_download.total_bytes = probed.total_bytes;
        current_download.supports_range = probed.supports_range;
        current_download.headers = probed.headers.clone();
        current_download.downloaded_bytes = 0;
        current_download.error = None;

        db.rotate_download_mirror(
            current_download.id.clone(),
            current_download.url.clone(),
            current_download.total_bytes,
            current_download.supports_range,
            current_download.headers.clone(),
            current_download.mirrors.clone(),
        )
        .await?;

        let _ = tx.send(ProgressEvent {
            download_id: current_download.id.clone(),
            downloaded_bytes: 0,
            total_bytes: current_download.total_bytes,
            speed_bps: 0,
            eta_secs: None,
            status: DownloadStatus::Downloading,
            error: None,
            url: Some(current_download.url.clone()),
            checksum_status: None,
        });

        return Ok(true);
    }

    Ok(false)
}

fn is_mirror_failover_eligible(err: &CoreError) -> bool {
    match err {
        CoreError::Protocol(_)
        | CoreError::Http(_)
        | CoreError::Url(_)
        | CoreError::InvalidState(_)
        | CoreError::UrlExpired(_) => true,
        #[cfg(feature = "browser-tls")]
        CoreError::Wreq(_) => true,
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_download_with_range_fallback(
    current_download: &mut Download,
    save_dir: &Path,
    config: &CoreConfig,
    db: &Database,
    http_client: &HttpClient,
    tx: &broadcast::Sender<ProgressEvent>,
    token: &CancellationToken,
    cancel_reason: &Arc<AtomicU8>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    min_free_disk_mb: &Arc<AtomicU64>,
) -> CoreResult<bool> {
    match execute_download_once(
        current_download,
        save_dir,
        config,
        db,
        http_client,
        tx,
        token,
        cancel_reason,
        bandwidth_limiter,
        min_free_disk_mb,
    )
    .await
    {
        Err(CoreError::RangeIgnored)
            if current_download.supports_range && !token.is_cancelled() =>
        {
            warn!(
                "server ignored Range header for {}, falling back to single-chunk stream",
                current_download.id
            );
            current_download.supports_range = false;
            current_download.downloaded_bytes = 0;
            db.set_supports_range(current_download.id.clone(), false)
                .await?;
            db.replace_chunks(current_download.id.clone(), Vec::new())
                .await?;
            execute_download_once(
                current_download,
                save_dir,
                config,
                db,
                http_client,
                tx,
                token,
                cancel_reason,
                bandwidth_limiter,
                min_free_disk_mb,
            )
            .await
        }
        other => other,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_download_once(
    download: &Download,
    save_dir: &Path,
    config: &CoreConfig,
    db: &Database,
    http_client: &HttpClient,
    tx: &broadcast::Sender<ProgressEvent>,
    token: &CancellationToken,
    cancel_reason: &Arc<AtomicU8>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    min_free_disk_mb: &Arc<AtomicU64>,
) -> CoreResult<bool> {
    tokio::fs::create_dir_all(save_dir).await?;
    let work_dir = match config.incomplete_dir.as_ref() {
        Some(inc) => {
            let pkg_inc = inc.join(&download.package_id);
            tokio::fs::create_dir_all(&pkg_inc).await?;
            pkg_inc
        }
        None => save_dir.to_path_buf(),
    };
    let target_path = work_dir.join(&download.filename);
    let final_path = save_dir.join(&download.filename);

    let (chunk_records, initial_downloaded) =
        prepare_chunks(download, &target_path, config.default_chunks, db).await?;

    if download.total_bytes == Some(0) {
        if target_path != final_path {
            promote_file_atomically(&target_path, &final_path).await?;
            let _ = tokio::fs::remove_dir(&work_dir).await;
        }
        db.update_download_status(
            download.id.clone(),
            DownloadStatus::Completed,
            Some(0),
            Some(Some(0)),
            Some(None),
        )
        .await?;
        let _ = tx.send(ProgressEvent {
            download_id: download.id.clone(),
            downloaded_bytes: 0,
            total_bytes: Some(0),
            speed_bps: 0,
            eta_secs: Some(0),
            status: DownloadStatus::Completed,
            error: None,
            url: None,
            checksum_status: None,
        });
        return Ok(true);
    }

    db.update_download_status(
        download.id.clone(),
        DownloadStatus::Downloading,
        Some(initial_downloaded),
        None,
        Some(None),
    )
    .await?;

    let _ = tx.send(ProgressEvent {
        download_id: download.id.clone(),
        downloaded_bytes: initial_downloaded,
        total_bytes: download.total_bytes,
        speed_bps: 0,
        eta_secs: compute_eta(initial_downloaded, download.total_bytes, 0),
        status: DownloadStatus::Downloading,
        error: None,
        url: None,
        checksum_status: None,
    });

    let live_chunks: Vec<LiveChunkState> = chunk_records
        .into_iter()
        .map(|record| {
            let current_byte = Arc::new(AtomicU64::new(record.current_byte));
            let done = Arc::new(AtomicBool::new(record.done));
            LiveChunkState {
                record,
                current_byte,
                done,
            }
        })
        .collect();

    let discovered_total = Arc::new(AtomicI64::new(
        download.total_bytes.map(|v| v as i64).unwrap_or(-1),
    ));

    let num_chunks = live_chunks.len();
    let chunk_group_token = token.child_token();
    let mut join_set: JoinSet<CoreResult<()>> = JoinSet::new();

    for chunk in &live_chunks {
        if chunk.done.load(Ordering::Acquire) {
            continue;
        }
        let client_clone = http_client.clone();
        let url = download.url.clone();
        let custom_headers = download.headers.clone();
        let path = target_path.clone();
        let record = chunk.record.clone();
        let current_byte = Arc::clone(&chunk.current_byte);
        let done = Arc::clone(&chunk.done);
        let total_atomic = Arc::clone(&discovered_total);
        let chunk_token = chunk_group_token.clone();
        let limiter_clone = Arc::clone(bandwidth_limiter);
        let supports_range = download.supports_range;

        join_set.spawn(async move {
            download_chunk(
                client_clone,
                url,
                custom_headers,
                path,
                record,
                num_chunks,
                supports_range,
                current_byte,
                done,
                total_atomic,
                limiter_clone,
                chunk_token,
            )
            .await
        });
    }

    let mut speed_samples: VecDeque<(Instant, u64)> = VecDeque::new();
    speed_samples.push_back((Instant::now(), initial_downloaded));
    let mut tick_count: u64 = 0;
    let mut ticker =
        tokio::time::interval(Duration::from_millis(config.progress_interval_ms.max(50)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut first_error: Option<CoreError> = None;
    let mut low_disk_pause_msg: Option<String> = None;

    loop {
        if join_set.is_empty() {
            break;
        }

        tokio::select! {
            _ = token.cancelled() => {
                // Child token is already cancelled because chunk_group_token is a child of token.
                break;
            }
            res = join_set.join_next() => {
                match res {
                    Some(Ok(Ok(()))) => {}
                    Some(Ok(Err(err))) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                            chunk_group_token.cancel();
                        }
                    }
                    Some(Err(join_err)) => {
                        if first_error.is_none() {
                            first_error = Some(CoreError::Task(format!("chunk task panicked: {join_err}")));
                            chunk_group_token.cancel();
                        }
                    }
                    None => break,
                }
            }
            _ = ticker.tick() => {
                tick_count += 1;
                if tick_count == 1 || tick_count.is_multiple_of(2) {
                    let threshold_mb = min_free_disk_mb.load(Ordering::Acquire);
                    if let Err(err) = check_disk_space_threshold(&work_dir, threshold_mb) {
                        let msg = format!("Paused automatically: {err}");
                        warn!("disk space guard triggered for {}: {msg}", download.id);
                        low_disk_pause_msg = Some(msg);
                        chunk_group_token.cancel();
                        break;
                    }
                }
                let downloaded_bytes = compute_downloaded_bytes(&live_chunks);
                let total_bytes = read_discovered_total(&discovered_total);
                let now = Instant::now();
                speed_samples.push_back((now, downloaded_bytes));
                while let Some((ts, _)) = speed_samples.front() {
                    if now.duration_since(*ts).as_secs_f64() > SPEED_WINDOW_SECS && speed_samples.len() > 2 {
                        speed_samples.pop_front();
                    } else {
                        break;
                    }
                }

                let speed_bps = compute_speed(&speed_samples);
                let eta_secs = compute_eta(downloaded_bytes, total_bytes, speed_bps);

                let _ = tx.send(ProgressEvent {
                    download_id: download.id.clone(),
                    downloaded_bytes,
                    total_bytes,
                    speed_bps,
                    eta_secs,
                    status: DownloadStatus::Downloading,
                    error: None,
                    url: None,
                    checksum_status: None,
                });

                if tick_count.is_multiple_of(config.persist_every_ticks.max(1)) {
                    let snapshots: Vec<ChunkRecord> = live_chunks.iter().map(LiveChunkState::snapshot).collect();
                    if let Err(e) = db
                        .update_download_progress_and_chunks(
                            download.id.clone(),
                            downloaded_bytes,
                            total_bytes,
                            snapshots,
                        )
                        .await
                    {
                        warn!("failed to persist periodic chunk progress for {}: {e}", download.id);
                    }
                }
            }
        }
    }

    // Drain any remaining chunk tasks after cancellation or error so all file handles flush and close.
    while let Some(res) = join_set.join_next().await {
        if let Ok(Err(err)) = res {
            if first_error.is_none() && !token.is_cancelled() && low_disk_pause_msg.is_none() {
                first_error = Some(err);
            }
        }
    }

    let final_snapshots: Vec<ChunkRecord> =
        live_chunks.iter().map(LiveChunkState::snapshot).collect();
    let final_downloaded = compute_downloaded_bytes(&live_chunks);
    let final_total = read_discovered_total(&discovered_total);

    if let Some(pause_msg) = low_disk_pause_msg {
        db.update_download_progress_and_chunks(
            download.id.clone(),
            final_downloaded,
            final_total,
            final_snapshots,
        )
        .await?;
        db.update_download_status(
            download.id.clone(),
            DownloadStatus::Paused,
            Some(final_downloaded),
            Some(final_total),
            Some(Some(pause_msg.clone())),
        )
        .await?;
        let _ = tx.send(ProgressEvent {
            download_id: download.id.clone(),
            downloaded_bytes: final_downloaded,
            total_bytes: final_total,
            speed_bps: 0,
            eta_secs: None,
            status: DownloadStatus::Paused,
            error: Some(pause_msg),
            url: None,
            checksum_status: None,
        });
        return Ok(false);
    }

    if token.is_cancelled() {
        let reason = cancel_reason.load(Ordering::Acquire);
        if reason != CANCEL_REMOVE {
            db.update_download_progress_and_chunks(
                download.id.clone(),
                final_downloaded,
                final_total,
                final_snapshots,
            )
            .await?;
            db.update_download_status(
                download.id.clone(),
                DownloadStatus::Paused,
                Some(final_downloaded),
                Some(final_total),
                None,
            )
            .await?;

            let _ = tx.send(ProgressEvent {
                download_id: download.id.clone(),
                downloaded_bytes: final_downloaded,
                total_bytes: final_total,
                speed_bps: 0,
                eta_secs: None,
                status: DownloadStatus::Paused,
                error: None,
                url: None,
                checksum_status: None,
            });
        }
        return Ok(false);
    }

    if let Some(err) = first_error {
        db.update_download_progress_and_chunks(
            download.id.clone(),
            final_downloaded,
            final_total,
            final_snapshots,
        )
        .await?;
        return Err(err);
    }

    let resolved_total = final_total.or(Some(final_downloaded));
    if target_path != final_path {
        promote_file_atomically(&target_path, &final_path).await?;
        let _ = tokio::fs::remove_dir(&work_dir).await;
    }
    db.update_download_progress_and_chunks(
        download.id.clone(),
        final_downloaded,
        resolved_total,
        final_snapshots,
    )
    .await?;
    db.update_download_status(
        download.id.clone(),
        DownloadStatus::Completed,
        Some(final_downloaded),
        Some(resolved_total),
        Some(None),
    )
    .await?;

    debug!(
        "completed download {} ({} bytes)",
        download.id, final_downloaded
    );

    let _ = tx.send(ProgressEvent {
        download_id: download.id.clone(),
        downloaded_bytes: final_downloaded,
        total_bytes: resolved_total,
        speed_bps: 0,
        eta_secs: Some(0),
        status: DownloadStatus::Completed,
        error: None,
        url: None,
        checksum_status: None,
    });

    Ok(true)
}

async fn maybe_trigger_extraction(
    completed_dl: Download,
    save_dir: PathBuf,
    db: Database,
    tx: broadcast::Sender<ProgressEvent>,
    extracting_groups: Arc<Mutex<HashSet<String>>>,
) -> bool {
    if !completed_dl.auto_extract {
        return false;
    }
    let Some(part_info) = extractor::classify_archive(&completed_dl.filename) else {
        return false;
    };

    let package_downloads = match db
        .list_downloads_in_package(completed_dl.package_id.clone())
        .await
    {
        Ok(list) => list,
        Err(err) => {
            warn!("failed listing package downloads for extraction: {err}");
            return false;
        }
    };

    let group_downloads: Vec<Download> = package_downloads
        .into_iter()
        .filter(|d| {
            extractor::classify_archive(&d.filename)
                .map(|p| p.group_key == part_info.group_key)
                .unwrap_or(false)
        })
        .collect();

    if group_downloads.is_empty() {
        return false;
    }

    // Wait until all volumes of the archive in this package have completed.
    if !group_downloads
        .iter()
        .all(|d| d.status == DownloadStatus::Completed)
    {
        return false;
    }

    // Only extract starting from the first/primary volume (.part1.rar, .001, .rar, .zip, .7z).
    let Some(primary) = group_downloads.iter().find(|d| {
        extractor::classify_archive(&d.filename)
            .map(|p| p.is_first_volume)
            .unwrap_or(false)
    }) else {
        return false;
    };
    if !primary.auto_extract {
        return false;
    }
    let primary = primary.clone();

    let lock_key = format!("{}:{}", completed_dl.package_id, part_info.group_key);
    {
        let mut guard = extracting_groups.lock().await;
        if !guard.insert(lock_key.clone()) {
            return false;
        }
    }

    let primary_path = save_dir.join(&primary.filename);
    let total_bytes = primary.total_bytes.unwrap_or(primary.downloaded_bytes);

    let _ = db
        .update_download_status(
            primary.id.clone(),
            DownloadStatus::Extracting,
            Some(total_bytes),
            Some(primary.total_bytes),
            Some(None),
        )
        .await;
    let _ = tx.send(ProgressEvent {
        download_id: primary.id.clone(),
        downloaded_bytes: total_bytes,
        total_bytes: primary.total_bytes,
        speed_bps: 0,
        eta_secs: Some(0),
        status: DownloadStatus::Extracting,
        error: None,
        url: None,
        checksum_status: None,
    });

    let mut explicit_passwords = db
        .list_package_passwords(primary.package_id.clone())
        .await
        .unwrap_or_default();
    let saved_passwords: Vec<String> = db
        .list_passwords()
        .await
        .map(|list| list.into_iter().map(|p| p.password).collect())
        .unwrap_or_default();
    for pw in saved_passwords {
        if !explicit_passwords.iter().any(|p| p == &pw) {
            explicit_passwords.push(pw);
        }
    }

    let mut sorted_group: Vec<(&Download, u32)> = group_downloads
        .iter()
        .filter_map(|d| extractor::classify_archive(&d.filename).map(|p| (d, p.part_number)))
        .collect();
    sorted_group.sort_by_key(|(_, part_num)| *part_num);
    let ordered_parts: Vec<PathBuf> = sorted_group
        .into_iter()
        .map(|(d, _)| save_dir.join(&d.filename))
        .collect();

    let extract_res = extractor::extract_archive_with_parts(
        &primary_path,
        &ordered_parts,
        &save_dir,
        part_info.kind,
        &explicit_passwords,
    )
    .await;

    let mut extracted_ok = false;
    match extract_res {
        Ok(matched_password) => {
            if let Some(pw) = matched_password {
                let _ = db.mark_password_used(pw, unix_timestamp_secs()).await;
            }
            let _ = db
                .update_download_status(
                    primary.id.clone(),
                    DownloadStatus::Extracted,
                    Some(total_bytes),
                    Some(primary.total_bytes),
                    Some(None),
                )
                .await;
            let _ = tx.send(ProgressEvent {
                download_id: primary.id,
                downloaded_bytes: total_bytes,
                total_bytes: primary.total_bytes,
                speed_bps: 0,
                eta_secs: Some(0),
                status: DownloadStatus::Extracted,
                error: None,
                url: None,
                checksum_status: None,
            });
            extracted_ok = true;
        }
        Err(err) => {
            let msg = err.to_string();
            warn!("extraction failed for {}: {msg}", primary_path.display());
            let _ = db
                .update_download_status(
                    primary.id.clone(),
                    DownloadStatus::ExtractFailed,
                    Some(total_bytes),
                    Some(primary.total_bytes),
                    Some(Some(msg.clone())),
                )
                .await;
            let _ = tx.send(ProgressEvent {
                download_id: primary.id,
                downloaded_bytes: total_bytes,
                total_bytes: primary.total_bytes,
                speed_bps: 0,
                eta_secs: None,
                status: DownloadStatus::ExtractFailed,
                error: Some(msg),
                url: None,
                checksum_status: None,
            });
        }
    }

    let mut guard = extracting_groups.lock().await;
    guard.remove(&lock_key);
    extracted_ok
}

async fn maybe_cleanup_verified_archives(package_id: &str, save_dir: &Path, db: &Database) {
    let stored = db.get_stored_settings().await.unwrap_or_default();
    if !(stored.delete_archives_after_extract || stored.delete_after_extract) {
        return;
    }

    let Ok(package_downloads) = db.list_downloads_in_package(package_id.to_string()).await else {
        return;
    };

    let checksum_dls: Vec<&Download> = package_downloads
        .iter()
        .filter(|d| !d.disabled && checksum::is_checksum_file(&d.filename))
        .collect();

    if !checksum_dls.is_empty() {
        let any_active = package_downloads.iter().any(|d| {
            !d.disabled
                && matches!(
                    d.status,
                    DownloadStatus::Queued
                        | DownloadStatus::Downloading
                        | DownloadStatus::Extracting
                )
        });
        if any_active {
            return;
        }

        let all_checksums_passed = checksum_dls.iter().all(|d| {
            matches!(
                d.status,
                DownloadStatus::Completed | DownloadStatus::Extracted
            ) && d
                .checksum_status
                .as_deref()
                .is_some_and(|s| s.starts_with("passed"))
        });
        if !all_checksums_passed {
            warn!(
                "keeping extracted archive parts for package {} because checksum verification failed or is incomplete",
                package_id
            );
            return;
        }
    }

    let mut by_group: HashMap<String, Vec<&Download>> = HashMap::new();
    for dl in &package_downloads {
        if let Some(info) = extractor::classify_archive(&dl.filename) {
            by_group.entry(info.group_key).or_default().push(dl);
        }
    }

    for (_group_key, parts) in by_group {
        let primary_extracted = parts.iter().any(|d| {
            d.auto_extract
                && d.status == DownloadStatus::Extracted
                && extractor::classify_archive(&d.filename)
                    .map(|p| p.is_first_volume)
                    .unwrap_or(false)
        });
        let all_parts_done = parts.iter().all(|d| {
            matches!(
                d.status,
                DownloadStatus::Completed | DownloadStatus::Extracted
            )
        });
        if primary_extracted && all_parts_done {
            for part in parts {
                let part_path = save_dir.join(&part.filename);
                if let Err(err) = tokio::fs::remove_file(&part_path).await {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        warn!(
                            "failed removing extracted archive part {}: {err}",
                            part_path.display()
                        );
                    }
                }
            }
        }
    }
}

async fn maybe_verify_package_checksums(
    package_id: &str,
    save_dir: &Path,
    db: &Database,
    tx: &broadcast::Sender<ProgressEvent>,
) -> Option<checksum::PackageChecksumOutcome> {
    let package_downloads = db
        .list_downloads_in_package(package_id.to_string())
        .await
        .ok()?;
    let unverified_checksum_present = package_downloads.iter().any(|d| {
        !d.disabled
            && checksum::is_checksum_file(&d.filename)
            && matches!(
                d.status,
                DownloadStatus::Completed | DownloadStatus::Extracted
            )
            && d.checksum_status.is_none()
    });
    if !unverified_checksum_present {
        return None;
    }

    let any_active_transfer = package_downloads.iter().any(|d| {
        !d.disabled
            && matches!(
                d.status,
                DownloadStatus::Queued | DownloadStatus::Downloading | DownloadStatus::Extracting
            )
    });
    if any_active_transfer {
        return None;
    }

    let outcome = checksum::verify_package_checksums(save_dir, &package_downloads).await;
    if !outcome.has_checksum_files {
        return Some(outcome);
    }

    for (dl_id, status_text) in &outcome.per_download_status {
        let err_update = outcome
            .per_download_error
            .get(dl_id)
            .map(|e| Some(e.clone()));
        let _ = db
            .update_download_checksum_status(
                dl_id.clone(),
                Some(status_text.clone()),
                err_update.clone(),
            )
            .await;
        if let Some(dl) = package_downloads.iter().find(|d| &d.id == dl_id) {
            let _ = tx.send(ProgressEvent {
                download_id: dl.id.clone(),
                downloaded_bytes: dl.downloaded_bytes,
                total_bytes: dl.total_bytes,
                speed_bps: 0,
                eta_secs: Some(0),
                status: dl.status,
                error: err_update.unwrap_or_else(|| dl.error.clone()),
                url: None,
                checksum_status: Some(status_text.clone()),
            });
        }
    }

    Some(outcome)
}

async fn maybe_fire_package_hooks(
    package_id: &str,
    db: &Database,
    client: &reqwest::Client,
    shell_timeout: Duration,
    hook_coordinator: &Arc<HookCoordinator>,
    extracted_just_succeeded: bool,
) {
    let (fire_pkg_complete, fire_extract_complete, pkg_snapshot) = {
        let _guard = hook_coordinator.lock.lock().await;
        let Ok(Some(pkg)) = db.get_package_with_downloads(package_id.to_string()).await else {
            return;
        };

        let active_dls: Vec<&Download> = pkg.downloads.iter().filter(|d| !d.disabled).collect();
        if active_dls.is_empty() {
            return;
        }

        let all_done = active_dls.iter().all(|d| {
            matches!(
                d.status,
                DownloadStatus::Completed | DownloadStatus::Extracted
            )
        });
        if !all_done {
            return;
        }

        let mut fired_set = hook_coordinator.fired.lock().await;
        let fire_pkg = fired_set.insert((package_id.to_string(), "on_package_complete"));

        let extract_primaries: Vec<&&Download> = active_dls
            .iter()
            .filter(|d| {
                d.auto_extract
                    && extractor::classify_archive(&d.filename)
                        .map(|p| p.is_first_volume)
                        .unwrap_or(false)
            })
            .collect();

        let all_extracts_done = !extract_primaries.is_empty()
            && extract_primaries
                .iter()
                .all(|d| d.status == DownloadStatus::Extracted);

        let fire_ext = (extracted_just_succeeded || all_extracts_done)
            && all_extracts_done
            && fired_set.insert((package_id.to_string(), "on_extract_complete"));

        (fire_pkg, fire_ext, pkg)
    };

    if !fire_pkg_complete && !fire_extract_complete {
        return;
    }

    let loaded_hooks = match db.list_hooks().await {
        Ok(h) => h,
        Err(err) => {
            warn!(
                "failed loading post-processing hooks for package {}: {err}",
                pkg_snapshot.package.id
            );
            return;
        }
    };

    if loaded_hooks.is_empty() {
        return;
    }

    let files: Vec<String> = pkg_snapshot
        .downloads
        .iter()
        .filter(|d| !d.disabled)
        .map(|d| d.filename.clone())
        .collect();

    if fire_pkg_complete {
        let payload = HookPayload {
            event: HookEvent::OnPackageComplete,
            package_id: pkg_snapshot.package.id.clone(),
            package_name: pkg_snapshot.package.name.clone(),
            save_dir: pkg_snapshot.package.save_dir.clone(),
            files: files.clone(),
        };
        let c = client.clone();
        let h = loaded_hooks.clone();
        tokio::spawn(async move {
            hooks::fire_matching_hooks(&c, &h, &payload, shell_timeout).await;
        });
    }

    if fire_extract_complete {
        let payload = HookPayload {
            event: HookEvent::OnExtractComplete,
            package_id: pkg_snapshot.package.id.clone(),
            package_name: pkg_snapshot.package.name.clone(),
            save_dir: pkg_snapshot.package.save_dir.clone(),
            files,
        };
        let c = client.clone();
        let h = loaded_hooks;
        tokio::spawn(async move {
            hooks::fire_matching_hooks(&c, &h, &payload, shell_timeout).await;
        });
    }
}

async fn prepare_chunks(
    download: &Download,
    target_path: &Path,
    configured_chunks: usize,
    db: &Database,
) -> CoreResult<(Vec<ChunkRecord>, u64)> {
    let existing = db.get_chunks(download.id.clone()).await?;
    let file_exists = tokio::fs::try_exists(target_path).await.unwrap_or(false);

    if !existing.is_empty() && file_exists {
        let can_resume =
            download.supports_range || existing.iter().all(|c| c.current_byte == c.start_byte);

        if can_resume {
            if let Some(total) = download.total_bytes {
                let file = OpenOptions::new()
                    .write(true)
                    .read(true)
                    .open(target_path)
                    .await?;
                let meta = file.metadata().await?;
                if meta.len() < total {
                    file.set_len(total).await?;
                }
            }
            let downloaded = existing
                .iter()
                .map(|c| c.current_byte.saturating_sub(c.start_byte))
                .sum();
            return Ok((existing, downloaded));
        }
    }

    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(target_path)
        .await?;

    if let Some(total) = download.total_bytes {
        file.set_len(total).await?;
        file.sync_all().await?;
    }

    let chunks = build_initial_chunks(download, configured_chunks);
    db.replace_chunks(download.id.clone(), chunks.clone())
        .await?;
    Ok((chunks, 0))
}

fn build_initial_chunks(download: &Download, configured_chunks: usize) -> Vec<ChunkRecord> {
    let desired = configured_chunks.max(1);

    if let Some(total) = download.total_bytes {
        if total == 0 {
            return Vec::new();
        }

        let count = if download.supports_range && total >= MIN_CHUNKED_SIZE && desired > 1 {
            desired.min(total as usize)
        } else {
            1
        };

        let base = total / count as u64;
        let rem = total % count as u64;
        let mut offset = 0u64;
        let mut chunks = Vec::with_capacity(count);

        for i in 0..count {
            let size = base + if (i as u64) < rem { 1 } else { 0 };
            let start = offset;
            let end = offset + size - 1;
            offset += size;
            chunks.push(ChunkRecord {
                id: Uuid::new_v4().to_string(),
                download_id: download.id.clone(),
                chunk_index: i as u32,
                start_byte: start,
                end_byte: Some(end),
                current_byte: start,
                done: false,
            });
        }
        return chunks;
    }

    vec![ChunkRecord {
        id: Uuid::new_v4().to_string(),
        download_id: download.id.clone(),
        chunk_index: 0,
        start_byte: 0,
        end_byte: None,
        current_byte: 0,
        done: false,
    }]
}

#[allow(clippy::too_many_arguments)]
async fn download_chunk(
    http_client: HttpClient,
    url: String,
    custom_headers: Option<HashMap<String, String>>,
    target_path: PathBuf,
    record: ChunkRecord,
    num_chunks: usize,
    supports_range: bool,
    current_byte: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
    discovered_total: Arc<AtomicI64>,
    bandwidth_limiter: Arc<BandwidthLimiter>,
    token: CancellationToken,
) -> CoreResult<()> {
    let mut pos = current_byte.load(Ordering::Acquire);
    if let Some(end) = record.end_byte {
        if pos > end {
            done.store(true, Ordering::Release);
            return Ok(());
        }
    }

    let parsed_url = Url::parse(&url)?;
    if num_chunks > 1
        && record.chunk_index > 0
        && discovered_total.load(Ordering::Acquire) >= CHUNK_STAGGER_MIN_BYTES
    {
        let stagger_ms = (record.chunk_index as u64 * CHUNK_STAGGER_STEP_MS).min(2_000);
        tokio::select! {
            _ = token.cancelled() => return Ok(()),
            _ = tokio::time::sleep(Duration::from_millis(stagger_ms)) => {}
        }
    }

    let mut attempt = 0u32;
    let resp = loop {
        let mut req = http_client
            .get(parsed_url.clone())
            .custom_headers(custom_headers.as_ref(), true);
        if supports_range {
            if let Some(end) = record.end_byte {
                req = req.header("Range", format!("bytes={pos}-{end}"));
            } else if pos > 0 {
                req = req.header("Range", format!("bytes={pos}-"));
            }
        }

        let resp = tokio::select! {
            _ = token.cancelled() => return Ok(()),
            res = req.send() => res?,
        };

        let status = resp.status();
        if (status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE)
            && attempt < MAX_RATE_LIMIT_RETRIES
        {
            let delay = rate_limit_backoff_delay(resp.headers(), attempt, record.chunk_index);
            debug!(
                "chunk {} received HTTP {status}, backing off {:?} (retry {}/{})",
                record.chunk_index,
                delay,
                attempt + 1,
                MAX_RATE_LIMIT_RETRIES
            );
            drop(resp);
            attempt += 1;
            tokio::select! {
                _ = token.cancelled() => return Ok(()),
                _ = tokio::time::sleep(delay) => {}
            }
            continue;
        }

        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(CoreError::UrlExpired(format!(
                "HTTP {status} for chunk {}",
                record.chunk_index
            )));
        }

        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "HTTP {status} for chunk {}",
                record.chunk_index
            )));
        }

        break resp;
    };

    let range_sent = supports_range && (record.end_byte.is_some() || pos > 0);
    let status = resp.status();

    let mut file = OpenOptions::new().write(true).open(&target_path).await?;

    if range_sent && status == StatusCode::OK {
        if num_chunks > 1 {
            return Err(CoreError::RangeIgnored);
        }
        // Single-chunk fallback if server returned 200 OK instead of 206 Partial Content.
        pos = 0;
        current_byte.store(0, Ordering::Release);
    }

    if status == StatusCode::OK && discovered_total.load(Ordering::Acquire) < 0 {
        if let Some(len) = resp.content_length() {
            discovered_total.store(len as i64, Ordering::Release);
            file.set_len(len).await?;
        }
    }

    file.seek(SeekFrom::Start(pos)).await?;

    let mut stream = resp.bytes_stream();
    let mut reached_eof = false;

    loop {
        tokio::select! {
            _ = token.cancelled() => {
                break;
            }
            item = stream.next() => {
                match item {
                    Some(Ok(bytes)) => {
                        let slice: &[u8] = if let Some(end) = record.end_byte {
                            let remaining = (end + 1).saturating_sub(pos);
                            if remaining == 0 {
                                reached_eof = true;
                                break;
                            }
                            let take = bytes.len().min(remaining as usize);
                            &bytes[..take]
                        } else {
                            &bytes
                        };

                        if !slice.is_empty() {
                            if bandwidth_limiter.limit_bps() > 0 {
                                for piece in slice.chunks(CHUNK_THROTTLE_SLICE_BYTES) {
                                    if !bandwidth_limiter.consume(piece.len(), &token).await {
                                        break;
                                    }
                                    file.write_all(piece).await?;
                                    pos += piece.len() as u64;
                                    current_byte.store(pos, Ordering::Release);
                                }
                            } else {
                                file.write_all(slice).await?;
                                pos += slice.len() as u64;
                                current_byte.store(pos, Ordering::Release);
                            }
                        }

                        if let Some(end) = record.end_byte {
                            if pos > end {
                                reached_eof = true;
                                break;
                            }
                        }
                    }
                    Some(Err(err)) => {
                        let _ = file.flush().await;
                        let _ = file.sync_data().await;
                        return Err(err);
                    }
                    None => {
                        reached_eof = true;
                        break;
                    }
                }
            }
        }
    }

    file.flush().await?;
    file.sync_data().await?;

    let is_complete = match record.end_byte {
        Some(end) => pos > end,
        None => reached_eof && !token.is_cancelled(),
    };

    if is_complete {
        done.store(true, Ordering::Release);
    } else if !token.is_cancelled() {
        if let Some(end) = record.end_byte {
            if pos <= end {
                return Err(CoreError::Protocol(format!(
                    "chunk {} ended prematurely at byte {} of {}",
                    record.chunk_index, pos, end
                )));
            }
        }
    }

    Ok(())
}

fn rate_limit_backoff_delay(
    headers: &reqwest::header::HeaderMap,
    attempt: u32,
    chunk_index: u32,
) -> Duration {
    if let Some(secs) = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if secs == 0 {
            return Duration::from_millis(50);
        }
        return Duration::from_secs(secs.min(30));
    }

    let exp_ms = (500u64 << attempt.min(4)).min(8_000);
    let jitter_ms = (u64::from(chunk_index) % 8) * 150;
    Duration::from_millis(exp_ms + jitter_ms)
}

fn compute_downloaded_bytes(chunks: &[LiveChunkState]) -> u64 {
    chunks
        .iter()
        .map(|c| {
            let cur = c.current_byte.load(Ordering::Acquire);
            cur.saturating_sub(c.record.start_byte)
        })
        .sum()
}

fn read_discovered_total(total_atomic: &AtomicI64) -> Option<u64> {
    let val = total_atomic.load(Ordering::Acquire);
    if val < 0 {
        None
    } else {
        Some(val as u64)
    }
}

fn compute_speed(samples: &VecDeque<(Instant, u64)>) -> u64 {
    if samples.len() < 2 {
        return 0;
    }
    let (oldest_t, oldest_b) = samples.front().expect("len >= 2");
    let (newest_t, newest_b) = samples.back().expect("len >= 2");
    let elapsed = newest_t.duration_since(*oldest_t).as_secs_f64();
    if elapsed <= 0.001 {
        return 0;
    }
    let delta = newest_b.saturating_sub(*oldest_b) as f64;
    (delta / elapsed).round() as u64
}

fn compute_eta(downloaded: u64, total: Option<u64>, speed_bps: u64) -> Option<u64> {
    let total = total?;
    if downloaded >= total {
        return Some(0);
    }
    if speed_bps == 0 {
        return None;
    }
    Some((total - downloaded).div_ceil(speed_bps))
}

fn unix_timestamp_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

async fn promote_file_atomically(src: &Path, dst: &Path) -> CoreResult<()> {
    if src == dst {
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if tokio::fs::try_exists(dst).await.unwrap_or(false) {
        let _ = tokio::fs::remove_file(dst).await;
    }
    match tokio::fs::rename(src, dst).await {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            debug!(
                "cross-volume rename fallback for {} -> {}: {}",
                src.display(),
                dst.display(),
                rename_err
            );
            let tmp_name = format!(
                ".winchr_tmp_{}_{}",
                Uuid::new_v4(),
                dst.file_name().and_then(|s| s.to_str()).unwrap_or("file")
            );
            let tmp_dst = dst
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(tmp_name);
            tokio::fs::copy(src, &tmp_dst).await?;
            let f = OpenOptions::new().read(true).open(&tmp_dst).await?;
            let _ = f.sync_all().await;
            drop(f);
            tokio::fs::rename(&tmp_dst, dst).await?;
            let _ = tokio::fs::remove_file(src).await;
            Ok(())
        }
    }
}

fn account_to_view(record: &DebridAccountRecord) -> DebridAccountView {
    DebridAccountView {
        id: record.id.clone(),
        provider: record.provider.clone(),
        provider_label: debrid_display_name(&record.provider).to_string(),
        hint: mask_secret_hint(&record.api_key),
        enabled: record.enabled,
        priority: record.priority,
        created_at: record.created_at,
    }
}

fn build_debrid_providers(
    http_client: &HttpClient,
    settings: &StoredSettings,
    accounts: &[DebridAccountRecord],
) -> Vec<Arc<dyn DebridProvider>> {
    let mut keys: HashMap<&'static str, String> = HashMap::new();
    for (provider, maybe_key) in [
        ("real_debrid", settings.real_debrid_key.as_deref()),
        ("torbox", settings.torbox_key.as_deref()),
        ("alldebrid", settings.alldebrid_key.as_deref()),
        ("premiumize", settings.premiumize_key.as_deref()),
        ("offcloud", settings.offcloud_key.as_deref()),
        ("debrid_link", settings.debrid_link_key.as_deref()),
    ] {
        if let Some(k) = maybe_key.map(str::trim).filter(|s| !s.is_empty()) {
            keys.insert(provider, k.to_string());
        }
    }

    for acc in accounts {
        if let Some(canonical) = crate::debrid::normalize_debrid_id(&acc.provider) {
            if !acc.enabled {
                keys.remove(canonical);
            } else if !acc.api_key.trim().is_empty() {
                keys.insert(canonical, acc.api_key.trim().to_string());
            }
        }
    }

    let mut ordered_ids = parse_debrid_priority(&settings.debrid_priority);
    for &canonical in ALL_DEBRID_PROVIDERS {
        if !ordered_ids.contains(&canonical) {
            ordered_ids.push(canonical);
        }
    }

    let mut providers: Vec<Arc<dyn DebridProvider>> = Vec::new();
    for provider_id in ordered_ids {
        let Some(key) = keys.get(provider_id) else {
            continue;
        };
        match provider_id {
            "real_debrid" => {
                providers.push(Arc::new(RealDebridProvider::new_with_http(
                    http_client.clone(),
                    key,
                )));
            }
            "torbox" => {
                providers.push(Arc::new(TorBoxProvider::new_with_http(
                    http_client.clone(),
                    key,
                )));
            }
            "alldebrid" => {
                providers.push(Arc::new(AllDebridProvider::new_with_http(
                    http_client.clone(),
                    key,
                )));
            }
            "premiumize" => {
                providers.push(Arc::new(PremiumizeProvider::new(http_client.clone(), key)));
            }
            "offcloud" => {
                providers.push(Arc::new(OffcloudProvider::new(http_client.clone(), key)));
            }
            "debrid_link" => {
                providers.push(Arc::new(DebridLinkProvider::new(http_client.clone(), key)));
            }
            _ => {}
        }
    }
    providers
}

enum CloudTorrentInput<'a> {
    Magnet(&'a str),
    TorrentBytes { bytes: &'a [u8], filename: &'a str },
}

fn resolved_torrent_files_to_probed(files: Vec<ResolvedTorrentFile>) -> Vec<ProbedUrl> {
    files
        .into_iter()
        .map(|f| {
            let fallback_name = Url::parse(&f.url)
                .ok()
                .and_then(|u| {
                    u.path_segments()
                        .and_then(|mut segs| segs.next_back())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "download.bin".to_string());
            let filename = f
                .filename
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(fallback_name);
            ProbedUrl {
                url: f.url,
                source_url: None,
                filename,
                total_bytes: f.size,
                supports_range: true,
                online: true,
                error: None,
                debrid_failed: false,
                headers: None,
                is_media: false,
                media_formats: Vec::new(),
                selected_format: None,
                mirrors: Vec::new(),
            }
        })
        .collect()
}

fn noop_dedup_package(
    package_name: Option<String>,
    save_dir: Option<String>,
    default_dir: &Path,
) -> PackageWithDownloads {
    let pkg_name = package_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Already in LinkGrabber")
        .to_string();
    let resolved_save_dir = save_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_dir.to_path_buf());
    PackageWithDownloads {
        package: Package {
            id: Uuid::new_v4().to_string(),
            name: pkg_name,
            save_dir: resolved_save_dir.to_string_lossy().into_owned(),
            created_at: unix_timestamp_secs(),
            explicit_passwords: Vec::new(),
        },
        downloads: Vec::new(),
    }
}

fn mask_secret_hint(secret: &str) -> String {
    let tail: Vec<char> = secret.chars().rev().take(4).collect();
    if tail.len() < 4 {
        "****".to_string()
    } else {
        let suffix: String = tail.into_iter().rev().collect();
        format!("****{suffix}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, HeaderMap, Method};
    use axum::response::Response;
    use axum::routing::any;
    use axum::Router;
    use tokio::net::TcpListener;

    struct TempCoreDir(PathBuf);

    impl TempCoreDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("winchr_dl_{prefix}_{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempCoreDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn resolves_config_dir_for_db_paths() {
        let nested = Path::new("var/lib/winchr/winchr.db");
        assert_eq!(
            CoreConfig::config_dir_for_db(nested),
            Some(PathBuf::from("var/lib/winchr"))
        );
        assert_eq!(
            CoreConfig::config_dir_for_db(Path::new("winchr.db")),
            Some(PathBuf::from("."))
        );
        assert_eq!(CoreConfig::config_dir_for_db(Path::new(":memory:")), None);
    }

    #[tokio::test]
    async fn automatic_mirror_failover_switches_to_backup_on_404() {
        let payload: Vec<u8> = (0..12_288).map(|i| ((i * 13 + 7) % 251) as u8).collect();
        let payload_arc = Arc::new(payload.clone());
        let fail_primary = Arc::new(AtomicBool::new(false));
        let fail_clone = Arc::clone(&fail_primary);
        let p1 = Arc::clone(&payload_arc);

        let primary_app = Router::new().route(
            "/Game.Part01.rar",
            any(move |method: Method| {
                let fail = Arc::clone(&fail_clone);
                let p = Arc::clone(&p1);
                async move {
                    if fail.load(Ordering::Acquire) {
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::empty())
                            .unwrap();
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, p.len().to_string())
                        .header(header::ACCEPT_RANGES, "bytes")
                        .body(if method == Method::HEAD {
                            Body::empty()
                        } else {
                            Body::from(p.as_ref().clone())
                        })
                        .unwrap()
                }
            }),
        );

        let p2 = Arc::clone(&payload_arc);
        let secondary_app = Router::new().route(
            "/Game_Part01.rar",
            any(move |method: Method, headers: HeaderMap| {
                let p = Arc::clone(&p2);
                async move {
                    let total = p.len() as u64;
                    if method == Method::HEAD {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, total.to_string())
                            .header(header::ACCEPT_RANGES, "bytes")
                            .body(Body::empty())
                            .unwrap();
                    }
                    if let Some(range_hdr) =
                        headers.get(header::RANGE).and_then(|v| v.to_str().ok())
                    {
                        if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                            let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", ""));
                            let start: u64 = s_str.parse().unwrap_or(0);
                            let end: u64 = e_str.parse::<u64>().unwrap_or(total - 1).min(total - 1);
                            let slice = p[start as usize..=end as usize].to_vec();
                            return Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(
                                    header::CONTENT_RANGE,
                                    format!("bytes {start}-{end}/{total}"),
                                )
                                .header(header::CONTENT_LENGTH, slice.len().to_string())
                                .header(header::ACCEPT_RANGES, "bytes")
                                .body(Body::from(slice))
                                .unwrap();
                        }
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, total.to_string())
                        .body(Body::from(p.as_ref().clone()))
                        .unwrap()
                }
            }),
        );

        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = l1.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(l1, primary_app).await.unwrap();
        });

        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = l2.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(l2, secondary_app).await.unwrap();
        });

        let tmp = TempCoreDir::new("mirror_failover");
        let save_dir = tmp.0.join("downloads");
        let engine = CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: save_dir.clone(),
            default_chunks: 4,
            ..CoreConfig::default()
        })
        .unwrap();

        let pkg = engine
            .grab_urls(
                vec![
                    format!("http://{addr1}/Game.Part01.rar"),
                    format!("http://{addr2}/Game_Part01.rar"),
                ],
                None,
                None,
                false,
            )
            .await
            .unwrap();
        assert_eq!(pkg.downloads.len(), 1);
        assert_eq!(pkg.downloads[0].mirrors.len(), 2);
        let dl_id = pkg.downloads[0].id.clone();

        // Primary goes 404 right when download starts; downloader must rotate to secondary mirror.
        fail_primary.store(true, Ordering::Release);
        let mut rx = engine.subscribe();
        engine.start_download(&dl_id).await.unwrap();

        let deadline = tokio::time::sleep(Duration::from_secs(10));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => panic!("timed out waiting for mirror failover download"),
                ev = rx.recv() => {
                    if let Ok(ev) = ev {
                        if ev.download_id == dl_id && ev.status == DownloadStatus::Completed {
                            break;
                        } else if ev.download_id == dl_id && ev.status == DownloadStatus::Failed {
                            panic!("download failed instead of rotating mirror: {:?}", ev.error);
                        }
                    }
                }
            }
        }

        let pkgs = engine.list_packages().await.unwrap();
        let finished = &pkgs[0].downloads[0];
        assert_eq!(finished.status, DownloadStatus::Completed);
        assert_eq!(finished.url, format!("http://{addr2}/Game_Part01.rar"));
        assert!(!finished.mirrors[0].active);
        assert!(finished.mirrors[1].active);
        assert_eq!(
            std::fs::read(save_dir.join(&finished.filename)).unwrap(),
            payload
        );
    }

    #[tokio::test]
    async fn magnet_fails_without_debrid_and_resolves_with_failover_and_ws_events() {
        use axum::extract::Path as AxumPath;
        use axum::routing::{get as ax_get, post as ax_post};
        use axum::Form;

        let tmp = TempCoreDir(
            std::env::temp_dir().join(format!("winchr-magnet-test-{}", Uuid::new_v4())),
        );
        std::fs::create_dir_all(&tmp.0).unwrap();

        let engine = CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: tmp.0.join("downloads"),
            ..CoreConfig::default()
        })
        .unwrap();

        // 1. Clean error when no Debrid provider supports cloud torrents
        let err = engine
            .grab_urls(
                vec!["magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".to_string()],
                None,
                None,
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::InvalidState(_)));

        // 2. Priority failover: dead mock fails -> working Real-Debrid mock polls Queued -> Downloading -> Ready
        let poll_count = Arc::new(AtomicU64::new(0));
        let poll_ref = Arc::clone(&poll_count);
        let working_app = Router::new()
            .route(
                "/torrents/addMagnet",
                ax_post(|| async { axum::Json(serde_json::json!({ "id": "JOB99" })) }),
            )
            .route(
                "/torrents/selectFiles/{id}",
                ax_post(|AxumPath(_): AxumPath<String>| async { StatusCode::NO_CONTENT }),
            )
            .route(
                "/torrents/info/{id}",
                ax_get(move || {
                    let count = poll_ref.fetch_add(1, Ordering::Relaxed);
                    async move {
                        if count == 0 {
                            axum::Json(serde_json::json!({ "status": "queued" }))
                        } else if count == 1 {
                            axum::Json(serde_json::json!({
                                "status": "downloading",
                                "progress": 60.0
                            }))
                        } else {
                            axum::Json(serde_json::json!({
                                "status": "downloaded",
                                "progress": 100.0,
                                "links": [
                                    "https://real-debrid.com/d/F1",
                                    "https://real-debrid.com/d/F2"
                                ]
                            }))
                        }
                    }
                }),
            )
            .route(
                "/unrestrict/link",
                ax_post(|Form(params): Form<Vec<(String, String)>>| async move {
                    let link = params
                        .into_iter()
                        .find(|(k, _)| k == "link")
                        .map(|(_, v)| v)
                        .unwrap_or_default();
                    let name = if link.ends_with("F1") {
                        "alpha.rar"
                    } else {
                        "alpha.r00"
                    };
                    axum::Json(serde_json::json!({
                        "download": format!("https://cdn.rd.example/{name}"),
                        "filename": name,
                        "filesize": 1024
                    }))
                }),
            );

        let working_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let working_addr = working_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(working_listener, working_app).await.unwrap();
        });

        let fail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fail_addr = fail_listener.local_addr().unwrap();
        drop(fail_listener);

        let failing_provider = Arc::new(RealDebridProvider::with_base_url(
            reqwest::Client::new(),
            "dead",
            format!("http://{fail_addr}"),
        ));
        let working_provider = Arc::new(RealDebridProvider::with_base_url(
            reqwest::Client::new(),
            "rd_ok",
            format!("http://{working_addr}"),
        ));
        engine.set_test_debrid_providers(vec![failing_provider, working_provider]);

        let mut rx = engine.subscribe();
        let pkg = engine
            .grab_urls(
                vec![
                    "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=AlphaPack"
                        .to_string(),
                ],
                None,
                None,
                false,
            )
            .await
            .unwrap();

        assert_eq!(pkg.package.name, "AlphaPack");
        assert_eq!(pkg.downloads.len(), 2);
        assert_eq!(pkg.downloads[0].status, DownloadStatus::Grabbed);
        assert_eq!(pkg.downloads[0].filename, "alpha.rar");
        assert_eq!(pkg.downloads[1].filename, "alpha.r00");

        let mut saw_cloud_dl = false;
        while let Ok(ev) = rx.try_recv() {
            if ev.download_id.starts_with("cloud:") && ev.status == DownloadStatus::Downloading {
                saw_cloud_dl = true;
            }
        }
        assert!(
            saw_cloud_dl,
            "expected cloud torrent ProgressEvent during polling"
        );
    }

    #[tokio::test]
    async fn expired_url_refresh_resumes_chunks_without_resetting_progress() {
        use axum::routing::get as ax_get;

        let payload: Vec<u8> = (0u8..=255).cycle().take(2048).collect();
        let payload_v1 = payload.clone();
        let payload_v2 = payload.clone();
        let resolver_hits = Arc::new(AtomicU64::new(0));
        let resolver_hits_ref = Arc::clone(&resolver_hits);
        let (chunk0_tx, chunk0_rx) = tokio::sync::watch::channel(false);
        let v2_ranges = Arc::new(StdMutex::new(Vec::<String>::new()));
        let v2_ranges_ref = Arc::clone(&v2_ranges);

        let app = Router::new()
            .route(
                "/resolve",
                ax_get(move || {
                    let count = resolver_hits_ref.fetch_add(1, Ordering::Relaxed);
                    async move {
                        if count == 0 {
                            axum::Json(serde_json::json!({ "next": "/cdn_v1" }))
                        } else {
                            axum::Json(serde_json::json!({ "next": "/cdn_v2" }))
                        }
                    }
                }),
            )
            .route(
                "/cdn_v1",
                any(move |method: Method, headers: HeaderMap| {
                    let data = payload_v1.clone();
                    let chunk0_tx = chunk0_tx.clone();
                    let mut chunk0_rx = chunk0_rx.clone();
                    async move {
                        if method == Method::HEAD {
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_LENGTH, data.len())
                                .header(header::ACCEPT_RANGES, "bytes")
                                .body(Body::empty())
                                .unwrap();
                        }
                        if let Some(r) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                            if !r.starts_with("bytes=0-") {
                                let _ = chunk0_rx.wait_for(|&done| done).await;
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                return Response::builder()
                                    .status(StatusCode::FORBIDDEN)
                                    .body(Body::from("url expired"))
                                    .unwrap();
                            }
                            let spec = r.trim_start_matches("bytes=");
                            let (s_str, e_str) = spec.split_once('-').unwrap();
                            let start: usize = s_str.parse().unwrap();
                            let end: usize = e_str.parse().unwrap();
                            let _ = chunk0_tx.send(true);
                            return Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(header::ACCEPT_RANGES, "bytes")
                                .header(
                                    header::CONTENT_RANGE,
                                    format!("bytes {start}-{end}/{}", data.len()),
                                )
                                .header(header::CONTENT_LENGTH, end - start + 1)
                                .body(Body::from(data[start..=end].to_vec()))
                                .unwrap();
                        }
                        Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .body(Body::empty())
                            .unwrap()
                    }
                }),
            )
            .route(
                "/cdn_v2",
                any(move |method: Method, headers: HeaderMap| {
                    let data = payload_v2.clone();
                    let log = Arc::clone(&v2_ranges_ref);
                    async move {
                        if method == Method::HEAD {
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_LENGTH, data.len())
                                .header(header::ACCEPT_RANGES, "bytes")
                                .body(Body::empty())
                                .unwrap();
                        }
                        if let Some(r) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                            log.lock().unwrap().push(r.to_string());
                            let spec = r.trim_start_matches("bytes=");
                            let (s_str, e_str) = spec.split_once('-').unwrap();
                            let start: usize = s_str.parse().unwrap();
                            let end: usize = e_str.parse().unwrap();
                            return Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(header::ACCEPT_RANGES, "bytes")
                                .header(
                                    header::CONTENT_RANGE,
                                    format!("bytes {start}-{end}/{}", data.len()),
                                )
                                .header(header::CONTENT_LENGTH, end - start + 1)
                                .body(Body::from(data[start..=end].to_vec()))
                                .unwrap();
                        }
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, data.len())
                            .body(Body::from(data))
                            .unwrap()
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let tmp =
            TempCoreDir(std::env::temp_dir().join(format!("winchr-refresh-{}", Uuid::new_v4())));
        let plugins_dir = tmp.0.join("plugins");
        let save_dir = tmp.0.join("downloads");
        std::fs::create_dir_all(&plugins_dir).unwrap();
        std::fs::write(
            plugins_dir.join("expiry.lua"),
            format!(
                r#"
return {{
    name = "ExpiryMock",
    domains = {{ "{}" }},
    resolve = function(url)
        local r = winchr.http_get("http://{addr}/resolve")
        local parsed = winchr.json_decode(r.body)
        return {{
            url = "http://{addr}" .. parsed.next,
            filename = "refreshed.bin"
        }}
    end
}}
"#,
                addr.ip()
            ),
        )
        .unwrap();

        let engine = CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: save_dir.clone(),
            plugins_dir,
            default_chunks: 2,
            ..CoreConfig::default()
        })
        .unwrap();

        let pkg = engine
            .grab_urls(vec![format!("http://{addr}/landing")], None, None, false)
            .await
            .unwrap();
        assert_eq!(
            pkg.downloads[0].source_url,
            Some(format!("http://{addr}/landing"))
        );
        let dl_id = pkg.downloads[0].id.clone();

        let mut rx = engine.subscribe();
        engine.start_download(&dl_id).await.unwrap();

        let deadline = tokio::time::sleep(Duration::from_secs(10));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => panic!("timed out waiting for refreshed download"),
                ev = rx.recv() => {
                    if let Ok(ev) = ev {
                        if ev.download_id == dl_id && ev.status == DownloadStatus::Completed {
                            break;
                        } else if ev.download_id == dl_id && ev.status == DownloadStatus::Failed {
                            panic!("download failed instead of refreshing expired URL: {:?}", ev.error);
                        }
                    }
                }
            }
        }

        let pkgs = engine.list_packages().await.unwrap();
        assert_eq!(pkgs[0].downloads[0].url, format!("http://{addr}/cdn_v2"));
        assert_eq!(
            std::fs::read(save_dir.join("refreshed.bin")).unwrap(),
            payload
        );
        let ranges = v2_ranges.lock().unwrap();
        assert!(
            ranges.iter().all(|r| !r.starts_with("bytes=0-")),
            "chunk 0 (0-1023) should NOT be re-downloaded after URL refresh: {ranges:?}"
        );
    }

    #[tokio::test]
    async fn speed_cap_token_bucket_and_disk_space_guard_work() {
        let limiter = Arc::new(BandwidthLimiter::new(32)); // 32 KiB/s
        let token = CancellationToken::new();

        // Drain initial 1s burst (32 KiB)
        assert!(limiter.consume(32 * 1024, &token).await);

        let started = Instant::now();
        assert!(limiter.consume(8 * 1024, &token).await);
        assert!(
            started.elapsed() >= Duration::from_millis(180),
            "expected token bucket throttling delay, got {:?}",
            started.elapsed()
        );

        // Unlimited setting bypasses immediately
        limiter.set_limit_kbps(0);
        let unlim_started = Instant::now();
        assert!(limiter.consume(1024 * 1024, &token).await);
        assert!(unlim_started.elapsed() < Duration::from_millis(50));

        // Disk-space guard pauses download when min_free_disk_mb exceeds actual filesystem free space
        let tmp =
            TempCoreDir(std::env::temp_dir().join(format!("winchr-diskguard-{}", Uuid::new_v4())));
        std::fs::create_dir_all(&tmp.0).unwrap();

        let app = Router::new().route(
            "/file.bin",
            any(|method: Method| async move {
                if method == Method::HEAD {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, 512)
                        .header(header::ACCEPT_RANGES, "bytes")
                        .body(Body::empty())
                        .unwrap()
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::from(vec![b'x'; 512]))
                        .unwrap()
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let engine = CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: tmp.0.join("downloads"),
            ..CoreConfig::default()
        })
        .unwrap();

        engine
            .update_settings(SettingsUpdate {
                min_free_disk_mb: Some(100_000_000),
                ..SettingsUpdate::default()
            })
            .await
            .unwrap();

        let pkg = engine
            .grab_urls(vec![format!("http://{addr}/file.bin")], None, None, false)
            .await
            .unwrap();
        let dl_id = pkg.downloads[0].id.clone();

        let mut rx = engine.subscribe();
        engine.start_download(&dl_id).await.unwrap();
        let ev = rx.recv().await.unwrap();
        assert_eq!(ev.download_id, dl_id);
        assert_eq!(ev.status, DownloadStatus::Paused);
        assert!(
            ev.error
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("disk space"),
            "expected disk space warning, got {:?}",
            ev.error
        );
    }

    #[tokio::test]
    async fn safe_archive_cleanup_keeps_corrupt_checksum_and_cleans_verified_archives() {
        let tmp = TempCoreDir(
            std::env::temp_dir().join(format!("winchr-safe-cleanup-{}", Uuid::new_v4())),
        );
        let save_dir = tmp.0.join("downloads");
        std::fs::create_dir_all(&save_dir).unwrap();

        let part1 = b"AAA-";
        let part2 = b"BBB";
        let p1_path_bad = tmp.0.join("bad_p1");
        std::fs::write(&p1_path_bad, part1).unwrap();
        let real_sha1 = checksum::compute_file_digest(&p1_path_bad, checksum::ChecksumKind::Sha256)
            .await
            .unwrap();
        let p2_path = tmp.0.join("good_p2");
        std::fs::write(&p2_path, part2).unwrap();
        let real_sha2 = checksum::compute_file_digest(&p2_path, checksum::ChecksumKind::Sha256)
            .await
            .unwrap();

        let bad_manifest = format!(
            "{}  bad.bin.001\n{}  bad.bin.002\n",
            "0".repeat(64),
            real_sha2
        );
        let good_manifest = format!("{real_sha1}  good.bin.001\n{real_sha2}  good.bin.002\n");

        let app = Router::new()
            .route(
                "/bad.bin.001",
                axum::routing::get(|| async { part1.as_slice() }),
            )
            .route(
                "/bad.bin.002",
                axum::routing::get(|| async { part2.as_slice() }),
            )
            .route(
                "/bad.sha256",
                axum::routing::get(move || {
                    let s = bad_manifest.clone();
                    async move { s }
                }),
            )
            .route(
                "/good.bin.001",
                axum::routing::get(|| async { part1.as_slice() }),
            )
            .route(
                "/good.bin.002",
                axum::routing::get(|| async { part2.as_slice() }),
            )
            .route(
                "/good.sha256",
                axum::routing::get(move || {
                    let s = good_manifest.clone();
                    async move { s }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let engine = CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: save_dir.clone(),
            ..CoreConfig::default()
        })
        .unwrap();

        engine
            .update_settings(SettingsUpdate {
                delete_archives_after_extract: Some(true),
                ..SettingsUpdate::default()
            })
            .await
            .unwrap();

        // 1. Failing checksum MUST prevent deleting bad.bin.001 / bad.bin.002 even after HJSplit extraction
        let bad_pkg = engine
            .grab_urls(
                vec![
                    format!("http://{addr}/bad.bin.001"),
                    format!("http://{addr}/bad.bin.002"),
                    format!("http://{addr}/bad.sha256"),
                ],
                Some("BadPkg".to_string()),
                None,
                true,
            )
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let pkgs = engine.list_packages().await.unwrap();
            let found = pkgs
                .iter()
                .find(|p| p.package.id == bad_pkg.package.id)
                .unwrap();
            let extracted_done = found
                .downloads
                .iter()
                .find(|d| d.filename == "bad.bin.001")
                .is_some_and(|d| d.status == DownloadStatus::Extracted);
            let cs_recorded = found
                .downloads
                .iter()
                .find(|d| d.filename == "bad.sha256")
                .and_then(|d| d.checksum_status.as_deref())
                .is_some();
            if extracted_done && cs_recorded {
                assert!(
                    save_dir.join("bad.bin.001").exists(),
                    "corrupted archive MUST NOT be deleted when checksum fails"
                );
                assert!(save_dir.join("bad.bin.002").exists());
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for bad checksum package"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // 2. Passing checksum MUST allow deleting good.bin.001 / good.bin.002 after extraction
        let good_pkg = engine
            .grab_urls(
                vec![
                    format!("http://{addr}/good.bin.001"),
                    format!("http://{addr}/good.bin.002"),
                    format!("http://{addr}/good.sha256"),
                ],
                Some("GoodPkg".to_string()),
                None,
                true,
            )
            .await
            .unwrap();

        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let pkgs = engine.list_packages().await.unwrap();
            let found = pkgs
                .iter()
                .find(|p| p.package.id == good_pkg.package.id)
                .unwrap();
            let extracted_done = found
                .downloads
                .iter()
                .find(|d| d.filename == "good.bin.001")
                .is_some_and(|d| d.status == DownloadStatus::Extracted);
            let cs_ok = found
                .downloads
                .iter()
                .find(|d| d.filename == "good.sha256")
                .and_then(|d| d.checksum_status.as_deref())
                .is_some_and(|s| s.starts_with("passed"));
            if extracted_done && cs_ok {
                assert_eq!(
                    std::fs::read(save_dir.join("good.bin")).unwrap(),
                    b"AAA-BBB"
                );
                assert!(
                    !save_dir.join("good.bin.001").exists(),
                    "verified archive part .001 should be cleaned up"
                );
                assert!(!save_dir.join("good.bin.002").exists());
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline2,
                "timed out waiting for good checksum package"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn grab_urls_deduplicates_already_staged_linkgrabber_urls() {
        let tmp = TempCoreDir::new("dedup_grabber");
        let online_hits = Arc::new(AtomicU64::new(0));
        let online_hits_clone = Arc::clone(&online_hits);

        let app = Router::new()
            .route(
                "/asset.bin",
                any(move |method: Method| {
                    let hits = Arc::clone(&online_hits_clone);
                    async move {
                        hits.fetch_add(1, Ordering::Relaxed);
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, "11")
                            .header(header::ACCEPT_RANGES, "bytes")
                            .body(if method == Method::HEAD {
                                Body::empty()
                            } else {
                                Body::from("asset-bytes")
                            })
                            .unwrap()
                    }
                }),
            )
            .route(
                "/missing.bin",
                any(|| async {
                    Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap()
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let engine = CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: tmp.0.join("dl"),
            ..CoreConfig::default()
        })
        .unwrap();

        // 1. Initial grab (plus intra-batch normalized duplicate) stages only once.
        let url_first = format!("http://{addr}/asset.bin#frag1");
        let url_variant = format!("HTTP://{}/asset.bin#frag2", addr);
        let offline_url = format!("http://{addr}/missing.bin");

        let first = engine
            .grab_urls(
                vec![url_first.clone(), url_variant.clone(), offline_url.clone()],
                None,
                None,
                false,
            )
            .await
            .unwrap();
        assert_eq!(first.downloads.len(), 2);
        let hits_after_first = online_hits.load(Ordering::Relaxed);
        assert_eq!(hits_after_first, 1);

        // 2. Repeated grab + clipboard filter skip both the staged online and offline URLs without re-probing.
        let filtered = engine
            .filter_unstaged_linkgrabber_urls(vec![url_variant.clone(), offline_url.clone()])
            .await
            .unwrap();
        assert!(filtered.is_empty());

        let repeat = engine
            .grab_urls(
                vec![url_variant.clone(), offline_url.clone()],
                None,
                None,
                false,
            )
            .await
            .unwrap();
        assert!(repeat.downloads.is_empty());
        assert_eq!(
            online_hits.load(Ordering::Relaxed),
            hits_after_first,
            "duplicate URLs already staged in LinkGrabber must not trigger network probes"
        );
        assert_eq!(engine.list_packages().await.unwrap().len(), 1);

        // 3. Once the staged download starts (leaves LinkGrabber for Downloads), it may be grabbed again later.
        let online_dl_id = first
            .downloads
            .iter()
            .find(|d| d.status == DownloadStatus::Grabbed)
            .unwrap()
            .id
            .clone();
        engine.remove_download(&online_dl_id).await.unwrap();

        let regrab = engine
            .grab_urls(vec![url_first], None, None, false)
            .await
            .unwrap();
        assert_eq!(regrab.downloads.len(), 1);
    }

    #[tokio::test]
    async fn redirect_during_probe_and_download_succeeds() {
        let tmp = TempCoreDir::new("redirect_dl");
        let payload = b"redirected-release-payload".to_vec();
        let payload_len = payload.len();

        let app = Router::new()
            .route(
                "/releases/download/v1.0/tool.exe",
                any(move || async move {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/objects/winchr_setup.exe")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/objects/winchr_setup.exe",
                any(move |method: Method, headers: HeaderMap| {
                    let body_bytes = payload.clone();
                    async move {
                        if method == Method::HEAD {
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_LENGTH, payload_len.to_string())
                                .body(Body::empty())
                                .unwrap();
                        }
                        if let Some(range_val) =
                            headers.get(header::RANGE).and_then(|v| v.to_str().ok())
                        {
                            let spec = range_val.strip_prefix("bytes=").unwrap_or("");
                            if let Some((s, e)) = spec.split_once('-') {
                                let start: usize = s.parse().unwrap_or(0);
                                let end: usize = if e.is_empty() {
                                    payload_len - 1
                                } else {
                                    e.parse::<usize>().unwrap_or(payload_len - 1)
                                }
                                .min(payload_len - 1);
                                let slice = body_bytes[start..=end].to_vec();
                                let slice_len = slice.len();
                                return Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header(
                                        header::CONTENT_RANGE,
                                        format!("bytes {start}-{end}/{payload_len}"),
                                    )
                                    .header(header::CONTENT_LENGTH, slice_len.to_string())
                                    .body(Body::from(slice))
                                    .unwrap();
                            }
                        }
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, payload_len.to_string())
                            .body(Body::from(body_bytes))
                            .unwrap()
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let save_dir = tmp.0.join("dl");
        let engine = CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: save_dir.clone(),
            ..CoreConfig::default()
        })
        .unwrap();

        let mut rx = engine.subscribe();
        let pkg = engine
            .grab_urls(
                vec![format!("http://{addr}/releases/download/v1.0/tool.exe")],
                None,
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(pkg.downloads.len(), 1);
        assert_eq!(pkg.downloads[0].filename, "winchr_setup.exe");
        assert!(pkg.downloads[0].supports_range);
        assert_eq!(pkg.downloads[0].total_bytes, Some(payload_len as u64));

        let dl_id = pkg.downloads[0].id.clone();
        let deadline = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => panic!("timed out waiting for redirected download"),
                ev = rx.recv() => {
                    if let Ok(ev) = ev {
                        if ev.download_id == dl_id && ev.status == DownloadStatus::Completed {
                            break;
                        } else if ev.download_id == dl_id && ev.status == DownloadStatus::Failed {
                            panic!("redirected download failed: {:?}", ev.error);
                        }
                    }
                }
            }
        }

        assert_eq!(
            std::fs::read(save_dir.join("winchr_setup.exe")).unwrap(),
            b"redirected-release-payload"
        );
    }
}
