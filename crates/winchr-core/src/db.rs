use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension};

use crate::debrid::{format_debrid_priority, normalize_debrid_id, DEFAULT_DEBRID_PRIORITY};
use crate::error::{CoreError, CoreResult};
use crate::hooks::{validate_hook_input, HookEntry, HookEvent, HookInput, HookType};
use crate::http::TlsProfile;
use crate::mirrors::extract_mirror_host;
use crate::models::{
    ChunkRecord, CookieRecord, DebridAccountInput, DebridAccountRecord, Download, DownloadPriority,
    DownloadStatus, MediaFormatOption, MirrorEntry, Package, PackageWithDownloads, PasswordEntry,
    SettingsUpdate, StoredSettings,
};
use crate::packagizer::{
    validate_rule_input, PackagizerRule, PackagizerRuleInput, RuleActions, RuleConditions,
};

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: impl AsRef<Path>) -> CoreResult<Self> {
        let path_ref = path.as_ref();
        if path_ref != Path::new(":memory:") {
            if let Some(parent) = path_ref.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
        }

        let conn = Connection::open(path_ref)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA synchronous = NORMAL;

            CREATE TABLE IF NOT EXISTS packages (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                save_dir TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                passwords_json TEXT
            );

            CREATE TABLE IF NOT EXISTS downloads (
                id TEXT PRIMARY KEY,
                package_id TEXT NOT NULL,
                url TEXT NOT NULL,
                filename TEXT NOT NULL,
                total_bytes INTEGER,
                downloaded_bytes INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                supports_range INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                created_at INTEGER NOT NULL,
                headers_json TEXT,
                is_media INTEGER NOT NULL DEFAULT 0,
                media_formats_json TEXT,
                selected_format TEXT,
                auto_extract INTEGER NOT NULL DEFAULT 1,
                priority TEXT NOT NULL DEFAULT 'normal',
                disabled INTEGER NOT NULL DEFAULT 0,
                mirror_urls_json TEXT,
                source_url TEXT,
                checksum_status TEXT,
                FOREIGN KEY (package_id) REFERENCES packages(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS debrid_accounts (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL UNIQUE,
                api_key TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS packagizer_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 0,
                stop_on_match INTEGER NOT NULL DEFAULT 0,
                rule_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hooks (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                event TEXT NOT NULL,
                hook_type TEXT NOT NULL,
                target TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE INDEX IF NOT EXISTS idx_packagizer_rules_order ON packagizer_rules(priority DESC, created_at ASC);

            CREATE TABLE IF NOT EXISTS chunks (
                id TEXT PRIMARY KEY,
                download_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                start_byte INTEGER NOT NULL,
                end_byte INTEGER NOT NULL,
                current_byte INTEGER NOT NULL,
                done INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (download_id) REFERENCES downloads(id) ON DELETE CASCADE,
                UNIQUE(download_id, chunk_index)
            );

            CREATE TABLE IF NOT EXISTS passwords (
                id TEXT PRIMARY KEY,
                password TEXT NOT NULL UNIQUE,
                last_used_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cookies (
                id TEXT PRIMARY KEY,
                domain TEXT NOT NULL,
                include_subdomains INTEGER NOT NULL,
                path TEXT NOT NULL,
                secure INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                name TEXT NOT NULL,
                value TEXT NOT NULL,
                UNIQUE(domain, path, name)
            );

            CREATE INDEX IF NOT EXISTS idx_downloads_package_id ON downloads(package_id);
            CREATE INDEX IF NOT EXISTS idx_chunks_download_id ON chunks(download_id);
            CREATE INDEX IF NOT EXISTS idx_cookies_domain ON cookies(domain);
            ",
        )?;

        ensure_downloads_headers_column(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn run_blocking<F, T>(&self, f: F) -> CoreResult<T>
    where
        F: FnOnce(&mut Connection) -> CoreResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn_arc = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn_arc
                .lock()
                .map_err(|_| CoreError::Task("database mutex poisoned".to_string()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| CoreError::Task(format!("database blocking task failed: {e}")))?
    }

    pub fn recover_interrupted_downloads(&self) -> CoreResult<usize> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| CoreError::Task("database mutex poisoned".to_string()))?;
        let paused = guard.execute(
            "UPDATE downloads SET status = 'paused' WHERE status IN ('downloading', 'queued')",
            [],
        )?;
        let recovered_extracting = guard.execute(
            "UPDATE downloads SET status = 'completed' WHERE status = 'extracting'",
            [],
        )?;
        Ok(paused + recovered_extracting)
    }

    pub async fn insert_package_with_downloads(
        &self,
        package: Package,
        downloads: Vec<Download>,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            let passwords_json = if package.explicit_passwords.is_empty() {
                None
            } else {
                Some(
                    serde_json::to_string(&package.explicit_passwords)
                        .map_err(|e| CoreError::InvalidInput(e.to_string()))?,
                )
            };
            tx.execute(
                "INSERT INTO packages (id, name, save_dir, created_at, passwords_json) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    package.id,
                    package.name,
                    package.save_dir,
                    package.created_at,
                    passwords_json
                ],
            )?;

            {
                let mut stmt = tx.prepare(
                    "INSERT INTO downloads (
                        id, package_id, url, filename, total_bytes, downloaded_bytes,
                        status, supports_range, error, created_at, headers_json,
                        is_media, media_formats_json, selected_format,
                        auto_extract, priority, disabled, mirror_urls_json,
                        source_url, checksum_status
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
                )?;

                for dl in &downloads {
                    let headers_json = dl
                        .headers
                        .as_ref()
                        .filter(|h| !h.is_empty())
                        .map(serde_json::to_string)
                        .transpose()
                        .map_err(|e| CoreError::InvalidInput(e.to_string()))?;
                    let media_formats_json = if dl.media_formats.is_empty() {
                        None
                    } else {
                        Some(
                            serde_json::to_string(&dl.media_formats)
                                .map_err(|e| CoreError::InvalidInput(e.to_string()))?,
                        )
                    };
                    let mirror_urls_json = if dl.mirrors.is_empty() {
                        None
                    } else {
                        Some(
                            serde_json::to_string(&dl.mirrors)
                                .map_err(|e| CoreError::InvalidInput(e.to_string()))?,
                        )
                    };
                    stmt.execute(params![
                        dl.id,
                        dl.package_id,
                        dl.url,
                        dl.filename,
                        dl.total_bytes.map(|v| v as i64),
                        dl.downloaded_bytes as i64,
                        dl.status.as_str(),
                        i64::from(dl.supports_range),
                        dl.error,
                        dl.created_at,
                        headers_json,
                        i64::from(dl.is_media),
                        media_formats_json,
                        dl.selected_format,
                        i64::from(dl.auto_extract),
                        dl.priority.as_str(),
                        i64::from(dl.disabled),
                        mirror_urls_json,
                        dl.source_url,
                        dl.checksum_status,
                    ])?;
                }
            }

            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn list_packages_with_downloads(&self) -> CoreResult<Vec<PackageWithDownloads>> {
        self.run_blocking(|conn| {
            let mut pkg_stmt = conn.prepare(
                "SELECT id, name, save_dir, created_at, passwords_json FROM packages ORDER BY created_at DESC",
            )?;
            let pkg_rows = pkg_stmt.query_map([], |row| {
                let pw_json: Option<String> = row.get(4)?;
                let explicit_passwords: Vec<String> = pw_json
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
                Ok(Package {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    save_dir: row.get(2)?,
                    created_at: row.get(3)?,
                    explicit_passwords,
                })
            })?;

            let mut packages = Vec::new();
            for row in pkg_rows {
                packages.push(row?);
            }

            let mut dl_stmt = conn.prepare(
                "SELECT id, package_id, url, filename, total_bytes, downloaded_bytes,
                        status, supports_range, error, created_at, headers_json,
                        is_media, media_formats_json, selected_format,
                        auto_extract, priority, disabled, mirror_urls_json,
                        source_url, checksum_status
                 FROM downloads
                 ORDER BY created_at ASC",
            )?;
            let dl_rows = dl_stmt.query_map([], row_to_download)?;

            let mut by_pkg: HashMap<String, Vec<Download>> = HashMap::new();
            for row in dl_rows {
                let dl = row?;
                by_pkg.entry(dl.package_id.clone()).or_default().push(dl);
            }

            let result = packages
                .into_iter()
                .map(|package| {
                    let downloads = by_pkg.remove(&package.id).unwrap_or_default();
                    PackageWithDownloads { package, downloads }
                })
                .collect();
            Ok(result)
        })
        .await
    }

    pub async fn get_package_with_downloads(
        &self,
        package_id: String,
    ) -> CoreResult<Option<PackageWithDownloads>> {
        self.run_blocking(move |conn| {
            let pkg = conn
                .query_row(
                    "SELECT id, name, save_dir, created_at, passwords_json FROM packages WHERE id = ?1",
                    params![package_id],
                    |row| {
                        let pw_json: Option<String> = row.get(4)?;
                        let explicit_passwords: Vec<String> = pw_json
                            .and_then(|s| serde_json::from_str(&s).ok())
                            .unwrap_or_default();
                        Ok(Package {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            save_dir: row.get(2)?,
                            created_at: row.get(3)?,
                            explicit_passwords,
                        })
                    },
                )
                .optional()?;
            let Some(package) = pkg else {
                return Ok(None);
            };
            let mut stmt = conn.prepare(
                "SELECT id, package_id, url, filename, total_bytes, downloaded_bytes,
                        status, supports_range, error, created_at, headers_json,
                        is_media, media_formats_json, selected_format,
                        auto_extract, priority, disabled, mirror_urls_json,
                        source_url, checksum_status
                 FROM downloads
                 WHERE package_id = ?1
                 ORDER BY created_at ASC",
            )?;
            let rows = stmt.query_map(params![package.id], row_to_download)?;
            let mut downloads = Vec::new();
            for row in rows {
                downloads.push(row?);
            }
            Ok(Some(PackageWithDownloads { package, downloads }))
        })
        .await
    }

    pub async fn list_package_passwords(&self, package_id: String) -> CoreResult<Vec<String>> {
        self.run_blocking(move |conn| {
            let pw_json: Option<String> = conn
                .query_row(
                    "SELECT passwords_json FROM packages WHERE id = ?1",
                    params![package_id],
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            Ok(pw_json
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default())
        })
        .await
    }

    pub async fn list_downloads_in_package(&self, package_id: String) -> CoreResult<Vec<Download>> {
        self.run_blocking(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, package_id, url, filename, total_bytes, downloaded_bytes,
                        status, supports_range, error, created_at, headers_json,
                        is_media, media_formats_json, selected_format,
                        auto_extract, priority, disabled, mirror_urls_json,
                        source_url, checksum_status
                 FROM downloads
                 WHERE package_id = ?1
                 ORDER BY created_at ASC",
            )?;
            let rows = stmt.query_map(params![package_id], row_to_download)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn list_linkgrabber_urls(&self, include_failed: bool) -> CoreResult<HashSet<String>> {
        self.run_blocking(move |conn| {
            let query = if include_failed {
                "SELECT url, source_url, mirror_urls_json
                 FROM downloads
                 WHERE status IN ('grabbed', 'offline', 'debrid_failed')"
            } else {
                "SELECT url, source_url, mirror_urls_json
                 FROM downloads
                 WHERE status = 'grabbed'"
            };
            let mut stmt = conn.prepare(query)?;
            let rows = stmt.query_map([], |row| {
                let url: String = row.get(0)?;
                let source_url: Option<String> = row.get(1)?;
                let mirror_json: Option<String> = row.get(2)?;
                Ok((url, source_url, mirror_json))
            })?;

            let mut urls = HashSet::new();
            for row in rows {
                let (url, source_url, mirror_json) = row?;
                urls.insert(crate::grabber::normalize_url_for_dedup(&url));
                if let Some(src) = source_url {
                    urls.insert(crate::grabber::normalize_url_for_dedup(&src));
                }
                if let Some(json) = mirror_json {
                    if let Ok(mirrors) = serde_json::from_str::<Vec<MirrorEntry>>(&json) {
                        for m in mirrors {
                            urls.insert(crate::grabber::normalize_url_for_dedup(&m.url));
                            if let Some(resolved) = m.resolved_url {
                                urls.insert(crate::grabber::normalize_url_for_dedup(&resolved));
                            }
                        }
                    }
                }
            }
            Ok(urls)
        })
        .await
    }

    pub async fn get_download_with_save_dir(
        &self,
        download_id: String,
    ) -> CoreResult<(Download, String)> {
        self.run_blocking(move |conn| {
            let result = conn
                .query_row(
                    "SELECT d.id, d.package_id, d.url, d.filename, d.total_bytes, d.downloaded_bytes,
                            d.status, d.supports_range, d.error, d.created_at, d.headers_json,
                            d.is_media, d.media_formats_json, d.selected_format,
                            d.auto_extract, d.priority, d.disabled, d.mirror_urls_json,
                            d.source_url, d.checksum_status, p.save_dir
                     FROM downloads d
                     JOIN packages p ON p.id = d.package_id
                     WHERE d.id = ?1",
                    params![download_id],
                    |row| {
                        let dl = row_to_download(row)?;
                        let save_dir: String = row.get(20)?;
                        Ok((dl, save_dir))
                    },
                )
                .optional()?;

            result.ok_or_else(|| CoreError::NotFound(format!("download {download_id} not found")))
        })
        .await
    }

    pub async fn update_probed_download(
        &self,
        download_id: String,
        filename: String,
        total_bytes: Option<u64>,
        supports_range: bool,
        status: DownloadStatus,
        error: Option<String>,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            conn.execute(
                "UPDATE downloads
                 SET filename = ?2, total_bytes = ?3, supports_range = ?4, status = ?5, error = ?6
                 WHERE id = ?1",
                params![
                    download_id,
                    filename,
                    total_bytes.map(|v| v as i64),
                    i64::from(supports_range),
                    status.as_str(),
                    error,
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn get_chunks(&self, download_id: String) -> CoreResult<Vec<ChunkRecord>> {
        self.run_blocking(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, download_id, chunk_index, start_byte, end_byte, current_byte, done
                 FROM chunks
                 WHERE download_id = ?1
                 ORDER BY chunk_index ASC",
            )?;
            let rows = stmt.query_map(params![download_id], |row| {
                let start_i64: i64 = row.get(3)?;
                let end_i64: i64 = row.get(4)?;
                let cur_i64: i64 = row.get(5)?;
                let done_i64: i64 = row.get(6)?;
                Ok(ChunkRecord {
                    id: row.get(0)?,
                    download_id: row.get(1)?,
                    chunk_index: row.get::<_, i64>(2)? as u32,
                    start_byte: start_i64.max(0) as u64,
                    end_byte: if end_i64 < 0 {
                        None
                    } else {
                        Some(end_i64 as u64)
                    },
                    current_byte: cur_i64.max(0) as u64,
                    done: done_i64 != 0,
                })
            })?;

            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn replace_chunks(
        &self,
        download_id: String,
        chunks: Vec<ChunkRecord>,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM chunks WHERE download_id = ?1", params![download_id])?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO chunks (id, download_id, chunk_index, start_byte, end_byte, current_byte, done)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?;
                for chunk in &chunks {
                    stmt.execute(params![
                        chunk.id,
                        chunk.download_id,
                        i64::from(chunk.chunk_index),
                        chunk.start_byte as i64,
                        chunk.end_byte.map(|v| v as i64).unwrap_or(-1),
                        chunk.current_byte as i64,
                        i64::from(chunk.done),
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn update_download_progress_and_chunks(
        &self,
        download_id: String,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
        chunks: Vec<ChunkRecord>,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            if let Some(total) = total_bytes {
                tx.execute(
                    "UPDATE downloads SET downloaded_bytes = ?2, total_bytes = ?3 WHERE id = ?1",
                    params![download_id, downloaded_bytes as i64, total as i64],
                )?;
            } else {
                tx.execute(
                    "UPDATE downloads SET downloaded_bytes = ?2 WHERE id = ?1",
                    params![download_id, downloaded_bytes as i64],
                )?;
            }

            {
                let mut stmt =
                    tx.prepare("UPDATE chunks SET current_byte = ?2, done = ?3 WHERE id = ?1")?;
                for chunk in &chunks {
                    stmt.execute(params![
                        chunk.id,
                        chunk.current_byte as i64,
                        i64::from(chunk.done),
                    ])?;
                }
            }

            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn update_download_status(
        &self,
        download_id: String,
        status: DownloadStatus,
        downloaded_bytes: Option<u64>,
        total_bytes: Option<Option<u64>>,
        error: Option<Option<String>>,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            let current = conn
                .query_row(
                    "SELECT downloaded_bytes, total_bytes, error FROM downloads WHERE id = ?1",
                    params![download_id],
                    |row| {
                        let dl_bytes: i64 = row.get(0)?;
                        let tot_bytes: Option<i64> = row.get(1)?;
                        let err: Option<String> = row.get(2)?;
                        Ok((dl_bytes, tot_bytes, err))
                    },
                )
                .optional()?
                .ok_or_else(|| CoreError::NotFound(format!("download {download_id} not found")))?;

            let new_downloaded = downloaded_bytes.map(|v| v as i64).unwrap_or(current.0);
            let new_total = match total_bytes {
                Some(Some(t)) => Some(t as i64),
                Some(None) => None,
                None => current.1,
            };
            let new_error = match error {
                Some(e) => e,
                None => current.2,
            };

            conn.execute(
                "UPDATE downloads
                 SET status = ?2, downloaded_bytes = ?3, total_bytes = ?4, error = ?5
                 WHERE id = ?1",
                params![
                    download_id,
                    status.as_str(),
                    new_downloaded,
                    new_total,
                    new_error,
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn update_download_direct_url(
        &self,
        download_id: String,
        new_url: String,
        new_headers: Option<HashMap<String, String>>,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            let headers_json = new_headers
                .as_ref()
                .filter(|h| !h.is_empty())
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| CoreError::InvalidInput(e.to_string()))?;
            let affected = conn.execute(
                "UPDATE downloads SET url = ?2, headers_json = ?3, error = NULL WHERE id = ?1",
                params![download_id, new_url, headers_json],
            )?;
            if affected == 0 {
                return Err(CoreError::NotFound(format!(
                    "download {download_id} not found"
                )));
            }
            Ok(())
        })
        .await
    }

    pub async fn update_download_checksum_status(
        &self,
        download_id: String,
        checksum_status: Option<String>,
        error: Option<Option<String>>,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            let affected = match error {
                Some(err_val) => conn.execute(
                    "UPDATE downloads SET checksum_status = ?2, error = ?3 WHERE id = ?1",
                    params![download_id, checksum_status, err_val],
                )?,
                None => conn.execute(
                    "UPDATE downloads SET checksum_status = ?2 WHERE id = ?1",
                    params![download_id, checksum_status],
                )?,
            };
            if affected == 0 {
                return Err(CoreError::NotFound(format!(
                    "download {download_id} not found"
                )));
            }
            Ok(())
        })
        .await
    }

    pub async fn clear_package_checksum_statuses(&self, package_id: String) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            conn.execute(
                "UPDATE downloads SET checksum_status = NULL WHERE package_id = ?1",
                params![package_id],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn set_supports_range(
        &self,
        download_id: String,
        supports_range: bool,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            conn.execute(
                "UPDATE downloads SET supports_range = ?2 WHERE id = ?1",
                params![download_id, i64::from(supports_range)],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn update_selected_format(
        &self,
        download_id: String,
        selected_format: String,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            conn.execute(
                "UPDATE downloads SET selected_format = ?2 WHERE id = ?1",
                params![download_id, selected_format],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn remove_download(&self, download_id: String) -> CoreResult<bool> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            let pkg_id: Option<String> = tx
                .query_row(
                    "SELECT package_id FROM downloads WHERE id = ?1",
                    params![download_id],
                    |row| row.get(0),
                )
                .optional()?;

            let Some(package_id) = pkg_id else {
                return Ok(false);
            };

            tx.execute("DELETE FROM downloads WHERE id = ?1", params![download_id])?;
            let remaining: i64 = tx.query_row(
                "SELECT COUNT(*) FROM downloads WHERE package_id = ?1",
                params![package_id],
                |row| row.get(0),
            )?;
            if remaining == 0 {
                tx.execute("DELETE FROM packages WHERE id = ?1", params![package_id])?;
            }
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    pub fn get_stored_settings_sync(&self) -> CoreResult<StoredSettings> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| CoreError::Task("database mutex poisoned".to_string()))?;
        read_stored_settings(&guard)
    }

    pub async fn get_stored_settings(&self) -> CoreResult<StoredSettings> {
        self.run_blocking(|conn| read_stored_settings(conn)).await
    }

    pub async fn update_settings(&self, update: SettingsUpdate) -> CoreResult<StoredSettings> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;

            if let Some(dir) = update.download_dir {
                let trimmed = dir.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::InvalidInput(
                        "download_dir cannot be empty".to_string(),
                    ));
                }
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('download_dir', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![trimmed],
                )?;
            }

            if let Some(chunks) = update.default_chunks {
                if chunks == 0 {
                    return Err(CoreError::InvalidInput(
                        "default_chunks must be at least 1".to_string(),
                    ));
                }
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('default_chunks', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![chunks.to_string()],
                )?;
            }

            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;

            for (provider, maybe_key) in [
                ("real_debrid", update.real_debrid_key),
                ("torbox", update.torbox_key),
                ("alldebrid", update.alldebrid_key),
                ("premiumize", update.premiumize_key),
                ("offcloud", update.offcloud_key),
                ("debrid_link", update.debrid_link_key),
            ] {
                if let Some(raw_key) = maybe_key {
                    sync_setting_debrid_key(&tx, provider, &raw_key, now_secs)?;
                }
            }

            if let Some(delete_after_extract) = update.delete_after_extract {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('delete_after_extract', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![if delete_after_extract {
                        "true"
                    } else {
                        "false"
                    }],
                )?;
            }

            if let Some(ytdlp_path) = update.ytdlp_path {
                let trimmed = ytdlp_path.trim();
                if trimmed.is_empty() {
                    tx.execute("DELETE FROM settings WHERE key = 'ytdlp_path'", [])?;
                } else {
                    tx.execute(
                        "INSERT INTO settings (key, value) VALUES ('ytdlp_path', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![trimmed],
                    )?;
                }
            }

            if let Some(ffmpeg_path) = update.ffmpeg_path {
                let trimmed = ffmpeg_path.trim();
                if trimmed.is_empty() {
                    tx.execute("DELETE FROM settings WHERE key = 'ffmpeg_path'", [])?;
                } else {
                    tx.execute(
                        "INSERT INTO settings (key, value) VALUES ('ffmpeg_path', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![trimmed],
                    )?;
                }
            }

            if let Some(clipboard_watch) = update.clipboard_watch {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('clipboard_watch', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![if clipboard_watch { "true" } else { "false" }],
                )?;
            }

            if let Some(incomplete_dir) = update.incomplete_dir {
                let trimmed = incomplete_dir.trim();
                if trimmed.is_empty() {
                    tx.execute("DELETE FROM settings WHERE key = 'incomplete_dir'", [])?;
                } else {
                    tx.execute(
                        "INSERT INTO settings (key, value) VALUES ('incomplete_dir', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![trimmed],
                    )?;
                }
            }

            if let Some(priority) = update.debrid_priority {
                let normalized = format_debrid_priority(&priority);
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('debrid_priority', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![normalized],
                )?;
            }

            if let Some(no_free_fallback) = update.debrid_no_free_fallback {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('debrid_no_free_fallback', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![if no_free_fallback { "true" } else { "false" }],
                )?;
            }

            if let Some(enable_cnl) = update.enable_cnl {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('enable_cnl', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![if enable_cnl { "true" } else { "false" }],
                )?;
            }

            if let Some(tls_profile) = update.tls_profile {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('tls_profile', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![tls_profile.as_str()],
                )?;
            }

            if let Some(watch_dir) = update.watch_dir {
                let trimmed = watch_dir.trim();
                if trimmed.is_empty() {
                    tx.execute("DELETE FROM settings WHERE key = 'watch_dir'", [])?;
                } else {
                    tx.execute(
                        "INSERT INTO settings (key, value) VALUES ('watch_dir', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![trimmed],
                    )?;
                }
            }

            if let Some(delete_archives_after_extract) = update.delete_archives_after_extract {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('delete_archives_after_extract', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![if delete_archives_after_extract {
                        "true"
                    } else {
                        "false"
                    }],
                )?;
            }

            if let Some(proxy_list) = update.proxy_list {
                let trimmed = proxy_list.trim();
                crate::proxy::parse_proxy_list(trimmed)?;
                if trimmed.is_empty() {
                    tx.execute("DELETE FROM settings WHERE key = 'proxy_list'", [])?;
                } else {
                    tx.execute(
                        "INSERT INTO settings (key, value) VALUES ('proxy_list', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![trimmed],
                    )?;
                }
            }

            if let Some(max_speed_kbps) = update.max_speed_kbps {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('max_speed_kbps', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![max_speed_kbps.to_string()],
                )?;
            }

            if let Some(min_free_disk_mb) = update.min_free_disk_mb {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('min_free_disk_mb', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![min_free_disk_mb.to_string()],
                )?;
            }

            if let Some(interval) = update.watch_interval_secs {
                if interval == 0 {
                    return Err(CoreError::InvalidInput(
                        "watch_interval_secs must be at least 1".to_string(),
                    ));
                }
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES ('watch_interval_secs', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![interval.to_string()],
                )?;
            }

            tx.commit()?;
            read_stored_settings(conn)
        })
        .await
    }

    pub async fn list_passwords(&self) -> CoreResult<Vec<PasswordEntry>> {
        self.run_blocking(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, password, last_used_at
                 FROM passwords
                 ORDER BY CASE WHEN last_used_at IS NULL THEN 1 ELSE 0 END ASC,
                          last_used_at DESC,
                          rowid ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(PasswordEntry {
                    id: row.get(0)?,
                    password: row.get(1)?,
                    last_used_at: row.get(2)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn add_password(&self, password: String) -> CoreResult<PasswordEntry> {
        self.run_blocking(move |conn| {
            if password.is_empty() {
                return Err(CoreError::InvalidInput(
                    "password cannot be empty".to_string(),
                ));
            }
            if let Some(existing) = conn
                .query_row(
                    "SELECT id, password, last_used_at FROM passwords WHERE password = ?1",
                    params![password],
                    |row| {
                        Ok(PasswordEntry {
                            id: row.get(0)?,
                            password: row.get(1)?,
                            last_used_at: row.get(2)?,
                        })
                    },
                )
                .optional()?
            {
                return Ok(existing);
            }

            let entry = PasswordEntry {
                id: uuid::Uuid::new_v4().to_string(),
                password,
                last_used_at: None,
            };
            conn.execute(
                "INSERT INTO passwords (id, password, last_used_at) VALUES (?1, ?2, ?3)",
                params![entry.id, entry.password, entry.last_used_at],
            )?;
            Ok(entry)
        })
        .await
    }

    pub async fn mark_password_used(&self, password: String, used_at: i64) -> CoreResult<bool> {
        self.run_blocking(move |conn| {
            let affected = conn.execute(
                "UPDATE passwords SET last_used_at = ?2 WHERE password = ?1",
                params![password, used_at],
            )?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn remove_password(&self, id: String) -> CoreResult<bool> {
        self.run_blocking(move |conn| {
            let affected = conn.execute("DELETE FROM passwords WHERE id = ?1", params![id])?;
            Ok(affected > 0)
        })
        .await
    }

    pub fn list_cookies_sync(&self) -> CoreResult<Vec<CookieRecord>> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| CoreError::Task("database mutex poisoned".to_string()))?;
        read_all_cookies(&guard)
    }

    pub async fn upsert_cookies(&self, cookies: Vec<CookieRecord>) -> CoreResult<usize> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            let mut count = 0usize;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO cookies (id, domain, include_subdomains, path, secure, expires, name, value)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(domain, path, name) DO UPDATE SET
                        include_subdomains = excluded.include_subdomains,
                        secure = excluded.secure,
                        expires = excluded.expires,
                        value = excluded.value",
                )?;
                for c in &cookies {
                    stmt.execute(params![
                        c.id,
                        c.domain,
                        i64::from(c.include_subdomains),
                        c.path,
                        i64::from(c.secure),
                        c.expires,
                        c.name,
                        c.value,
                    ])?;
                    count += 1;
                }
            }
            tx.commit()?;
            Ok(count)
        })
        .await
    }

    pub async fn list_cookies(&self) -> CoreResult<Vec<CookieRecord>> {
        self.run_blocking(|conn| read_all_cookies(conn)).await
    }

    pub async fn clear_cookies(&self) -> CoreResult<()> {
        self.run_blocking(|conn| {
            conn.execute("DELETE FROM cookies", [])?;
            Ok(())
        })
        .await
    }

    pub fn list_debrid_accounts_sync(&self) -> CoreResult<Vec<DebridAccountRecord>> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| CoreError::Task("database mutex poisoned".to_string()))?;
        read_all_debrid_accounts(&guard)
    }

    pub async fn list_debrid_accounts(&self) -> CoreResult<Vec<DebridAccountRecord>> {
        self.run_blocking(|conn| read_all_debrid_accounts(conn))
            .await
    }

    pub async fn upsert_debrid_account(
        &self,
        input: DebridAccountInput,
        now_secs: i64,
    ) -> CoreResult<DebridAccountRecord> {
        let canonical = normalize_debrid_id(&input.provider).ok_or_else(|| {
            CoreError::InvalidInput(format!("unsupported debrid provider: {}", input.provider))
        })?;
        let trimmed_key = input.api_key.trim().to_string();
        if trimmed_key.is_empty() {
            return Err(CoreError::InvalidInput(
                "api_key cannot be empty".to_string(),
            ));
        }

        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            let id = uuid::Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO debrid_accounts (id, provider, api_key, enabled, priority, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(provider) DO UPDATE SET
                    api_key = excluded.api_key,
                    enabled = excluded.enabled,
                    priority = excluded.priority",
                params![
                    id,
                    canonical,
                    trimmed_key,
                    i64::from(input.enabled),
                    input.priority,
                    now_secs,
                ],
            )?;

            let setting_key = format!("{canonical}_key");
            if input.enabled {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![setting_key, trimmed_key],
                )?;
            } else {
                tx.execute("DELETE FROM settings WHERE key = ?1", params![setting_key])?;
            }

            let record = tx.query_row(
                "SELECT id, provider, api_key, enabled, priority, created_at
                 FROM debrid_accounts WHERE provider = ?1",
                params![canonical],
                |row| {
                    Ok(DebridAccountRecord {
                        id: row.get(0)?,
                        provider: row.get(1)?,
                        api_key: row.get(2)?,
                        enabled: row.get::<_, i64>(3)? != 0,
                        priority: row.get(4)?,
                        created_at: row.get(5)?,
                    })
                },
            )?;
            tx.commit()?;
            Ok(record)
        })
        .await
    }

    pub async fn delete_debrid_account(&self, id: String) -> CoreResult<bool> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            let provider: Option<String> = tx
                .query_row(
                    "SELECT provider FROM debrid_accounts WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(provider) = provider else {
                return Ok(false);
            };
            tx.execute("DELETE FROM debrid_accounts WHERE id = ?1", params![id])?;
            tx.execute(
                "DELETE FROM settings WHERE key = ?1",
                params![format!("{provider}_key")],
            )?;
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    pub async fn rotate_download_mirror(
        &self,
        download_id: String,
        url: String,
        total_bytes: Option<u64>,
        supports_range: bool,
        headers: Option<HashMap<String, String>>,
        mirrors: Vec<MirrorEntry>,
    ) -> CoreResult<()> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            let headers_json = headers
                .as_ref()
                .filter(|h| !h.is_empty())
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| CoreError::InvalidInput(e.to_string()))?;
            let mirror_urls_json = if mirrors.is_empty() {
                None
            } else {
                Some(
                    serde_json::to_string(&mirrors)
                        .map_err(|e| CoreError::InvalidInput(e.to_string()))?,
                )
            };

            let affected = tx.execute(
                "UPDATE downloads
                 SET url = ?2, total_bytes = ?3, supports_range = ?4, headers_json = ?5,
                     mirror_urls_json = ?6, downloaded_bytes = 0, error = NULL
                 WHERE id = ?1",
                params![
                    download_id,
                    url,
                    total_bytes.map(|v| v as i64),
                    i64::from(supports_range),
                    headers_json,
                    mirror_urls_json,
                ],
            )?;
            if affected == 0 {
                return Err(CoreError::NotFound(format!(
                    "download {download_id} not found"
                )));
            }
            tx.execute(
                "DELETE FROM chunks WHERE download_id = ?1",
                params![download_id],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn merge_grab_mirrors(
        &self,
        download_ids: Vec<String>,
    ) -> CoreResult<(Download, Vec<String>)> {
        let mut unique_ids = Vec::new();
        for id in download_ids {
            let trimmed = id.trim().to_string();
            if !trimmed.is_empty() && !unique_ids.contains(&trimmed) {
                unique_ids.push(trimmed);
            }
        }
        if unique_ids.len() < 2 {
            return Err(CoreError::InvalidInput(
                "at least two candidate download IDs are required to merge mirrors".to_string(),
            ));
        }

        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            let mut candidates: Vec<Download> = Vec::with_capacity(unique_ids.len());
            for id in &unique_ids {
                let dl = fetch_download_by_id(&tx, id)?
                    .ok_or_else(|| CoreError::NotFound(format!("download {id} not found")))?;
                if !matches!(
                    dl.status,
                    DownloadStatus::Grabbed
                        | DownloadStatus::Offline
                        | DownloadStatus::DebridFailed
                ) {
                    return Err(CoreError::InvalidState(format!(
                        "download {id} is not in LinkGrabber (status: {})",
                        dl.status.as_str()
                    )));
                }
                candidates.push(dl);
            }

            let target = candidates[0].clone();
            let mut merged_mirrors: Vec<MirrorEntry> = Vec::new();
            for cand in &candidates {
                if cand.mirrors.is_empty() {
                    let online = cand.status == DownloadStatus::Grabbed;
                    let entry = MirrorEntry {
                        url: cand.url.clone(),
                        resolved_url: if online { Some(cand.url.clone()) } else { None },
                        host: extract_mirror_host(&cand.url),
                        filename: Some(cand.filename.clone()),
                        total_bytes: cand.total_bytes,
                        supports_range: cand.supports_range,
                        online,
                        error: cand.error.clone(),
                        headers: cand.headers.clone(),
                        active: false,
                    };
                    if !merged_mirrors.iter().any(|m| m.url == entry.url) {
                        merged_mirrors.push(entry);
                    }
                } else {
                    for m in &cand.mirrors {
                        let mut clone = m.clone();
                        clone.active = false;
                        if !merged_mirrors
                            .iter()
                            .any(|existing| existing.url == clone.url)
                        {
                            merged_mirrors.push(clone);
                        }
                    }
                }
            }

            let active_idx = merged_mirrors.iter().position(|m| m.online).unwrap_or(0);
            let active_entry = merged_mirrors.remove(active_idx);
            merged_mirrors.insert(0, active_entry);
            for (idx, m) in merged_mirrors.iter_mut().enumerate() {
                m.active = idx == 0;
            }

            let primary = &merged_mirrors[0];
            let active_url = primary
                .resolved_url
                .clone()
                .unwrap_or_else(|| primary.url.clone());
            let active_status = if primary.online {
                DownloadStatus::Grabbed
            } else {
                target.status
            };
            let active_total = primary.total_bytes.or(target.total_bytes);
            let headers_json = primary
                .headers
                .as_ref()
                .filter(|h| !h.is_empty())
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| CoreError::InvalidInput(e.to_string()))?;
            let mirror_urls_json = serde_json::to_string(&merged_mirrors)
                .map_err(|e| CoreError::InvalidInput(e.to_string()))?;

            tx.execute(
                "UPDATE downloads
                 SET url = ?2, total_bytes = ?3, supports_range = ?4, status = ?5,
                     error = ?6, headers_json = ?7, mirror_urls_json = ?8
                 WHERE id = ?1",
                params![
                    target.id,
                    active_url,
                    active_total.map(|v| v as i64),
                    i64::from(primary.supports_range),
                    active_status.as_str(),
                    primary.error,
                    headers_json,
                    mirror_urls_json,
                ],
            )?;

            let mut absorbed_ids = Vec::new();
            let mut touched_packages = Vec::new();
            for cand in candidates.into_iter().skip(1) {
                tx.execute("DELETE FROM downloads WHERE id = ?1", params![cand.id])?;
                absorbed_ids.push(cand.id);
                if cand.package_id != target.package_id
                    && !touched_packages.contains(&cand.package_id)
                {
                    touched_packages.push(cand.package_id);
                }
            }

            for pkg_id in touched_packages {
                let remaining: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM downloads WHERE package_id = ?1",
                    params![pkg_id],
                    |row| row.get(0),
                )?;
                if remaining == 0 {
                    tx.execute("DELETE FROM packages WHERE id = ?1", params![pkg_id])?;
                }
            }

            let updated = fetch_download_by_id(&tx, &target.id)?
                .ok_or_else(|| CoreError::NotFound(format!("download {} not found", target.id)))?;
            tx.commit()?;
            Ok((updated, absorbed_ids))
        })
        .await
    }

    pub async fn split_grab_mirror(&self, download_id: String) -> CoreResult<PackageWithDownloads> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            let dl = fetch_download_by_id(&tx, &download_id)?
                .ok_or_else(|| CoreError::NotFound(format!("download {download_id} not found")))?;
            if !matches!(
                dl.status,
                DownloadStatus::Grabbed | DownloadStatus::Offline | DownloadStatus::DebridFailed
            ) {
                return Err(CoreError::InvalidState(format!(
                    "download {download_id} is not in LinkGrabber (status: {})",
                    dl.status.as_str()
                )));
            }
            if dl.mirrors.len() < 2 {
                return Err(CoreError::InvalidInput(
                    "download does not have multiple mirrors to split".to_string(),
                ));
            }

            let mut used_names = std::collections::HashSet::new();
            {
                let mut stmt = tx.prepare(
                    "SELECT filename FROM downloads WHERE package_id = ?1",
                )?;
                let rows = stmt.query_map(params![dl.package_id], |row| row.get::<_, String>(0))?;
                for row in rows {
                    used_names.insert(row?.to_lowercase());
                }
            }

            let active_idx = dl.mirrors.iter().position(|m| m.active).unwrap_or(0);
            let mut ordered = dl.mirrors.clone();
            let primary = ordered.remove(active_idx);

            let primary_url = primary
                .resolved_url
                .clone()
                .unwrap_or_else(|| primary.url.clone());
            let primary_status = if primary.online {
                DownloadStatus::Grabbed
            } else {
                dl.status
            };
            let primary_headers_json = primary
                .headers
                .as_ref()
                .filter(|h| !h.is_empty())
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| CoreError::InvalidInput(e.to_string()))?;

            tx.execute(
                "UPDATE downloads
                 SET url = ?2, total_bytes = ?3, supports_range = ?4, status = ?5,
                     error = ?6, headers_json = ?7, mirror_urls_json = NULL
                 WHERE id = ?1",
                params![
                    dl.id,
                    primary_url,
                    primary.total_bytes.or(dl.total_bytes).map(|v| v as i64),
                    i64::from(primary.supports_range),
                    primary_status.as_str(),
                    primary.error,
                    primary_headers_json,
                ],
            )?;

            {
                let mut insert_stmt = tx.prepare(
                    "INSERT INTO downloads (
                        id, package_id, url, filename, total_bytes, downloaded_bytes,
                        status, supports_range, error, created_at, headers_json,
                        is_media, media_formats_json, selected_format,
                        auto_extract, priority, disabled, mirror_urls_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8, ?9, ?10, 0, NULL, NULL, ?11, ?12, ?13, NULL)",
                )?;

                for (idx, mirror) in ordered.into_iter().enumerate() {
                    let base_name = mirror
                        .filename
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| dl.filename.clone());
                    let unique_name = dedupe_single_filename(&base_name, &mut used_names);
                    let m_url = mirror
                        .resolved_url
                        .clone()
                        .unwrap_or_else(|| mirror.url.clone());
                    let m_status = if mirror.online {
                        DownloadStatus::Grabbed
                    } else {
                        DownloadStatus::Offline
                    };
                    let m_headers_json = mirror
                        .headers
                        .as_ref()
                        .filter(|h| !h.is_empty())
                        .map(serde_json::to_string)
                        .transpose()
                        .map_err(|e| CoreError::InvalidInput(e.to_string()))?;

                    insert_stmt.execute(params![
                        uuid::Uuid::new_v4().to_string(),
                        dl.package_id,
                        m_url,
                        unique_name,
                        mirror.total_bytes.map(|v| v as i64),
                        m_status.as_str(),
                        i64::from(mirror.supports_range),
                        mirror.error,
                        dl.created_at + idx as i64 + 1,
                        m_headers_json,
                        i64::from(dl.auto_extract),
                        dl.priority.as_str(),
                        i64::from(dl.disabled),
                    ])?;
                }
            }

            let pkg_id = dl.package_id.clone();
            let pkg = fetch_package_with_downloads(&tx, &pkg_id)?
                .ok_or_else(|| CoreError::NotFound(format!("package {pkg_id} not found")))?;
            tx.commit()?;
            Ok(pkg)
        })
        .await
    }
}

fn sync_setting_debrid_key(
    tx: &rusqlite::Transaction<'_>,
    provider: &str,
    raw_key: &str,
    now_secs: i64,
) -> CoreResult<()> {
    let trimmed = raw_key.trim();
    let setting_key = format!("{provider}_key");
    if trimmed.is_empty() {
        tx.execute("DELETE FROM settings WHERE key = ?1", params![setting_key])?;
        tx.execute(
            "DELETE FROM debrid_accounts WHERE provider = ?1",
            params![provider],
        )?;
    } else {
        tx.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![setting_key, trimmed],
        )?;
        tx.execute(
            "INSERT INTO debrid_accounts (id, provider, api_key, enabled, priority, created_at)
             VALUES (?1, ?2, ?3, 1, 0, ?4)
             ON CONFLICT(provider) DO UPDATE SET api_key = excluded.api_key, enabled = 1",
            params![
                uuid::Uuid::new_v4().to_string(),
                provider,
                trimmed,
                now_secs
            ],
        )?;
    }
    Ok(())
}

fn read_all_debrid_accounts(conn: &Connection) -> CoreResult<Vec<DebridAccountRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, provider, api_key, enabled, priority, created_at
         FROM debrid_accounts
         ORDER BY priority DESC, created_at ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(DebridAccountRecord {
            id: row.get(0)?,
            provider: row.get(1)?,
            api_key: row.get(2)?,
            enabled: row.get::<_, i64>(3)? != 0,
            priority: row.get(4)?,
            created_at: row.get(5)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn fetch_download_by_id(conn: &Connection, id: &str) -> CoreResult<Option<Download>> {
    let dl = conn
        .query_row(
            "SELECT id, package_id, url, filename, total_bytes, downloaded_bytes,
                    status, supports_range, error, created_at, headers_json,
                    is_media, media_formats_json, selected_format,
                    auto_extract, priority, disabled, mirror_urls_json,
                    source_url, checksum_status
             FROM downloads WHERE id = ?1",
            params![id],
            row_to_download,
        )
        .optional()?;
    Ok(dl)
}

fn fetch_package_with_downloads(
    conn: &Connection,
    package_id: &str,
) -> CoreResult<Option<PackageWithDownloads>> {
    let pkg = conn
        .query_row(
            "SELECT id, name, save_dir, created_at, passwords_json FROM packages WHERE id = ?1",
            params![package_id],
            |row| {
                let pw_json: Option<String> = row.get(4)?;
                let explicit_passwords: Vec<String> = pw_json
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
                Ok(Package {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    save_dir: row.get(2)?,
                    created_at: row.get(3)?,
                    explicit_passwords,
                })
            },
        )
        .optional()?;
    let Some(package) = pkg else {
        return Ok(None);
    };
    let mut stmt = conn.prepare(
        "SELECT id, package_id, url, filename, total_bytes, downloaded_bytes,
                status, supports_range, error, created_at, headers_json,
                is_media, media_formats_json, selected_format,
                auto_extract, priority, disabled, mirror_urls_json,
                source_url, checksum_status
         FROM downloads
         WHERE package_id = ?1
         ORDER BY created_at ASC",
    )?;
    let rows = stmt.query_map(params![package.id], row_to_download)?;
    let mut downloads = Vec::new();
    for row in rows {
        downloads.push(row?);
    }
    Ok(Some(PackageWithDownloads { package, downloads }))
}

fn dedupe_single_filename(original: &str, used: &mut std::collections::HashSet<String>) -> String {
    if used.insert(original.to_lowercase()) {
        return original.to_string();
    }
    let (stem, ext) = match original.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s.to_string(), Some(e.to_string())),
        _ => (original.to_string(), None),
    };
    let mut counter = 1u32;
    loop {
        let candidate = match &ext {
            Some(e) => format!("{stem} ({counter}).{e}"),
            None => format!("{stem} ({counter})"),
        };
        if used.insert(candidate.to_lowercase()) {
            return candidate;
        }
        counter += 1;
    }
}

fn read_stored_settings(conn: &Connection) -> CoreResult<StoredSettings> {
    let mut stmt = conn.prepare("SELECT key, value FROM settings")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;

    let mut out = StoredSettings::default();
    for row in rows {
        let (k, v) = row?;
        match k.as_str() {
            "download_dir" => out.download_dir = Some(v),
            "incomplete_dir" => out.incomplete_dir = Some(v),
            "default_chunks" => out.default_chunks = v.parse::<usize>().ok().filter(|&n| n >= 1),
            "real_debrid_key" => out.real_debrid_key = Some(v),
            "torbox_key" => out.torbox_key = Some(v),
            "alldebrid_key" => out.alldebrid_key = Some(v),
            "premiumize_key" => out.premiumize_key = Some(v),
            "offcloud_key" => out.offcloud_key = Some(v),
            "debrid_link_key" => out.debrid_link_key = Some(v),
            "debrid_priority" => {
                let formatted = format_debrid_priority(&v);
                out.debrid_priority = if formatted.is_empty() {
                    DEFAULT_DEBRID_PRIORITY.to_string()
                } else {
                    formatted
                };
            }
            "debrid_no_free_fallback" => out.debrid_no_free_fallback = v == "true",
            "delete_after_extract" => out.delete_after_extract = v == "true",
            "delete_archives_after_extract" => {
                out.delete_archives_after_extract = v == "true";
            }
            "proxy_list" => out.proxy_list = v,
            "max_speed_kbps" => {
                if let Ok(kbps) = v.parse::<u64>() {
                    out.max_speed_kbps = kbps;
                }
            }
            "min_free_disk_mb" => {
                if let Ok(mb) = v.parse::<u64>() {
                    out.min_free_disk_mb = mb;
                }
            }
            "ytdlp_path" => out.ytdlp_path = Some(v),
            "ffmpeg_path" => out.ffmpeg_path = Some(v),
            "clipboard_watch" => out.clipboard_watch = v != "false",
            "enable_cnl" => out.enable_cnl = v == "true",
            "tls_profile" => {
                if let Ok(profile) = TlsProfile::from_str(&v) {
                    out.tls_profile = profile;
                }
            }
            "watch_dir" => {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    out.watch_dir = Some(trimmed.to_string());
                }
            }
            "watch_interval_secs" => {
                if let Ok(secs) = v.parse::<u64>() {
                    if secs >= 1 {
                        out.watch_interval_secs = secs;
                    }
                }
            }
            _ => {}
        }
    }
    if let Ok(accounts) = read_all_debrid_accounts(conn) {
        for acc in accounts {
            if !acc.enabled {
                continue;
            }
            match acc.provider.as_str() {
                "real_debrid" => out.real_debrid_key = Some(acc.api_key),
                "torbox" => out.torbox_key = Some(acc.api_key),
                "alldebrid" => out.alldebrid_key = Some(acc.api_key),
                "premiumize" => out.premiumize_key = Some(acc.api_key),
                "offcloud" => out.offcloud_key = Some(acc.api_key),
                "debrid_link" => out.debrid_link_key = Some(acc.api_key),
                _ => {}
            }
        }
    }
    Ok(out)
}

fn ensure_downloads_headers_column(conn: &Connection) -> CoreResult<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(downloads)")?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut existing = std::collections::HashSet::new();
    for col in cols {
        existing.insert(col?);
    }
    if !existing.contains("headers_json") {
        conn.execute("ALTER TABLE downloads ADD COLUMN headers_json TEXT", [])?;
    }
    if !existing.contains("is_media") {
        conn.execute(
            "ALTER TABLE downloads ADD COLUMN is_media INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !existing.contains("media_formats_json") {
        conn.execute(
            "ALTER TABLE downloads ADD COLUMN media_formats_json TEXT",
            [],
        )?;
    }
    if !existing.contains("selected_format") {
        conn.execute("ALTER TABLE downloads ADD COLUMN selected_format TEXT", [])?;
    }
    if !existing.contains("auto_extract") {
        conn.execute(
            "ALTER TABLE downloads ADD COLUMN auto_extract INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }
    if !existing.contains("priority") {
        conn.execute(
            "ALTER TABLE downloads ADD COLUMN priority TEXT NOT NULL DEFAULT 'normal'",
            [],
        )?;
    }
    if !existing.contains("disabled") {
        conn.execute(
            "ALTER TABLE downloads ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !existing.contains("mirror_urls_json") {
        conn.execute("ALTER TABLE downloads ADD COLUMN mirror_urls_json TEXT", [])?;
    }
    if !existing.contains("source_url") {
        conn.execute("ALTER TABLE downloads ADD COLUMN source_url TEXT", [])?;
    }
    if !existing.contains("checksum_status") {
        conn.execute("ALTER TABLE downloads ADD COLUMN checksum_status TEXT", [])?;
    }

    // Backfill debrid_accounts from legacy settings keys if not yet migrated.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    for (setting_key, provider) in [
        ("real_debrid_key", "real_debrid"),
        ("torbox_key", "torbox"),
        ("alldebrid_key", "alldebrid"),
        ("premiumize_key", "premiumize"),
        ("offcloud_key", "offcloud"),
        ("debrid_link_key", "debrid_link"),
    ] {
        let legacy: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![setting_key],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(key_val) = legacy
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            conn.execute(
                "INSERT OR IGNORE INTO debrid_accounts (id, provider, api_key, enabled, priority, created_at)
                 VALUES (?1, ?2, ?3, 1, 0, ?4)",
                params![uuid::Uuid::new_v4().to_string(), provider, key_val, now_secs],
            )?;
        }
    }

    let mut pkg_stmt = conn.prepare("PRAGMA table_info(packages)")?;
    let pkg_cols = pkg_stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut pkg_existing = std::collections::HashSet::new();
    for col in pkg_cols {
        pkg_existing.insert(col?);
    }
    if !pkg_existing.contains("passwords_json") {
        conn.execute("ALTER TABLE packages ADD COLUMN passwords_json TEXT", [])?;
    }

    let mut pw_stmt = conn.prepare("PRAGMA table_info(passwords)")?;
    let pw_cols = pw_stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut pw_existing = std::collections::HashSet::new();
    for col in pw_cols {
        pw_existing.insert(col?);
    }
    if !pw_existing.contains("last_used_at") {
        conn.execute("ALTER TABLE passwords ADD COLUMN last_used_at INTEGER", [])?;
    }

    Ok(())
}

fn read_all_cookies(conn: &Connection) -> CoreResult<Vec<CookieRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, domain, include_subdomains, path, secure, expires, name, value
         FROM cookies
         ORDER BY domain ASC, path ASC, name ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(CookieRecord {
            id: row.get(0)?,
            domain: row.get(1)?,
            include_subdomains: row.get::<_, i64>(2)? != 0,
            path: row.get(3)?,
            secure: row.get::<_, i64>(4)? != 0,
            expires: row.get(5)?,
            name: row.get(6)?,
            value: row.get(7)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn row_to_download(row: &rusqlite::Row<'_>) -> rusqlite::Result<Download> {
    let total_i64: Option<i64> = row.get(4)?;
    let downloaded_i64: i64 = row.get(5)?;
    let status_str: String = row.get(6)?;
    let supports_range_i64: i64 = row.get(7)?;
    let headers_json: Option<String> = row.get(10)?;
    let headers = headers_json.and_then(|s| serde_json::from_str(&s).ok());
    let is_media_i64: i64 = row.get(11)?;
    let media_formats_json: Option<String> = row.get(12)?;
    let media_formats: Vec<MediaFormatOption> = media_formats_json
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let selected_format: Option<String> = row.get(13)?;
    let auto_extract_i64: i64 = row.get(14)?;
    let priority_str: String = row.get(15)?;
    let disabled_i64: i64 = row.get(16)?;
    let mirror_urls_json: Option<String> = row.get(17)?;
    let mirrors: Vec<MirrorEntry> = mirror_urls_json
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let source_url: Option<String> = row.get(18)?;
    let checksum_status: Option<String> = row.get(19)?;

    let status = DownloadStatus::from_str(&status_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let priority = DownloadPriority::from_str(&priority_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(15, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(Download {
        id: row.get(0)?,
        package_id: row.get(1)?,
        url: row.get(2)?,
        source_url,
        filename: row.get(3)?,
        total_bytes: total_i64.map(|v| v.max(0) as u64),
        downloaded_bytes: downloaded_i64.max(0) as u64,
        status,
        supports_range: supports_range_i64 != 0,
        error: row.get(8)?,
        checksum_status,
        created_at: row.get(9)?,
        headers,
        is_media: is_media_i64 != 0,
        media_formats,
        selected_format,
        auto_extract: auto_extract_i64 != 0,
        priority,
        disabled: disabled_i64 != 0,
        mirrors,
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
struct StoredRuleBlob {
    #[serde(default)]
    conditions: RuleConditions,
    #[serde(default)]
    actions: RuleActions,
}

impl Database {
    pub async fn list_packagizer_rules(&self) -> CoreResult<Vec<PackagizerRule>> {
        self.run_blocking(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, enabled, priority, stop_on_match, rule_json, created_at
                 FROM packagizer_rules
                 ORDER BY priority DESC, created_at ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                let rule_json: String = row.get(5)?;
                let blob: StoredRuleBlob = serde_json::from_str(&rule_json).unwrap_or_default();
                Ok(PackagizerRule {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    enabled: row.get::<_, i64>(2)? != 0,
                    priority: row.get(3)?,
                    stop_on_match: row.get::<_, i64>(4)? != 0,
                    conditions: blob.conditions,
                    actions: blob.actions,
                    created_at: row.get(6)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn create_packagizer_rule(
        &self,
        input: PackagizerRuleInput,
        now_secs: i64,
    ) -> CoreResult<PackagizerRule> {
        validate_rule_input(&input)?;
        self.run_blocking(move |conn| {
            let rule = PackagizerRule {
                id: uuid::Uuid::new_v4().to_string(),
                name: input.name.trim().to_string(),
                enabled: input.enabled,
                priority: input.priority,
                stop_on_match: input.stop_on_match,
                conditions: input.conditions,
                actions: input.actions,
                created_at: now_secs,
            };
            let rule_json = serde_json::to_string(&StoredRuleBlob {
                conditions: rule.conditions.clone(),
                actions: rule.actions.clone(),
            })
            .map_err(|e| CoreError::InvalidInput(e.to_string()))?;

            conn.execute(
                "INSERT INTO packagizer_rules (id, name, enabled, priority, stop_on_match, rule_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    rule.id,
                    rule.name,
                    i64::from(rule.enabled),
                    rule.priority,
                    i64::from(rule.stop_on_match),
                    rule_json,
                    rule.created_at,
                ],
            )?;
            Ok(rule)
        })
        .await
    }

    pub async fn import_packagizer_rules(
        &self,
        inputs: Vec<PackagizerRuleInput>,
        replace: bool,
        now_secs: i64,
    ) -> CoreResult<Vec<PackagizerRule>> {
        for input in &inputs {
            validate_rule_input(input)?;
        }
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            if replace {
                tx.execute("DELETE FROM packagizer_rules", [])?;
            }
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO packagizer_rules (id, name, enabled, priority, stop_on_match, rule_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?;
                for (idx, input) in inputs.into_iter().enumerate() {
                    let rule_json = serde_json::to_string(&StoredRuleBlob {
                        conditions: input.conditions,
                        actions: input.actions,
                    })
                    .map_err(|e| CoreError::InvalidInput(e.to_string()))?;
                    stmt.execute(params![
                        uuid::Uuid::new_v4().to_string(),
                        input.name.trim(),
                        i64::from(input.enabled),
                        input.priority,
                        i64::from(input.stop_on_match),
                        rule_json,
                        now_secs + idx as i64,
                    ])?;
                }
            }
            tx.commit()?;

            let mut stmt = conn.prepare(
                "SELECT id, name, enabled, priority, stop_on_match, rule_json, created_at
                 FROM packagizer_rules
                 ORDER BY priority DESC, created_at ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                let rule_json: String = row.get(5)?;
                let blob: StoredRuleBlob = serde_json::from_str(&rule_json).unwrap_or_default();
                Ok(PackagizerRule {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    enabled: row.get::<_, i64>(2)? != 0,
                    priority: row.get(3)?,
                    stop_on_match: row.get::<_, i64>(4)? != 0,
                    conditions: blob.conditions,
                    actions: blob.actions,
                    created_at: row.get(6)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn update_packagizer_rule(
        &self,
        id: String,
        input: PackagizerRuleInput,
    ) -> CoreResult<PackagizerRule> {
        validate_rule_input(&input)?;
        self.run_blocking(move |conn| {
            let created_at: Option<i64> = conn
                .query_row(
                    "SELECT created_at FROM packagizer_rules WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(created_at) = created_at else {
                return Err(CoreError::NotFound(format!("rule {id} not found")));
            };

            let rule = PackagizerRule {
                id: id.clone(),
                name: input.name.trim().to_string(),
                enabled: input.enabled,
                priority: input.priority,
                stop_on_match: input.stop_on_match,
                conditions: input.conditions,
                actions: input.actions,
                created_at,
            };
            let rule_json = serde_json::to_string(&StoredRuleBlob {
                conditions: rule.conditions.clone(),
                actions: rule.actions.clone(),
            })
            .map_err(|e| CoreError::InvalidInput(e.to_string()))?;

            conn.execute(
                "UPDATE packagizer_rules
                 SET name = ?2, enabled = ?3, priority = ?4, stop_on_match = ?5, rule_json = ?6
                 WHERE id = ?1",
                params![
                    rule.id,
                    rule.name,
                    i64::from(rule.enabled),
                    rule.priority,
                    i64::from(rule.stop_on_match),
                    rule_json,
                ],
            )?;
            Ok(rule)
        })
        .await
    }

    pub async fn delete_packagizer_rule(&self, id: String) -> CoreResult<bool> {
        self.run_blocking(move |conn| {
            let affected =
                conn.execute("DELETE FROM packagizer_rules WHERE id = ?1", params![id])?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn list_hooks(&self) -> CoreResult<Vec<HookEntry>> {
        self.run_blocking(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, event, hook_type, target, enabled FROM hooks ORDER BY rowid ASC",
            )?;
            let rows = stmt.query_map([], row_to_hook)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn get_hook(&self, id: String) -> CoreResult<Option<HookEntry>> {
        self.run_blocking(move |conn| {
            let item = conn
                .query_row(
                    "SELECT id, name, event, hook_type, target, enabled FROM hooks WHERE id = ?1",
                    params![id],
                    row_to_hook,
                )
                .optional()?;
            Ok(item)
        })
        .await
    }

    pub async fn create_hook(&self, input: HookInput) -> CoreResult<HookEntry> {
        validate_hook_input(&input)?;
        self.run_blocking(move |conn| {
            let entry = HookEntry {
                id: uuid::Uuid::new_v4().to_string(),
                name: input.name.trim().to_string(),
                event: input.event,
                hook_type: input.hook_type,
                target: input.target.trim().to_string(),
                enabled: input.enabled,
            };
            conn.execute(
                "INSERT INTO hooks (id, name, event, hook_type, target, enabled)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    entry.id,
                    entry.name,
                    entry.event.as_str(),
                    entry.hook_type.as_str(),
                    entry.target,
                    i64::from(entry.enabled),
                ],
            )?;
            Ok(entry)
        })
        .await
    }

    pub async fn delete_hook(&self, id: String) -> CoreResult<bool> {
        self.run_blocking(move |conn| {
            let affected = conn.execute("DELETE FROM hooks WHERE id = ?1", params![id])?;
            Ok(affected > 0)
        })
        .await
    }
}

fn row_to_hook(row: &rusqlite::Row<'_>) -> rusqlite::Result<HookEntry> {
    let event_str: String = row.get(2)?;
    let type_str: String = row.get(3)?;
    let event = HookEvent::from_str(&event_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let hook_type = HookType::from_str(&type_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(HookEntry {
        id: row.get(0)?,
        name: row.get(1)?,
        event,
        hook_type,
        target: row.get(4)?,
        enabled: row.get::<_, i64>(5)? != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn passwords_list_respects_lru_ordering() {
        let db = Database::open(":memory:").unwrap();
        db.add_password("alpha".to_string()).await.unwrap();
        db.add_password("beta".to_string()).await.unwrap();
        db.add_password("gamma".to_string()).await.unwrap();

        let initial: Vec<String> = db
            .list_passwords()
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.password)
            .collect();
        assert_eq!(initial, vec!["alpha", "beta", "gamma"]);

        assert!(db
            .mark_password_used("beta".to_string(), 1000)
            .await
            .unwrap());
        let after_beta: Vec<String> = db
            .list_passwords()
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.password)
            .collect();
        assert_eq!(after_beta, vec!["beta", "alpha", "gamma"]);

        assert!(db
            .mark_password_used("gamma".to_string(), 2000)
            .await
            .unwrap());
        let after_gamma: Vec<String> = db
            .list_passwords()
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.password)
            .collect();
        assert_eq!(after_gamma, vec!["gamma", "beta", "alpha"]);
    }

    #[tokio::test]
    async fn settings_persist_tls_profile() {
        let db = Database::open(":memory:").unwrap();
        let initial = db.get_stored_settings().await.unwrap();
        assert_eq!(initial.tls_profile, TlsProfile::default_for_build());

        let updated = db
            .update_settings(SettingsUpdate {
                tls_profile: Some(TlsProfile::Firefox),
                ..SettingsUpdate::default()
            })
            .await
            .unwrap();
        assert_eq!(updated.tls_profile, TlsProfile::Firefox);

        let reloaded = db.get_stored_settings().await.unwrap();
        assert_eq!(reloaded.tls_profile, TlsProfile::Firefox);
    }
}
