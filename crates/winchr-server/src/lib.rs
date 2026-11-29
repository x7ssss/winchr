pub mod cnl;

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Component, PathBuf};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, oneshot, Mutex};
use tracing::{info, warn};
use url::Url;
use uuid::Uuid;
use winchr_core::{
    CoreEngine, CoreError, DebridAccountInput, DebridAccountView, Download, HookEntry,
    HookExecutionResult, HookInput, PackageWithDownloads, PackagizerEvaluation, PackagizerRule,
    PackagizerRuleInput, PasswordEntry, PluginInfo, SettingsUpdate, SettingsView, ToolsStatus,
};

#[derive(RustEmbed)]
#[folder = "../../ui"]
struct UiAssets;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub enable_cnl: bool,
    pub cnl_host: String,
    pub cnl_port: u16,
    pub api_token: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8080,
            enable_cnl: false,
            cnl_host: "127.0.0.1".to_string(),
            cnl_port: 9666,
            api_token: None,
        }
    }
}

pub struct AppState {
    pub engine: Arc<CoreEngine>,
    pub api_token: String,
    cnl_host: String,
    cnl_port: u16,
    cnl_control: Mutex<Option<(SocketAddr, oneshot::Sender<()>)>>,
}

impl AppState {
    pub fn with_engine(engine: Arc<CoreEngine>) -> Self {
        Self::from_config(engine, &ServerConfig::default())
    }

    pub fn from_config(engine: Arc<CoreEngine>, config: &ServerConfig) -> Self {
        Self {
            engine,
            api_token: resolve_session_token(config.api_token.as_deref()),
            cnl_host: config.cnl_host.clone(),
            cnl_port: config.cnl_port,
            cnl_control: Mutex::new(None),
        }
    }

    async fn spawn_cnl_listener(self: &Arc<Self>, listener: TcpListener) -> SocketAddr {
        let addr = listener
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], self.cnl_port)));
        let (tx, rx) = oneshot::channel::<()>();
        {
            let mut guard = self.cnl_control.lock().await;
            if let Some((_, old_tx)) = guard.take() {
                let _ = old_tx.send(());
            }
            *guard = Some((addr, tx));
        }
        let cnl_router = cnl::router(Arc::clone(self));
        tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, cnl_router)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await
            {
                warn!("Click'n'Load listener exited with error: {err}");
            }
        });
        addr
    }

    pub async fn start_cnl_if_needed(self: &Arc<Self>) -> Result<SocketAddr, CoreError> {
        {
            let guard = self.cnl_control.lock().await;
            if let Some((addr, _)) = guard.as_ref() {
                return Ok(*addr);
            }
        }
        let bind_addr = format!("{}:{}", self.cnl_host, self.cnl_port);
        let listener = TcpListener::bind(&bind_addr).await.map_err(|e| {
            CoreError::InvalidState(format!(
                "failed to bind Click'n'Load listener on {bind_addr}: {e}"
            ))
        })?;
        let addr = self.spawn_cnl_listener(listener).await;
        info!("Click'n'Load listener started on http://{addr}");
        Ok(addr)
    }

    pub async fn stop_cnl(&self) {
        let prev = {
            let mut guard = self.cnl_control.lock().await;
            guard.take()
        };
        if let Some((addr, tx)) = prev {
            let _ = tx.send(());
            info!("Click'n'Load listener stopped on http://{addr}");
        }
    }
}

pub const SESSION_TOKEN_FILENAME: &str = "session.token";

pub fn session_token_path(config_dir: &std::path::Path) -> PathBuf {
    config_dir.join(SESSION_TOKEN_FILENAME)
}

struct SessionTokenGuard(Option<PathBuf>);

impl SessionTokenGuard {
    fn cleanup(&self) {
        if let Some(ref path) = self.0 {
            remove_session_token_file(path);
        }
    }
}

impl Drop for SessionTokenGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

pub struct BoundServer {
    pub addr: SocketAddr,
    pub cnl_addr: Option<SocketAddr>,
    pub api_token: String,
    token_guard: SessionTokenGuard,
    listener: TcpListener,
    router: Router,
    state: Arc<AppState>,
}

impl BoundServer {
    pub fn api_token(&self) -> &str {
        &self.api_token
    }

    pub fn session_token_path(&self) -> Option<&std::path::Path> {
        self.token_guard.0.as_deref()
    }

    pub async fn serve<F>(self, shutdown: F) -> std::io::Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let BoundServer {
            token_guard,
            listener,
            router,
            state,
            ..
        } = self;

        let state_for_shutdown = Arc::clone(&state);
        let token_path_for_shutdown = token_guard.0.clone();
        let res = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                shutdown.await;
                state_for_shutdown.stop_cnl().await;
                if let Some(ref path) = token_path_for_shutdown {
                    remove_session_token_file(path);
                }
            })
            .await;

        token_guard.cleanup();
        res
    }
}

pub async fn bind(engine: Arc<CoreEngine>, config: ServerConfig) -> std::io::Result<BoundServer> {
    let bind_addr = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&bind_addr).await?;
    let addr = listener.local_addr()?;

    let session_token_file = engine.config_dir().map(|dir| session_token_path(&dir));
    engine.start_folder_watch();
    let want_cnl = config.enable_cnl || engine.is_cnl_enabled();
    let state = Arc::new(AppState::from_config(engine, &config));
    let api_token = state.api_token.clone();
    if let Some(ref path) = session_token_file {
        write_session_token_file(path, &api_token)?;
    }
    let token_guard = SessionTokenGuard(session_token_file);
    let router = build_router(Arc::clone(&state));

    let cnl_addr = if want_cnl {
        let cnl_bind = format!("{}:{}", config.cnl_host, config.cnl_port);
        match TcpListener::bind(&cnl_bind).await {
            Ok(l) => {
                let actual = state.spawn_cnl_listener(l).await;
                info!("Click'n'Load listener bound on http://{actual}");
                Some(actual)
            }
            Err(err) => {
                warn!("failed to bind Click'n'Load listener on {cnl_bind}: {err}");
                None
            }
        }
    } else {
        None
    };

    Ok(BoundServer {
        addr,
        cnl_addr,
        api_token,
        token_guard,
        listener,
        router,
        state,
    })
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/packages", get(get_packages))
        .route("/api/auth/check", get(get_auth_check))
        .route("/api/grab", post(post_grab))
        .route("/api/grab/container", post(post_grab_container))
        .route("/api/grab/mirrors/merge", post(post_merge_mirrors))
        .route("/api/grab/mirrors/split", post(post_split_mirror))
        .route("/api/cnl/forward", post(post_cnl_forward))
        .route("/api/downloads/{id}/start", post(post_start_download))
        .route("/api/downloads/{id}/pause", post(post_pause_download))
        .route("/api/downloads/{id}/remove", post(post_remove_download))
        .route("/api/settings", get(get_settings).post(post_settings))
        .route(
            "/api/debrid/accounts",
            get(get_debrid_accounts).post(post_debrid_account),
        )
        .route("/api/debrid/accounts/{id}", delete(delete_debrid_account))
        .route("/api/cookies/import", post(post_import_cookies))
        .route("/api/cookies", delete(delete_cookies))
        .route("/api/passwords", get(get_passwords).post(post_password))
        .route("/api/passwords/{id}", delete(delete_password))
        .route("/api/rules", get(get_rules).post(post_rule))
        .route("/api/rules/import", post(post_import_rules))
        .route("/api/rules/test", post(post_test_rules))
        .route("/api/rules/{id}", put(put_rule).delete(delete_rule))
        .route("/api/hooks", get(get_hooks).post(post_hook))
        .route("/api/hooks/{id}", delete(delete_hook))
        .route("/api/hooks/{id}/test", post(post_test_hook))
        .route("/api/plugins", get(get_plugins))
        .route("/api/plugins/reload", post(post_reload_plugins))
        .route("/api/plugins/install", post(post_install_plugin))
        .route("/api/plugins/{filename}", delete(delete_plugin))
        .route("/api/tools", get(get_tools))
        .route("/api/ws", get(ws_handler))
        .fallback(static_fallback)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            api_security_middleware,
        ))
        .with_state(state)
}

fn resolve_session_token(config_token: Option<&str>) -> String {
    if let Some(t) = config_token.map(str::trim).filter(|s| !s.is_empty()) {
        return t.to_string();
    }
    if let Ok(env_t) = std::env::var("WINCHR_API_TOKEN") {
        let trimmed = env_t.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    format!(
        "{:032x}{:032x}",
        Uuid::new_v4().as_u128(),
        Uuid::new_v4().as_u128()
    )
}

fn write_session_token_file(path: &std::path::Path, token: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(token.as_bytes())?;
        file.sync_all()?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(not(unix))]
    {
        std::fs::write(path, token)?;
    }

    Ok(())
}

fn remove_session_token_file(path: &std::path::Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            warn!(
                "failed to remove session token file {}: {err}",
                path.display()
            );
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_extension_origin(origin: &str) -> bool {
    let Ok(parsed) = Url::parse(origin.trim()) else {
        return false;
    };
    matches!(parsed.scheme(), "chrome-extension" | "moz-extension")
        && parsed.host_str().map(|h| !h.is_empty()).unwrap_or(false)
}

fn origin_matches_host(origin_or_referer: &str, host_hdr: Option<&str>) -> bool {
    let trimmed = origin_or_referer.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(parsed_origin) = Url::parse(trimmed) else {
        return false;
    };
    if parsed_origin.scheme() != "http" && parsed_origin.scheme() != "https" {
        return false;
    }
    let Some(raw_host) = host_hdr.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let expected_url_str = format!("{}://{raw_host}", parsed_origin.scheme());
    let Ok(parsed_host) = Url::parse(&expected_url_str) else {
        return false;
    };

    let (Some(o_host), Some(e_host)) = (parsed_origin.host_str(), parsed_host.host_str()) else {
        return false;
    };
    o_host.eq_ignore_ascii_case(e_host)
        && parsed_origin.port_or_known_default() == parsed_host.port_or_known_default()
}

fn extract_bearer_token(req: &Request) -> Option<String> {
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?;
    let trimmed = auth.trim();
    if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        let tok = trimmed[7..].trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

fn extract_request_token(req: &Request) -> Option<String> {
    if let Some(bearer) = extract_bearer_token(req) {
        return Some(bearer);
    }

    if let Some(custom) = req
        .headers()
        .get("x-winchr-token")
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if req.uri().path() == "/api/ws" {
        if let Some(query) = req.uri().query() {
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "token" && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }

    None
}

fn attach_extension_cors(headers: &mut HeaderMap, origin: &str) {
    if let Ok(origin_val) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
}

async fn api_security_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_api_path = path == "/api" || path.starts_with("/api/");
    if !is_api_path {
        return next.run(req).await;
    }

    let host_hdr = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());
    let origin_hdr = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .map(str::to_string);
    let is_ext_origin = origin_hdr
        .as_deref()
        .map(is_extension_origin)
        .unwrap_or(false);

    if req.method() == Method::OPTIONS && is_ext_origin {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        let headers = resp.headers_mut();
        if let Some(ref origin) = origin_hdr {
            attach_extension_cors(headers, origin);
        }
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type, X-Winchr-Token"),
        );
        return resp;
    }

    if let Some(sec_fetch) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        if sec_fetch.trim().eq_ignore_ascii_case("cross-site") && !is_ext_origin {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "forbidden: cross-site request rejected".to_string(),
                }),
            )
                .into_response();
        }
    }

    if let Some(ref origin) = origin_hdr {
        if is_ext_origin {
            let valid_bearer = extract_bearer_token(&req)
                .map(|tok| constant_time_eq(tok.as_bytes(), state.api_token.as_bytes()))
                .unwrap_or(false);
            if !valid_bearer {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(ErrorResponse {
                        error: "unauthorized: valid Bearer token required for extension origin"
                            .to_string(),
                    }),
                )
                    .into_response();
            }
        } else if !origin_matches_host(origin, host_hdr) {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "forbidden: cross-origin request rejected".to_string(),
                }),
            )
                .into_response();
        }
    } else if req.method() != Method::GET
        && req.method() != Method::HEAD
        && req.method() != Method::OPTIONS
    {
        if let Some(referer) = req
            .headers()
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
        {
            if !origin_matches_host(referer, host_hdr) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: "forbidden: cross-origin referer rejected".to_string(),
                    }),
                )
                    .into_response();
            }
        }
    }

    if req.method() != Method::OPTIONS {
        let valid = extract_request_token(&req)
            .map(|tok| constant_time_eq(tok.as_bytes(), state.api_token.as_bytes()))
            .unwrap_or(false);
        if !valid {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "unauthorized: valid session token required".to_string(),
                }),
            )
                .into_response();
        }
    }

    let mut resp = next.run(req).await;
    if is_ext_origin {
        if let Some(ref origin) = origin_hdr {
            attach_extension_cors(resp.headers_mut(), origin);
        }
    }
    resp
}

#[derive(Debug, Deserialize)]
pub struct GrabRequest {
    pub urls: Vec<String>,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub save_dir: Option<String>,
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default)]
    pub media: bool,
    #[serde(default)]
    pub passwords: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct StartDownloadRequest {
    #[serde(default)]
    format_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct OkResponse {
    ok: bool,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

struct ApiError(CoreError);

impl From<CoreError> for ApiError {
    fn from(err: CoreError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            CoreError::NotFound(_) => StatusCode::NOT_FOUND,
            CoreError::InvalidInput(_) | CoreError::Url(_) => StatusCode::BAD_REQUEST,
            CoreError::InvalidState(_) => StatusCode::CONFLICT,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = Json(ErrorResponse {
            error: self.0.to_string(),
        });
        (status, body).into_response()
    }
}

async fn get_auth_check() -> Json<OkResponse> {
    Json(OkResponse { ok: true })
}

async fn get_packages(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<PackageWithDownloads>>, ApiError> {
    let packages = state.engine.list_packages().await?;
    Ok(Json(packages))
}

async fn post_grab(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<GrabRequest>,
) -> Result<(StatusCode, Json<PackageWithDownloads>), ApiError> {
    if let Some(ref dir) = payload.save_dir {
        if std::path::Path::new(dir.trim())
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(CoreError::InvalidInput(
                "save_dir cannot contain parent directory traversal (..)".to_string(),
            )
            .into());
        }
    }
    let package = state
        .engine
        .grab_urls_with_full_options(
            payload.urls,
            payload.package_name,
            payload.save_dir,
            payload.auto_start,
            payload.media,
            payload.passwords,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(package)))
}

async fn post_start_download(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<OkResponse>, ApiError> {
    let format_id = if body.is_empty() {
        None
    } else {
        let req: StartDownloadRequest = serde_json::from_slice(&body)
            .map_err(|e| CoreError::InvalidInput(format!("invalid start payload: {e}")))?;
        req.format_id
    };
    state
        .engine
        .start_download_with_format(&id, format_id)
        .await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn post_pause_download(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    state.engine.pause_download(&id).await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn post_remove_download(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    state.engine.remove_download(&id).await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn get_settings(State(state): State<Arc<AppState>>) -> Result<Json<SettingsView>, ApiError> {
    let view = state.engine.get_settings().await?;
    Ok(Json(view))
}

async fn post_settings(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<SettingsUpdate>,
) -> Result<Json<SettingsView>, ApiError> {
    if let Some(enable_cnl) = payload.enable_cnl {
        if enable_cnl {
            state.start_cnl_if_needed().await?;
        } else {
            state.stop_cnl().await;
        }
    }
    let view = state.engine.update_settings(payload).await?;
    Ok(Json(view))
}

async fn get_debrid_accounts(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<DebridAccountView>>, ApiError> {
    let accounts = state.engine.list_debrid_accounts().await?;
    Ok(Json(accounts))
}

async fn post_debrid_account(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<DebridAccountInput>,
) -> Result<(StatusCode, Json<DebridAccountView>), ApiError> {
    let account = state.engine.upsert_debrid_account(payload).await?;
    Ok((StatusCode::CREATED, Json(account)))
}

async fn delete_debrid_account(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    let removed = state.engine.delete_debrid_account(&id).await?;
    if !removed {
        return Err(CoreError::NotFound(format!("debrid account {id} not found")).into());
    }
    Ok(Json(OkResponse { ok: true }))
}

#[derive(Debug, Deserialize)]
struct MergeMirrorsRequest {
    download_ids: Vec<String>,
}

async fn post_merge_mirrors(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<MergeMirrorsRequest>,
) -> Result<Json<Download>, ApiError> {
    let merged = state
        .engine
        .merge_grab_mirrors(payload.download_ids)
        .await?;
    Ok(Json(merged))
}

#[derive(Debug, Deserialize)]
struct SplitMirrorRequest {
    download_id: String,
}

async fn post_split_mirror(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<SplitMirrorRequest>,
) -> Result<Json<PackageWithDownloads>, ApiError> {
    let pkg = state.engine.split_grab_mirror(&payload.download_id).await?;
    Ok(Json(pkg))
}

#[derive(Debug, Deserialize)]
struct CookiesJsonPayload {
    content: String,
}

#[derive(Debug, Serialize)]
struct CookiesImportResponse {
    imported: usize,
    total: usize,
}

#[derive(Debug, Serialize)]
struct CookiesClearResponse {
    ok: bool,
    total: usize,
}

async fn post_import_cookies(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<CookiesImportResponse>, ApiError> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("application/json"))
        .unwrap_or(false);

    let raw_text = if is_json {
        let parsed: CookiesJsonPayload = serde_json::from_slice(&body)
            .map_err(|e| CoreError::InvalidInput(format!("invalid JSON cookies payload: {e}")))?;
        parsed.content
    } else {
        String::from_utf8(body.to_vec()).map_err(|e| {
            CoreError::InvalidInput(format!("cookies payload is not valid UTF-8: {e}"))
        })?
    };

    let imported = state.engine.import_cookies(&raw_text).await?;
    let total = state.engine.cookies_count();
    Ok(Json(CookiesImportResponse { imported, total }))
}

async fn delete_cookies(
    State(state): State<Arc<AppState>>,
) -> Result<Json<CookiesClearResponse>, ApiError> {
    state.engine.clear_cookies().await?;
    Ok(Json(CookiesClearResponse { ok: true, total: 0 }))
}

async fn get_passwords(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<PasswordEntry>>, ApiError> {
    let passwords = state.engine.list_passwords().await?;
    Ok(Json(passwords))
}

#[derive(Debug, Deserialize)]
struct AddPasswordRequest {
    password: String,
}

async fn post_password(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<AddPasswordRequest>,
) -> Result<(StatusCode, Json<PasswordEntry>), ApiError> {
    let entry = state.engine.add_password(payload.password).await?;
    Ok((StatusCode::CREATED, Json(entry)))
}

async fn delete_password(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    let removed = state.engine.remove_password(&id).await?;
    if !removed {
        return Err(CoreError::NotFound(format!("password {id} not found")).into());
    }
    Ok(Json(OkResponse { ok: true }))
}

async fn get_plugins(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<PluginInfo>>, ApiError> {
    Ok(Json(state.engine.list_plugins()))
}

#[derive(Debug, Serialize)]
struct ReloadPluginsResponse {
    reloaded: usize,
    plugins: Vec<PluginInfo>,
}

async fn post_reload_plugins(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ReloadPluginsResponse>, ApiError> {
    let reloaded = state.engine.reload_plugins()?;
    let plugins = state.engine.list_plugins();
    Ok(Json(ReloadPluginsResponse { reloaded, plugins }))
}

#[derive(Debug, Deserialize)]
struct InstallPluginRequest {
    url: String,
}

async fn post_install_plugin(
    State(state): State<Arc<AppState>>,
    Json(req): Json<InstallPluginRequest>,
) -> Result<(StatusCode, Json<PluginInfo>), ApiError> {
    let installed = state.engine.install_plugin_from_url(&req.url).await?;
    Ok((StatusCode::CREATED, Json(installed)))
}

async fn delete_plugin(
    State(state): State<Arc<AppState>>,
    Path(filename): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    let removed = state.engine.delete_plugin(&filename)?;
    if !removed {
        return Err(CoreError::NotFound(format!("plugin {filename} not found")).into());
    }
    Ok(Json(OkResponse { ok: true }))
}

async fn get_tools(State(state): State<Arc<AppState>>) -> Result<Json<ToolsStatus>, ApiError> {
    let tools = state.engine.detect_tools().await?;
    Ok(Json(tools))
}

#[derive(Debug, Deserialize)]
struct ContainerJsonRequest {
    #[serde(default)]
    filename: Option<String>,
    content: String,
}

async fn post_grab_container(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<PackageWithDownloads>), ApiError> {
    if body.len() > 8 * 1024 * 1024 {
        return Err(
            CoreError::InvalidInput("container payload exceeded 8 MiB limit".to_string()).into(),
        );
    }

    let mut filename_hint = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if filename_hint.is_none() {
        if let Some(q) = uri.query() {
            for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                if k == "filename" && !v.trim().is_empty() {
                    filename_hint = Some(v.trim().to_string());
                    break;
                }
            }
        }
    }

    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("application/json"))
        .unwrap_or(false);

    let raw_bytes = if is_json {
        let req: ContainerJsonRequest = serde_json::from_slice(&body)
            .map_err(|e| CoreError::InvalidInput(format!("invalid JSON container payload: {e}")))?;
        if filename_hint.is_none() {
            filename_hint = req.filename;
        }
        req.content.into_bytes()
    } else {
        body.to_vec()
    };

    let package = state
        .engine
        .grab_container(&raw_bytes, filename_hint.as_deref(), false)
        .await?;
    Ok((StatusCode::CREATED, Json(package)))
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CnlPasswordsInput {
    List(Vec<String>),
    Text(String),
}

impl CnlPasswordsInput {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::List(items) => items
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            Self::Text(text) => text
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct CnlForwardRequest {
    crypted: String,
    jk: String,
    #[serde(default)]
    passwords: Option<CnlPasswordsInput>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    package: Option<String>,
}

async fn post_cnl_forward(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CnlForwardRequest>,
) -> Result<(StatusCode, Json<PackageWithDownloads>), ApiError> {
    if payload.crypted.len() > 1024 * 1024 || payload.jk.len() > 256 * 1024 {
        return Err(CoreError::InvalidInput("CNL payload exceeded size limit".to_string()).into());
    }
    let passwords = payload
        .passwords
        .map(CnlPasswordsInput::into_vec)
        .unwrap_or_default();
    let source_or_pkg = payload
        .package
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            payload
                .source
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let package = cnl::decrypt_and_grab_cnl(
        &state.engine,
        &payload.crypted,
        &payload.jk,
        source_or_pkg,
        passwords,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(package)))
}

async fn get_rules(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<PackagizerRule>>, ApiError> {
    let rules = state.engine.list_rules().await?;
    Ok(Json(rules))
}

async fn post_rule(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PackagizerRuleInput>,
) -> Result<(StatusCode, Json<PackagizerRule>), ApiError> {
    let rule = state.engine.create_rule(payload).await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

#[derive(Debug, Deserialize)]
struct ImportRulesRequest {
    rules: Vec<PackagizerRuleInput>,
    #[serde(default)]
    replace: bool,
}

async fn post_import_rules(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> Result<Json<Vec<PackagizerRule>>, ApiError> {
    let (inputs, replace) = if let Ok(wrapped) = serde_json::from_slice::<ImportRulesRequest>(&body)
    {
        (wrapped.rules, wrapped.replace)
    } else {
        let direct: Vec<PackagizerRuleInput> = serde_json::from_slice(&body)
            .map_err(|e| CoreError::InvalidInput(format!("invalid rules JSON: {e}")))?;
        (direct, false)
    };
    let rules = state.engine.import_rules(inputs, replace).await?;
    Ok(Json(rules))
}

async fn put_rule(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(payload): Json<PackagizerRuleInput>,
) -> Result<Json<PackagizerRule>, ApiError> {
    let updated = state.engine.update_rule(&id, payload).await?;
    Ok(Json(updated))
}

async fn delete_rule(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    let removed = state.engine.delete_rule(&id).await?;
    if !removed {
        return Err(CoreError::NotFound(format!("rule {id} not found")).into());
    }
    Ok(Json(OkResponse { ok: true }))
}

#[derive(Debug, Deserialize)]
struct TestRuleRequest {
    url: String,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    size_bytes: Option<u64>,
}

async fn post_test_rules(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<TestRuleRequest>,
) -> Result<Json<PackagizerEvaluation>, ApiError> {
    let eval = state
        .engine
        .test_rules(
            &payload.url,
            payload.filename.as_deref(),
            payload.size_bytes,
        )
        .await?;
    Ok(Json(eval))
}

async fn get_hooks(State(state): State<Arc<AppState>>) -> Result<Json<Vec<HookEntry>>, ApiError> {
    let hooks = state.engine.list_hooks().await?;
    Ok(Json(hooks))
}

async fn post_hook(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<HookInput>,
) -> Result<(StatusCode, Json<HookEntry>), ApiError> {
    let hook = state.engine.create_hook(payload).await?;
    Ok((StatusCode::CREATED, Json(hook)))
}

async fn delete_hook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    let removed = state.engine.delete_hook(&id).await?;
    if !removed {
        return Err(CoreError::NotFound(format!("hook {id} not found")).into());
    }
    Ok(Json(OkResponse { ok: true }))
}

async fn post_test_hook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<HookExecutionResult>, ApiError> {
    let res = state.engine.test_hook(&id).await?;
    Ok(Json(res))
}

async fn ws_handler(State(state): State<Arc<AppState>>, ws: WebSocketUpgrade) -> Response {
    let rx = state.engine.subscribe();
    ws.on_upgrade(move |socket| handle_ws_socket(socket, rx))
}

async fn handle_ws_socket(
    mut socket: WebSocket,
    mut rx: broadcast::Receiver<winchr_core::ProgressEvent>,
) {
    loop {
        tokio::select! {
            recv_res = rx.recv() => {
                match recv_res {
                    Ok(event) => {
                        let Ok(json) = serde_json::to_string(&event) else {
                            continue;
                        };
                        if socket.send(Message::Text(json.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!("websocket client lagged behind by {skipped} events");
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        break;
                    }
                }
            }
            ws_msg = socket.next() => {
                match ws_msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}

async fn static_fallback(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let raw_path = uri.path();
    if raw_path.starts_with("/api/") || raw_path == "/api" {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "endpoint not found".to_string(),
            }),
        )
            .into_response();
    }

    let trimmed = raw_path.trim_start_matches('/');
    let asset_path = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    match UiAssets::get(asset_path) {
        Some(content) => {
            if asset_path == "index.html" {
                let raw_html = String::from_utf8_lossy(&content.data);
                let escaped_token = escape_html_attr(&state.api_token);
                let meta_placeholder =
                    "<meta name=\"winchr-token\" content=\"__WINCHR_API_TOKEN__\"";
                let meta_replacement =
                    format!("<meta name=\"winchr-token\" content=\"{escaped_token}\"");
                let injected = raw_html.replacen(meta_placeholder, &meta_replacement, 1);
                let mut resp = Response::new(axum::body::Body::from(injected));
                let headers = resp.headers_mut();
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
                headers.insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                );
                headers.insert(
                    header::REFERRER_POLICY,
                    HeaderValue::from_static("no-referrer"),
                );
                return resp;
            }
            let mut resp = Response::new(axum::body::Body::from(content.data.into_owned()));
            let mime = mime_for_path(asset_path);
            resp.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
            resp
        }
        None => (StatusCode::NOT_FOUND, "Not Found").into_response(),
    }
}

fn escape_html_attr(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn mime_for_path(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("json") => "application/json; charset=utf-8",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}
