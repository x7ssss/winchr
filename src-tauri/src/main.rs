#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::menu::{CheckMenuItem, CheckMenuItemBuilder, MenuBuilder, MenuItem, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::oneshot;
use tracing::{info, warn};
use url::Url;
use winchr_core::{CoreConfig, CoreEngine};
use winchr_server::ServerConfig;

const MAIN_TRAY_ID: &str = "main-tray";

struct DesktopAppState {
    runtime: Arc<tokio::runtime::Runtime>,
    engine: Arc<CoreEngine>,
    server_url: Url,
    tray_show_item: Arc<Mutex<Option<MenuItem<tauri::Wry>>>>,
    stop_watcher: Arc<AtomicBool>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    server_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn should_disable_dmabuf_renderer(
    wayland_display: Option<&str>,
    dmabuf_env: Option<&str>,
    has_nvidia_device: bool,
) -> bool {
    wayland_display
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        && dmabuf_env.is_none()
        && has_nvidia_device
}

#[cfg(target_os = "linux")]
fn apply_wayland_nvidia_guard() {
    let wayland = std::env::var("WAYLAND_DISPLAY").ok();
    let dmabuf = std::env::var("WEBKIT_DISABLE_DMABUF_RENDERER").ok();
    let has_nvidia = std::path::Path::new("/dev/nvidia0").exists()
        || std::path::Path::new("/proc/driver/nvidia").exists();
    if should_disable_dmabuf_renderer(wayland.as_deref(), dmabuf.as_deref(), has_nvidia) {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
}

fn ensure_main_window(
    app_handle: &tauri::AppHandle,
    server_url: &Url,
    show_item: Option<&MenuItem<tauri::Wry>>,
) {
    if let Some(win) = app_handle.get_webview_window("main") {
        if win.is_minimized().unwrap_or(false) {
            let _ = win.unminimize();
        }
        let _ = win.show();
        let _ = win.set_focus();
        if let Some(item) = show_item {
            let _ = item.set_text("Hide to Tray");
        }
        return;
    }

    match WebviewWindowBuilder::new(app_handle, "main", WebviewUrl::External(server_url.clone()))
        .title("winchr")
        .inner_size(1000.0, 680.0)
        .min_inner_size(760.0, 500.0)
        .maximized(false)
        .center()
        .build()
    {
        Ok(win) => {
            let _ = win.show();
            let _ = win.set_focus();
            if let Some(item) = show_item {
                let _ = item.set_text("Hide to Tray");
            }
        }
        Err(err) => warn!("failed recreating main WebView window: {err}"),
    }
}

fn update_tray_window_label(slot: &Arc<Mutex<Option<MenuItem<tauri::Wry>>>>, label: &str) {
    if let Ok(guard) = slot.lock() {
        if let Some(ref item) = *guard {
            let _ = item.set_text(label);
        }
    }
}

fn remove_main_tray(app_handle: &tauri::AppHandle) {
    if let Some(tray) = app_handle.tray_by_id(MAIN_TRAY_ID) {
        let _ = tray.set_visible(false);
    }
    if let Some(tray) = app_handle.remove_tray_by_id(MAIN_TRAY_ID) {
        drop(tray);
    }
}

fn validate_external_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err("only http:// and https:// URLs are allowed".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
        return Err("only http:// and https:// URLs with a valid host are allowed".to_string());
    }
    Ok(parsed.into())
}

#[cfg(target_os = "windows")]
fn launch_system_browser(url: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let safe = url.replace('"', "%22");
    std::process::Command::new("cmd")
        .creation_flags(CREATE_NO_WINDOW)
        .raw_arg(format!("/C start \"\" \"{safe}\""))
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("failed to launch system browser: {e}"))
}

#[cfg(target_os = "macos")]
fn launch_system_browser(url: &str) -> Result<(), String> {
    std::process::Command::new("open")
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("failed to launch system browser: {e}"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn launch_system_browser(url: &str) -> Result<(), String> {
    std::process::Command::new("xdg-open")
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("failed to launch system browser: {e}"))
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let validated = validate_external_url(&url)?;
    launch_system_browser(&validated)
}

fn main() {
    #[cfg(target_os = "linux")]
    apply_wayland_nvidia_guard();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let allow_exit = Arc::new(AtomicBool::new(false));
    let tray_show_item: Arc<Mutex<Option<MenuItem<tauri::Wry>>>> = Arc::new(Mutex::new(None));

    let allow_exit_for_quit = Arc::clone(&allow_exit);
    let show_item_slot_setup = Arc::clone(&tray_show_item);
    let show_item_slot_win = Arc::clone(&tray_show_item);
    let show_item_slot_click = Arc::clone(&tray_show_item);

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(state) = app.try_state::<DesktopAppState>() {
                let item_guard = state.tray_show_item.lock().ok();
                let item_ref = item_guard.as_ref().and_then(|g| g.as_ref());
                ensure_main_window(app, &state.server_url, item_ref);
            } else if let Some(win) = app.get_webview_window("main") {
                if win.is_minimized().unwrap_or(false) {
                    let _ = win.unminimize();
                }
                let _ = win.show();
                let _ = win.set_focus();
            }
        }))
        .setup(move |app| {
            let runtime = Arc::new(
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?,
            );

            let engine = Arc::new(CoreEngine::new(CoreConfig::default())?);
            if let Err(err) = engine.install_starter_plugins() {
                warn!("failed installing starter plugins: {err}");
            }

            let bound = runtime.block_on(winchr_server::bind(
                Arc::clone(&engine),
                ServerConfig {
                    host: "127.0.0.1".to_string(),
                    port: 0,
                    enable_cnl: false,
                    ..ServerConfig::default()
                },
            ))?;

            let bound_addr = bound.addr;
            let api_token = bound.api_token().to_string();
            let server_url = Url::parse(&format!("http://{bound_addr}"))?;
            info!("winchr desktop backend listening on {server_url}");

            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            let server_handle = runtime.spawn(async move {
                let _ = bound
                    .serve(async move {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });

            let stop_watcher = Arc::new(AtomicBool::new(false));
            let rt_handle = runtime.handle().clone();

            app.manage(DesktopAppState {
                runtime,
                engine: Arc::clone(&engine),
                server_url: server_url.clone(),
                tray_show_item: Arc::clone(&show_item_slot_setup),
                stop_watcher: Arc::clone(&stop_watcher),
                shutdown_tx: Mutex::new(Some(shutdown_tx)),
                server_handle: Mutex::new(Some(server_handle)),
            });

            if let Some(window) = app.get_webview_window("main") {
                window.navigate(server_url.clone())?;
            }

            let initial_watch = engine.is_clipboard_watch_enabled();
            let show_hide_item =
                MenuItemBuilder::with_id("show_hide", "Hide to Tray").build(app)?;
            if let Ok(mut guard) = show_item_slot_setup.lock() {
                *guard = Some(show_hide_item.clone());
            }

            let clip_item = CheckMenuItemBuilder::with_id("toggle_clipboard", "Clipboard Watcher")
                .checked(initial_watch)
                .build(app)?;
            let quit_item = MenuItemBuilder::with_id("quit", "Quit").build(app)?;

            let tray_menu = MenuBuilder::new(app)
                .item(&show_hide_item)
                .item(&clip_item)
                .separator()
                .item(&quit_item)
                .build()?;

            let tray_icon_img = app
                .default_window_icon()
                .cloned()
                .expect("default window icon must exist");

            let show_hide_for_menu = show_hide_item.clone();
            let clip_item_for_menu = clip_item.clone();
            let rt_for_menu = rt_handle.clone();
            let engine_for_menu = Arc::clone(&engine);
            let url_for_menu = server_url.clone();
            let url_for_tray_click = server_url;

            TrayIconBuilder::with_id(MAIN_TRAY_ID)
                .icon(tray_icon_img)
                .tooltip("winchr")
                .menu(&tray_menu)
                .on_menu_event(move |app_handle, event| match event.id().as_ref() {
                    "show_hide" => {
                        if let Some(win) = app_handle.get_webview_window("main") {
                            let _ = win.destroy();
                            let _ = show_hide_for_menu.set_text("Show Window");
                        } else {
                            ensure_main_window(
                                app_handle,
                                &url_for_menu,
                                Some(&show_hide_for_menu),
                            );
                        }
                    }
                    "toggle_clipboard" => {
                        let next_state = !engine_for_menu.is_clipboard_watch_enabled();
                        let _ = clip_item_for_menu.set_checked(next_state);
                        let eng = Arc::clone(&engine_for_menu);
                        rt_for_menu.spawn(async move {
                            if let Err(err) = eng.set_clipboard_watch(next_state).await {
                                warn!("failed updating clipboard_watch setting: {err}");
                            }
                        });
                    }
                    "quit" => {
                        allow_exit_for_quit.store(true, Ordering::Release);
                        remove_main_tray(app_handle);
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(move |tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app_handle = tray.app_handle();
                        let item_guard = show_item_slot_click.lock().ok();
                        let item_ref = item_guard.as_ref().and_then(|g| g.as_ref());
                        ensure_main_window(app_handle, &url_for_tray_click, item_ref);
                    }
                })
                .build(app)?;

            spawn_clipboard_watcher(
                engine,
                bound_addr,
                api_token,
                rt_handle,
                clip_item,
                stop_watcher,
            );

            Ok(())
        })
        .on_window_event(move |window, event| {
            if window.label() != "main" {
                return;
            }
            match event {
                tauri::WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    let _ = window.destroy();
                    update_tray_window_label(&show_item_slot_win, "Show Window");
                }
                tauri::WindowEvent::Resized(_) if window.is_minimized().unwrap_or(false) => {
                    let _ = window.destroy();
                    update_tray_window_label(&show_item_slot_win, "Show Window");
                }
                tauri::WindowEvent::Destroyed => {
                    update_tray_window_label(&show_item_slot_win, "Show Window");
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![open_external_url])
        .build(tauri::generate_context!())
        .expect("failed to build tauri application");

    app.run(move |app_handle, event| match event {
        tauri::RunEvent::ExitRequested { api, .. } => {
            if !allow_exit.load(Ordering::Acquire) {
                api.prevent_exit();
            }
        }
        tauri::RunEvent::Exit => {
            remove_main_tray(app_handle);
            if let Some(state) = app_handle.try_state::<DesktopAppState>() {
                state.stop_watcher.store(true, Ordering::Release);
                state.runtime.block_on(state.engine.shutdown());
                if let Ok(mut guard) = state.shutdown_tx.lock() {
                    if let Some(tx) = guard.take() {
                        let _ = tx.send(());
                    }
                }
                if let Ok(mut guard) = state.server_handle.lock() {
                    if let Some(handle) = guard.take() {
                        state.runtime.block_on(async {
                            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
                        });
                    }
                }
            }
        }
        _ => {}
    });
}

fn spawn_clipboard_watcher(
    engine: Arc<CoreEngine>,
    server_addr: std::net::SocketAddr,
    api_token: String,
    rt_handle: tokio::runtime::Handle,
    clip_menu_item: CheckMenuItem<tauri::Wry>,
    stop_flag: Arc<AtomicBool>,
) {
    let grab_endpoint = format!("http://{server_addr}/api/grab");
    let http_client = reqwest::Client::new();

    std::thread::spawn(move || {
        let mut clipboard = match arboard::Clipboard::new() {
            Ok(c) => c,
            Err(err) => {
                warn!("clipboard watcher unavailable: {err}");
                return;
            }
        };

        let mut last_seen = clipboard.get_text().unwrap_or_default();
        let mut last_checked_state = engine.is_clipboard_watch_enabled();

        while !stop_flag.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(650));
            if stop_flag.load(Ordering::Acquire) {
                break;
            }

            let enabled = engine.is_clipboard_watch_enabled();
            if enabled != last_checked_state {
                let _ = clip_menu_item.set_checked(enabled);
                last_checked_state = enabled;
            }

            if let Ok(text) = clipboard.get_text() {
                if text != last_seen {
                    last_seen = text.clone();
                    if enabled {
                        let urls = extract_http_urls(&text);
                        if !urls.is_empty() {
                            let client = http_client.clone();
                            let endpoint = grab_endpoint.clone();
                            let token = api_token.clone();
                            let eng = Arc::clone(&engine);
                            rt_handle.spawn(async move {
                                let pending_urls = match eng
                                    .filter_unstaged_linkgrabber_urls(urls)
                                    .await
                                {
                                    Ok(filtered) => filtered,
                                    Err(err) => {
                                        warn!("clipboard watcher duplicate check failed: {err}");
                                        return;
                                    }
                                };
                                if pending_urls.is_empty() {
                                    return;
                                }
                                let payload = serde_json::json!({ "urls": pending_urls });
                                if let Err(err) = client
                                    .post(&endpoint)
                                    .bearer_auth(&token)
                                    .json(&payload)
                                    .send()
                                    .await
                                {
                                    warn!("clipboard watcher failed to post /api/grab: {err}");
                                }
                            });
                        }
                    }
                }
            }
        }
    });
}

pub(crate) fn extract_http_urls(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in text.split_whitespace() {
        let trimmed = raw.trim_matches(|c: char| {
            matches!(
                c,
                '<' | '>' | '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';'
            )
        });
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = Url::parse(trimmed) {
            let is_supported = parsed.scheme() == "http"
                || parsed.scheme() == "https"
                || winchr_core::is_magnet_url(trimmed);
            if is_supported {
                let canonical = winchr_core::normalize_url_for_dedup(trimmed);
                if seen.insert(canonical.clone()) {
                    out.push(canonical);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_deduplicated_http_urls_from_clipboard_text() {
        let sample = "Check <https://example.org/a.zip>, and https://example.org/a.zip or ftp://nope.org/b\nhttps://youtu.be/dQw4w9WgXcQ";
        let urls = extract_http_urls(sample);
        assert_eq!(
            urls,
            vec![
                "https://example.org/a.zip".to_string(),
                "https://youtu.be/dQw4w9WgXcQ".to_string()
            ]
        );
    }

    #[test]
    fn extracts_magnet_links_alongside_http_urls() {
        let sample = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Release\nhttps://example.org/file.bin\nmagnet:?dn=NoXtInvalid";
        let urls = extract_http_urls(sample);
        assert_eq!(urls.len(), 2);
        assert!(urls[0].starts_with("magnet:?xt=urn:btih:0123456789"));
        assert_eq!(urls[1], "https://example.org/file.bin");
    }

    #[test]
    fn evaluates_wayland_nvidia_dmabuf_guard_accurately() {
        assert!(should_disable_dmabuf_renderer(
            Some("wayland-0"),
            None,
            true
        ));
        assert!(!should_disable_dmabuf_renderer(None, None, true));
        assert!(!should_disable_dmabuf_renderer(Some(""), None, true));
        assert!(!should_disable_dmabuf_renderer(
            Some("wayland-0"),
            None,
            false
        ));
        assert!(!should_disable_dmabuf_renderer(
            Some("wayland-0"),
            Some("0"),
            true
        ));
    }

    #[tokio::test]
    async fn clipboard_watcher_skips_urls_already_in_linkgrabber_and_normalizes_fragments() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!("winchr_tauri_clip_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = CoreEngine::new(CoreConfig {
            db_path: dir.join("winchr.db"),
            default_save_dir: dir.join("dl"),
            ..CoreConfig::default()
        })
        .unwrap();

        // Duplicate normalized forms inside one clipboard payload collapse before grabbing
        let extracted = extract_http_urls(
            "HTTPS://example.org:443/pkg.zip#top\nhttps://example.org/pkg.zip\nhttps://example.org/new.zip",
        );
        assert_eq!(
            extracted,
            vec![
                "https://example.org/pkg.zip".to_string(),
                "https://example.org/new.zip".to_string(),
            ]
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let staged_url = format!("http://{addr}/pkg.zip");
        let fresh_url = format!("http://{addr}/other.zip");
        engine
            .grab_urls(vec![staged_url.clone()], None, None, false)
            .await
            .unwrap();

        let pending = engine
            .filter_unstaged_linkgrabber_urls(extract_http_urls(&format!(
                "HTTP://{}/pkg.zip#again\n{}",
                addr, fresh_url
            )))
            .await
            .unwrap();
        assert_eq!(pending, vec![fresh_url]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_external_urls_strictly() {
        assert_eq!(
            validate_external_url(" https://github.com/yt-dlp/yt-dlp/releases/latest?a=1&b=2 ")
                .unwrap(),
            "https://github.com/yt-dlp/yt-dlp/releases/latest?a=1&b=2"
        );
        assert_eq!(
            validate_external_url("http://ffmpeg.org/download.html").unwrap(),
            "http://ffmpeg.org/download.html"
        );
        assert!(validate_external_url("javascript:alert(1)").is_err());
        assert!(validate_external_url("file:///C:/Windows/System32/calc.exe").is_err());
        assert!(validate_external_url("https://").is_err());
        assert!(validate_external_url("").is_err());
    }
}
