use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::Response;
use axum::routing::{any, get, post};
use axum::{Form, Json, Router};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use uuid::Uuid;
use winchr_core::{
    grabber, AllDebridProvider, CookieJar, CoreConfig, CoreEngine, Database, DebridAccountInput,
    DebridLinkProvider, DebridProvider, DownloadPriority, DownloadStatus, HookEvent, HookInput,
    HookType, HttpClient, OffcloudProvider, PackagizerRuleInput, PremiumizeProvider,
    RealDebridProvider, RuleActions, RuleConditions, SettingsUpdate, TlsProfile, TorBoxProvider,
};

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("winchr_{prefix}_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct MockServerState {
    payload: Arc<Vec<u8>>,
    supports_range: bool,
    reject_head: bool,
    throttle_delay_ms: u64,
    first_chunk_sent: Arc<Notify>,
}

async fn start_mock_server(state: MockServerState) -> SocketAddr {
    let app = Router::new()
        .route("/file.bin", any(serve_range_file))
        .route("/flat.bin", any(serve_range_file))
        .route("/encoded", any(serve_disposition_file))
        .route("/missing.bin", any(|| async { StatusCode::NOT_FOUND }))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn serve_disposition_file(
    State(state): State<MockServerState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if method == Method::HEAD && state.reject_head {
        return StatusCode::METHOD_NOT_ALLOWED.into_response_with_empty();
    }
    let mut resp = serve_range_file(State(state), method, headers).await;
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"fallback.bin\"; filename*=UTF-8''my%20archive%20file.zip"
            .parse()
            .unwrap(),
    );
    resp
}

trait EmptyResponseExt {
    fn into_response_with_empty(self) -> Response;
}

impl EmptyResponseExt for StatusCode {
    fn into_response_with_empty(self) -> Response {
        Response::builder()
            .status(self)
            .body(Body::empty())
            .unwrap()
    }
}

async fn serve_range_file(
    State(state): State<MockServerState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if method == Method::HEAD {
        if state.reject_head {
            return StatusCode::METHOD_NOT_ALLOWED.into_response_with_empty();
        }
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_LENGTH, state.payload.len().to_string());
        if state.supports_range {
            builder = builder.header(header::ACCEPT_RANGES, "bytes");
        }
        return builder.body(Body::empty()).unwrap();
    }

    let total = state.payload.len() as u64;

    if state.supports_range {
        if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
            if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", ""));
                let start: u64 = s_str.parse().unwrap_or(0);
                let end: u64 = if e_str.is_empty() {
                    total.saturating_sub(1)
                } else {
                    e_str.parse::<u64>().unwrap_or(total - 1).min(total - 1)
                };
                if start <= end && end < total {
                    let slice = state.payload[start as usize..=end as usize].to_vec();
                    let content_range = format!("bytes {start}-{end}/{total}");
                    let len = slice.len();

                    if state.throttle_delay_ms > 0 && len > 1024 {
                        let first_chunk_sent = Arc::clone(&state.first_chunk_sent);
                        let delay = state.throttle_delay_ms;
                        let stream = async_stream_chunks(slice, delay, first_chunk_sent);
                        return Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(header::CONTENT_RANGE, content_range)
                            .header(header::CONTENT_LENGTH, len.to_string())
                            .header(header::ACCEPT_RANGES, "bytes")
                            .body(Body::from_stream(stream))
                            .unwrap();
                    }

                    return Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(header::CONTENT_RANGE, content_range)
                        .header(header::CONTENT_LENGTH, len.to_string())
                        .header(header::ACCEPT_RANGES, "bytes")
                        .body(Body::from(slice))
                        .unwrap();
                }
            }
        }
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, total.to_string())
        .body(Body::from(state.payload.as_ref().clone()))
        .unwrap()
}

fn async_stream_chunks(
    data: Vec<u8>,
    delay_ms: u64,
    first_chunk_sent: Arc<Notify>,
) -> impl futures_util::Stream<Item = Result<Vec<u8>, std::io::Error>> + Send {
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        let mut notified = false;
        for chunk in data.chunks(16 * 1024) {
            if tx.send(Ok(chunk.to_vec())).await.is_err() {
                break;
            }
            if !notified {
                first_chunk_sent.notify_waiters();
                notified = true;
            }
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    });
    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

fn make_test_payload(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i * 31 + 17) % 251) as u8).collect()
}

#[tokio::test]
async fn sqlite_schema_wal_and_foreign_keys() {
    let tmp = TestTempDir::new("db");
    let db_path = tmp.path().join("test.db");
    let _db = Database::open(&db_path).unwrap();

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_lowercase(), "wal");

    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap();
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    for expected in ["chunks", "downloads", "packages", "passwords"] {
        assert!(
            tables.contains(&expected.to_string()),
            "missing table {expected}"
        );
    }
}

#[tokio::test]
async fn grabber_head_fallback_content_disposition_and_offline() {
    let payload = Arc::new(make_test_payload(16 * 1024));
    let addr = start_mock_server(MockServerState {
        payload,
        supports_range: true,
        reject_head: true,
        throttle_delay_ms: 0,
        first_chunk_sent: Arc::new(Notify::new()),
    })
    .await;

    let tmp = TestTempDir::new("grab");
    let engine = CoreEngine::new(CoreConfig {
        db_path: tmp.path().join("winchr.db"),
        default_save_dir: tmp.path().join("downloads"),
        ..CoreConfig::default()
    })
    .unwrap();

    let pkg = engine
        .grab_urls(
            vec![
                format!("http://{addr}/encoded"),
                format!("http://{addr}/missing.bin"),
            ],
            None,
            None,
            false,
        )
        .await
        .unwrap();

    assert_eq!(pkg.downloads.len(), 2);

    let online_dl = &pkg.downloads[0];
    assert_eq!(online_dl.filename, "my archive file.zip");
    assert_eq!(online_dl.total_bytes, Some(16 * 1024));
    assert_eq!(online_dl.status, DownloadStatus::Grabbed);
    assert!(online_dl.supports_range);

    let offline_dl = &pkg.downloads[1];
    assert_eq!(offline_dl.filename, "missing.bin");
    assert_eq!(offline_dl.status, DownloadStatus::Offline);
    assert!(offline_dl.error.is_some());
}

#[tokio::test]
async fn segmented_download_4_chunks_and_single_chunk_fallback() {
    let payload = Arc::new(make_test_payload(256 * 1024 + 137));

    // 1. Multi-chunk (4 chunks) range-enabled download
    let range_addr = start_mock_server(MockServerState {
        payload: Arc::clone(&payload),
        supports_range: true,
        reject_head: false,
        throttle_delay_ms: 0,
        first_chunk_sent: Arc::new(Notify::new()),
    })
    .await;

    // 2. Non-range fallback (1 chunk)
    let flat_addr = start_mock_server(MockServerState {
        payload: Arc::clone(&payload),
        supports_range: false,
        reject_head: false,
        throttle_delay_ms: 0,
        first_chunk_sent: Arc::new(Notify::new()),
    })
    .await;

    let tmp = TestTempDir::new("dl");
    let save_dir = tmp.path().join("downloads");
    let engine = CoreEngine::new(CoreConfig {
        db_path: tmp.path().join("winchr.db"),
        default_save_dir: save_dir.clone(),
        default_chunks: 4,
        ..CoreConfig::default()
    })
    .unwrap();

    let mut rx = engine.subscribe();

    let pkg = engine
        .grab_urls(
            vec![
                format!("http://{range_addr}/file.bin"),
                format!("http://{flat_addr}/flat.bin"),
            ],
            Some("TestPkg".to_string()),
            None,
            true,
        )
        .await
        .unwrap();

    let mut completed = 0;
    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);

    while completed < 2 {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for downloads to finish"),
            ev = rx.recv() => {
                if let Ok(ev) = ev {
                    if ev.status == DownloadStatus::Completed {
                        completed += 1;
                    } else if ev.status == DownloadStatus::Failed {
                        panic!("download failed unexpectedly: {:?}", ev.error);
                    }
                }
            }
        }
    }

    let file_a = std::fs::read(save_dir.join(&pkg.downloads[0].filename)).unwrap();
    let file_b = std::fs::read(save_dir.join(&pkg.downloads[1].filename)).unwrap();
    assert_eq!(file_a, *payload);
    assert_eq!(file_b, *payload);
}

#[tokio::test]
async fn pause_and_resume_persists_chunks_cleanly() {
    let payload = Arc::new(make_test_payload(300 * 1024));
    let notify = Arc::new(Notify::new());
    let addr = start_mock_server(MockServerState {
        payload: Arc::clone(&payload),
        supports_range: true,
        reject_head: false,
        throttle_delay_ms: 30,
        first_chunk_sent: Arc::clone(&notify),
    })
    .await;

    let tmp = TestTempDir::new("resume");
    let db_path = tmp.path().join("winchr.db");
    let save_dir = tmp.path().join("downloads");

    let dl_id = {
        let engine = CoreEngine::new(CoreConfig {
            db_path: db_path.clone(),
            default_save_dir: save_dir.clone(),
            default_chunks: 4,
            progress_interval_ms: 50,
            persist_every_ticks: 1,
            ..CoreConfig::default()
        })
        .unwrap();

        let pkg = engine
            .grab_urls(vec![format!("http://{addr}/file.bin")], None, None, true)
            .await
            .unwrap();
        let dl_id = pkg.downloads[0].id.clone();

        // Wait until chunks have received data, then pause.
        notify.notified().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        engine.pause_download(&dl_id).await.unwrap();

        let pkgs = engine.list_packages().await.unwrap();
        let dl = &pkgs[0].downloads[0];
        assert_eq!(dl.status, DownloadStatus::Paused);
        assert!(dl.downloaded_bytes > 0);
        assert!(dl.downloaded_bytes < payload.len() as u64);

        dl_id
    };

    // Re-open CoreEngine from the same SQLite DB (simulating process restart) and resume!
    let engine2 = CoreEngine::new(CoreConfig {
        db_path,
        default_save_dir: save_dir.clone(),
        default_chunks: 4,
        ..CoreConfig::default()
    })
    .unwrap();

    let mut rx = engine2.subscribe();
    engine2.start_download(&dl_id).await.unwrap();

    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for resumed download"),
            ev = rx.recv() => {
                if let Ok(ev) = ev {
                    if ev.download_id == dl_id && ev.status == DownloadStatus::Completed {
                        break;
                    } else if ev.download_id == dl_id && ev.status == DownloadStatus::Failed {
                        panic!("resumed download failed: {:?}", ev.error);
                    }
                }
            }
        }
    }

    let disk_bytes = std::fs::read(save_dir.join("file.bin")).unwrap();
    assert_eq!(disk_bytes, *payload);
}

#[tokio::test]
async fn crash_recovery_resets_downloading_to_paused_and_resumes() {
    let payload = Arc::new(make_test_payload(64 * 1024));
    let addr = start_mock_server(MockServerState {
        payload: Arc::clone(&payload),
        supports_range: true,
        reject_head: false,
        throttle_delay_ms: 0,
        first_chunk_sent: Arc::new(Notify::new()),
    })
    .await;

    let tmp = TestTempDir::new("crash");
    let db_path = tmp.path().join("winchr.db");
    let save_dir = tmp.path().join("downloads");

    let dl_id = {
        let engine = CoreEngine::new(CoreConfig {
            db_path: db_path.clone(),
            default_save_dir: save_dir.clone(),
            default_chunks: 4,
            ..CoreConfig::default()
        })
        .unwrap();

        let pkg = engine
            .grab_urls(vec![format!("http://{addr}/file.bin")], None, None, false)
            .await
            .unwrap();
        pkg.downloads[0].id.clone()
    };

    // Simulate an unclean crash leaving status = 'downloading' in SQLite.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE downloads SET status = 'downloading' WHERE id = ?1",
            [&dl_id],
        )
        .unwrap();
    }

    let engine2 = CoreEngine::new(CoreConfig {
        db_path,
        default_save_dir: save_dir.clone(),
        default_chunks: 4,
        ..CoreConfig::default()
    })
    .unwrap();

    let pkgs = engine2.list_packages().await.unwrap();
    assert_eq!(pkgs[0].downloads[0].status, DownloadStatus::Paused);

    let mut rx = engine2.subscribe();
    engine2.start_download(&dl_id).await.unwrap();
    loop {
        if let Ok(ev) = rx.recv().await {
            if ev.download_id == dl_id && ev.status == DownloadStatus::Completed {
                break;
            }
        }
    }
    assert_eq!(std::fs::read(save_dir.join("file.bin")).unwrap(), *payload);
}

#[tokio::test]
async fn cookies_gated_probe_and_download_and_settings_persist() {
    let payload = Arc::new(make_test_payload(32 * 1024));
    let payload_clone = Arc::clone(&payload);

    let app = Router::new().route(
        "/gated.bin",
        any(move |method: Method, headers: HeaderMap| {
            let p = Arc::clone(&payload_clone);
            async move {
                let has_auth_cookie = headers
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .map(|c| c.contains("session=secret42"))
                    .unwrap_or(false);
                if !has_auth_cookie {
                    return StatusCode::FORBIDDEN.into_response_with_empty();
                }

                let total = p.len() as u64;
                if method == Method::HEAD {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, total.to_string())
                        .header(header::ACCEPT_RANGES, "bytes")
                        .body(Body::empty())
                        .unwrap();
                }

                if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                    if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                        let (s, e) = spec.split_once('-').unwrap_or(("0", ""));
                        let start: u64 = s.parse().unwrap_or(0);
                        let end: u64 = e.parse::<u64>().unwrap_or(total - 1).min(total - 1);
                        let slice = p[start as usize..=end as usize].to_vec();
                        return Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(
                                header::CONTENT_RANGE,
                                format!("bytes {start}-{end}/{total}"),
                            )
                            .header(header::CONTENT_LENGTH, slice.len().to_string())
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tmp = TestTempDir::new("cookies_settings");
    let db_path = tmp.path().join("winchr.db");
    let custom_dir = tmp.path().join("custom_dl");

    {
        let engine = CoreEngine::new(CoreConfig {
            db_path: db_path.clone(),
            default_save_dir: tmp.path().join("default_dl"),
            ..CoreConfig::default()
        })
        .unwrap();

        // Without cookies, probing /gated.bin is offline (403 Forbidden).
        let unauthed = engine
            .grab_urls(vec![format!("http://{addr}/gated.bin")], None, None, false)
            .await
            .unwrap();
        assert_eq!(unauthed.downloads[0].status, DownloadStatus::Offline);

        // Import Netscape cookies.txt and update settings.
        let netscape = format!(
            "# Netscape HTTP Cookie File\n{}\tFALSE\t/\tFALSE\t0\tsession\tsecret42\n",
            addr.ip()
        );
        let imported = engine.import_cookies(&netscape).await.unwrap();
        assert_eq!(imported, 1);

        let updated = engine
            .update_settings(SettingsUpdate {
                download_dir: Some(custom_dir.to_string_lossy().into_owned()),
                default_chunks: Some(2),
                real_debrid_key: Some("rd_secret_1234".to_string()),
                torbox_key: Some("tb_secret_9876".to_string()),
                delete_after_extract: Some(true),
                tls_profile: Some(TlsProfile::Safari),
                ..SettingsUpdate::default()
            })
            .await
            .unwrap();
        assert_eq!(updated.default_chunks, 2);
        assert!(updated.real_debrid_configured);
        assert_eq!(updated.real_debrid_hint.as_deref(), Some("****1234"));
        assert!(updated.torbox_configured);
        assert_eq!(updated.torbox_hint.as_deref(), Some("****9876"));
        assert_eq!(updated.cookies_count, 1);
        assert!(updated.delete_after_extract);
        assert_eq!(updated.tls_profile, TlsProfile::Safari);
        assert_eq!(engine.http_client().profile(), TlsProfile::Safari);
    }

    // Re-open CoreEngine to verify SQLite persistence of cookies and settings.
    let engine2 = CoreEngine::new(CoreConfig {
        db_path,
        default_save_dir: tmp.path().join("unused"),
        ..CoreConfig::default()
    })
    .unwrap();
    let settings = engine2.get_settings().await.unwrap();
    assert_eq!(settings.download_dir, custom_dir.to_string_lossy());
    assert_eq!(settings.default_chunks, 2);
    assert_eq!(settings.cookies_count, 1);
    assert!(settings.real_debrid_configured);
    assert!(settings.torbox_configured);

    let mut rx = engine2.subscribe();
    let authed = engine2
        .grab_urls(vec![format!("http://{addr}/gated.bin")], None, None, true)
        .await
        .unwrap();
    assert_eq!(authed.package.save_dir, custom_dir.to_string_lossy());
    let dl_id = authed.downloads[0].id.clone();

    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for cookie-gated download"),
            ev = rx.recv() => {
                if let Ok(ev) = ev {
                    if ev.download_id == dl_id && ev.status == DownloadStatus::Completed {
                        break;
                    } else if ev.download_id == dl_id && ev.status == DownloadStatus::Failed {
                        panic!("cookie-gated download failed: {:?}", ev.error);
                    }
                }
            }
        }
    }

    assert_eq!(
        std::fs::read(custom_dir.join("gated.bin")).unwrap(),
        *payload
    );
}

#[tokio::test]
async fn debrid_real_debrid_torbox_and_grabber_fallback() {
    let direct_payload = Arc::new(make_test_payload(8192));
    let direct_clone = Arc::clone(&direct_payload);

    let host_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_addr = host_listener.local_addr().unwrap();

    let api_app = Router::new()
        .route(
            "/rd/hosts/domains",
            get(|| async { Json(serde_json::json!(["rapidgator.net", "1fichier.com"])) }),
        )
        .route(
            "/rd/unrestrict/link",
            post({
                move |headers: HeaderMap, Form(params): Form<Vec<(String, String)>>| async move {
                    let auth_ok = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        == Some("Bearer rd_key");
                    assert!(auth_ok);
                    assert!(params.iter().any(|(k, _)| k == "link"));
                    Json(serde_json::json!({
                        "download": format!("http://{host_addr}/cdn/unrestricted.zip"),
                        "filename": "unrestricted.zip",
                        "filesize": 8192
                    }))
                }
            }),
        )
        .route(
            "/tb/webdl/hosters",
            get(|| async {
                Json(serde_json::json!({
                    "success": true,
                    "data": [{
                        "name": "Example",
                        "domains": ["tbhost.example"],
                        "status": true
                    }]
                }))
            }),
        )
        .route(
            "/tb/webdl/createwebdownload",
            post(
                |headers: HeaderMap, Form(_params): Form<Vec<(String, String)>>| async move {
                    let auth_ok = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        == Some("Bearer tb_key");
                    assert!(auth_ok);
                    Json(serde_json::json!({
                        "success": true,
                        "data": {
                            "webdl_id": 77,
                            "name": "tb_file.rar"
                        }
                    }))
                },
            ),
        )
        .route(
            "/tb/webdl/requestdl",
            get(move || async move {
                Json(serde_json::json!({
                    "success": true,
                    "data": format!("http://{host_addr}/cdn/tb_file.rar")
                }))
            }),
        )
        .route(
            "/ad/hosts/domains",
            get(|| async {
                Json(serde_json::json!({
                    "status": "success",
                    "data": {
                        "hosts": ["adhost.example"],
                        "redirectors": ["shrtn.example"]
                    }
                }))
            }),
        )
        .route(
            "/ad/link/unlock",
            post(
                move |headers: HeaderMap, Form(params): Form<Vec<(String, String)>>| async move {
                    let auth_ok = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        == Some("Bearer ad_key");
                    assert!(auth_ok);
                    assert!(params.iter().any(|(k, _)| k == "link"));
                    Json(serde_json::json!({
                        "status": "success",
                        "data": {
                            "link": format!("http://{host_addr}/cdn/unrestricted.zip"),
                            "filename": "ad_unrestricted.zip",
                            "filesize": 8192
                        }
                    }))
                },
            ),
        )
        .route(
            "/cdn/unrestricted.zip",
            any(move |method: Method| {
                let p = Arc::clone(&direct_clone);
                async move {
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
        )
        .route(
            "/direct/plain.txt",
            any(|method: Method| async move {
                let data = b"hello direct".to_vec();
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, data.len().to_string())
                    .header(header::ACCEPT_RANGES, "bytes")
                    .body(if method == Method::HEAD {
                        Body::empty()
                    } else {
                        Body::from(data)
                    })
                    .unwrap()
            }),
        );

    tokio::spawn(async move {
        axum::serve(host_listener, api_app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let rd = Arc::new(RealDebridProvider::with_base_url(
        client.clone(),
        "rd_key",
        format!("http://{host_addr}/rd"),
    ));
    let tb = Arc::new(TorBoxProvider::with_base_url(
        client.clone(),
        "tb_key",
        format!("http://{host_addr}/tb"),
    ));
    let ad = Arc::new(AllDebridProvider::with_base_url(
        client.clone(),
        "ad_key",
        format!("http://{host_addr}/ad"),
    ));

    rd.refresh_hosts().await.unwrap();
    assert!(rd.supports_host("rapidgator.net"));
    assert!(rd.supports_host("dl.rapidgator.net"));
    assert!(!rd.supports_host("127.0.0.1"));

    tb.refresh_hosts().await.unwrap();
    assert!(tb.supports_host("tbhost.example"));
    let tb_link = tb.unrestrict("https://tbhost.example/abc").await.unwrap();
    assert_eq!(
        tb_link.direct_url,
        format!("http://{host_addr}/cdn/tb_file.rar")
    );
    assert_eq!(tb_link.filename.as_deref(), Some("tb_file.rar"));

    ad.refresh_hosts().await.unwrap();
    assert!(ad.supports_host("adhost.example"));
    assert!(ad.supports_host("sub.shrtn.example"));
    let ad_link = ad.unrestrict("https://adhost.example/pkg").await.unwrap();
    assert_eq!(
        ad_link.direct_url,
        format!("http://{host_addr}/cdn/unrestricted.zip")
    );
    assert_eq!(ad_link.filename.as_deref(), Some("ad_unrestricted.zip"));

    let providers: Vec<Arc<dyn DebridProvider>> = vec![rd, tb, ad];
    let http_client = HttpClient::with_standard(client, Arc::new(CookieJar::default())).unwrap();

    // Supported host unrestricts through Real-Debrid and probes the CDN URL.
    let probed_debrid = grabber::probe_url_with_context(
        &http_client,
        "https://rapidgator.net/file/123/unrestricted.zip",
        None,
        &providers,
    )
    .await;
    assert!(probed_debrid.online);
    assert_eq!(
        probed_debrid.url,
        format!("http://{host_addr}/cdn/unrestricted.zip")
    );
    assert_eq!(probed_debrid.filename, "unrestricted.zip");
    assert_eq!(probed_debrid.total_bytes, Some(8192));

    // Unsupported host falls back cleanly to direct HTTP probing.
    let probed_direct = grabber::probe_url_with_context(
        &http_client,
        &format!("http://{host_addr}/direct/plain.txt"),
        None,
        &providers,
    )
    .await;
    assert!(probed_direct.online);
    assert_eq!(probed_direct.filename, "plain.txt");
    assert_eq!(probed_direct.total_bytes, Some(12));
}

#[tokio::test]
async fn lua_plugin_resolves_html_and_downloads_with_custom_headers_and_hot_reloads() {
    let payload = Arc::new(make_test_payload(16 * 1024));
    let payload_clone = Arc::clone(&payload);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/landing",
            get(move || async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/html")
                    .body(Body::from(format!(
                        "<html><body><a id=\"dl\" href=\"http://{addr}/protected.bin\">Download</a></body></html>"
                    )))
                    .unwrap()
            }),
        )
        .route(
            "/protected.bin",
            any(move |method: Method, headers: HeaderMap| {
                let p = Arc::clone(&payload_clone);
                async move {
                    let token_ok = headers
                        .get("x-plugin-token")
                        .and_then(|v| v.to_str().ok())
                        == Some("lua-ok");
                    if !token_ok {
                        return StatusCode::UNAUTHORIZED.into_response_with_empty();
                    }
                    let total = p.len() as u64;
                    if method == Method::HEAD {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, total.to_string())
                            .header(header::ACCEPT_RANGES, "bytes")
                            .body(Body::empty())
                            .unwrap();
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, total.to_string())
                        .body(Body::from(p.as_ref().clone()))
                        .unwrap()
                }
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tmp = TestTempDir::new("lua_e2e");
    let plugins_dir = tmp.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let save_dir = tmp.path().join("downloads");

    let engine = CoreEngine::new(CoreConfig {
        db_path: tmp.path().join("winchr.db"),
        default_save_dir: save_dir.clone(),
        plugins_dir: plugins_dir.clone(),
        ..CoreConfig::default()
    })
    .unwrap();
    assert!(engine.list_plugins().is_empty());

    // Hot-add a Lua plugin and reload without restarting CoreEngine.
    let plugin_src = format!(
        r#"
return {{
    name = "Mock HTML Plugin",
    domains = {{ "{}" }},
    resolve = function(url)
        local res = winchr.http_get(url)
        local links = winchr.html_select(res.body, "a#dl")
        return {{
            url = links[1].attrs.href,
            filename = "resolved_by_lua.bin",
            headers = {{ ["X-Plugin-Token"] = "lua-ok" }}
        }}
    end
}}
"#,
        addr.ip()
    );
    std::fs::write(plugins_dir.join("mock_html.lua"), plugin_src).unwrap();
    let reloaded = engine.reload_plugins().unwrap();
    assert_eq!(reloaded, 1);
    assert_eq!(engine.list_plugins()[0].name, "Mock HTML Plugin");

    let mut rx = engine.subscribe();
    let pkg = engine
        .grab_urls(vec![format!("http://{addr}/landing")], None, None, true)
        .await
        .unwrap();
    assert_eq!(pkg.downloads[0].filename, "resolved_by_lua.bin");
    let dl_id = pkg.downloads[0].id.clone();

    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for lua plugin download"),
            ev = rx.recv() => {
                if let Ok(ev) = ev {
                    if ev.download_id == dl_id && ev.status == DownloadStatus::Completed {
                        break;
                    } else if ev.download_id == dl_id && ev.status == DownloadStatus::Failed {
                        panic!("lua plugin download failed: {:?}", ev.error);
                    }
                }
            }
        }
    }

    assert_eq!(
        std::fs::read(save_dir.join("resolved_by_lua.bin")).unwrap(),
        *payload
    );
}

#[tokio::test]
async fn incomplete_dir_stages_download_and_promotes_atomically() {
    let payload = Arc::new(make_test_payload(32 * 1024));
    let payload_clone = Arc::clone(&payload);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new().route(
        "/release.iso",
        any(move |method: Method| {
            let p = Arc::clone(&payload_clone);
            async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, p.len().to_string())
                    .body(if method == Method::HEAD {
                        Body::empty()
                    } else {
                        Body::from(p.as_ref().clone())
                    })
                    .unwrap()
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tmp = TestTempDir::new("incomplete_move");
    let complete_dir = tmp.0.join("complete");
    let incomplete_dir = tmp.0.join("incomplete");
    let engine = CoreEngine::new(CoreConfig {
        db_path: tmp.0.join("winchr.db"),
        default_save_dir: complete_dir.clone(),
        incomplete_dir: Some(incomplete_dir.clone()),
        ..CoreConfig::default()
    })
    .unwrap();

    let mut rx = engine.subscribe();
    let pkg = engine
        .grab_urls(vec![format!("http://{addr}/release.iso")], None, None, true)
        .await
        .unwrap();
    let dl_id = pkg.downloads[0].id.clone();

    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for incomplete -> complete promotion"),
            ev = rx.recv() => {
                if let Ok(ev) = ev {
                    if ev.download_id == dl_id && ev.status == DownloadStatus::Completed {
                        break;
                    } else if ev.download_id == dl_id && ev.status == DownloadStatus::Failed {
                        panic!("download failed: {:?}", ev.error);
                    }
                }
            }
        }
    }

    assert_eq!(
        std::fs::read(complete_dir.join("release.iso")).unwrap(),
        *payload
    );
    assert!(!incomplete_dir
        .join(&pkg.package.id)
        .join("release.iso")
        .exists());
}

#[tokio::test]
async fn packagizer_rules_route_candidates_and_fire_package_hooks() {
    let payload = Arc::new(make_test_payload(12 * 1024));
    let payload_clone = Arc::clone(&payload);
    let hook_hits = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let hook_hits_clone = Arc::clone(&hook_hits);

    let app = Router::new()
        .route(
            "/shows/andor_ep03.mkv",
            any(move |method: Method| {
                let p = Arc::clone(&payload_clone);
                async move {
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
        )
        .route(
            "/hook-complete",
            post(move |Json(body): Json<serde_json::Value>| {
                let slot = Arc::clone(&hook_hits_clone);
                async move {
                    slot.lock().await.push(body);
                    "ok"
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tmp = TestTempDir::new("phase4a_pkg_hooks");
    let default_dir = tmp.0.join("default_downloads");
    let routed_dir = tmp.0.join("routed_shows");
    let sentinel_file = tmp.0.join("shell_hook_sentinel.txt");

    let engine = CoreEngine::new(CoreConfig {
        db_path: tmp.0.join("winchr.db"),
        default_save_dir: default_dir,
        ..CoreConfig::default()
    })
    .unwrap();

    engine
        .create_rule(PackagizerRuleInput {
            name: "Route shows".to_string(),
            enabled: true,
            priority: 100,
            stop_on_match: true,
            conditions: RuleConditions {
                url: Some(r"/shows/([^/_]+)_ep(\d+)\.mkv$".to_string()),
                ..RuleConditions::default()
            },
            actions: RuleActions {
                package_name: Some("Show-$1".to_string()),
                filename: Some("<filename_no_ext>_Ep$2.<ext>".to_string()),
                save_dir: Some(routed_dir.to_string_lossy().into_owned()),
                auto_extract: Some(false),
                priority: Some(DownloadPriority::High),
                disable: Some(false),
            },
        })
        .await
        .unwrap();

    engine
        .create_hook(HookInput {
            name: "Pkg Complete Webhook".to_string(),
            event: HookEvent::OnPackageComplete,
            hook_type: HookType::Webhook,
            target: format!("http://{addr}/hook-complete"),
            enabled: true,
        })
        .await
        .unwrap();

    let sentinel_str = sentinel_file.to_string_lossy().into_owned();
    let shell_cmd = if cfg!(windows) {
        format!("echo %WINCHR_EVENT%:%WINCHR_PACKAGE_NAME% > \"{sentinel_str}\"")
    } else {
        format!("printf '%s:%s' \"$WINCHR_EVENT\" \"$WINCHR_PACKAGE_NAME\" > '{sentinel_str}'")
    };
    engine
        .create_hook(HookInput {
            name: "Pkg Complete Shell".to_string(),
            event: HookEvent::OnPackageComplete,
            hook_type: HookType::Shell,
            target: shell_cmd,
            enabled: true,
        })
        .await
        .unwrap();

    let mut rx = engine.subscribe();
    let pkg = engine
        .grab_urls(
            vec![format!("http://{addr}/shows/andor_ep03.mkv")],
            None,
            None,
            true,
        )
        .await
        .unwrap();

    assert_eq!(pkg.package.name, "Show-andor");
    assert_eq!(pkg.package.save_dir, routed_dir.to_string_lossy());
    assert_eq!(pkg.downloads[0].filename, "andor_ep03_Ep03.mkv");
    assert_eq!(pkg.downloads[0].priority, DownloadPriority::High);
    assert!(!pkg.downloads[0].auto_extract);

    let dl_id = pkg.downloads[0].id.clone();
    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for packagizer download"),
            ev = rx.recv() => {
                if let Ok(ev) = ev {
                    if ev.download_id == dl_id && ev.status == DownloadStatus::Completed {
                        break;
                    }
                }
            }
        }
    }

    assert_eq!(
        std::fs::read(routed_dir.join("andor_ep03_Ep03.mkv")).unwrap(),
        *payload
    );

    // Wait briefly for spawned async hooks to finish.
    let mut webhook_seen = false;
    let mut shell_seen = false;
    for _ in 0..50 {
        if hook_hits.lock().await.len() == 1 {
            webhook_seen = true;
        }
        if sentinel_file.is_file() {
            shell_seen = true;
        }
        if webhook_seen && shell_seen {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let hooks_captured = hook_hits.lock().await;
    assert_eq!(
        hooks_captured.len(),
        1,
        "webhook hook should fire exactly once"
    );
    assert_eq!(hooks_captured[0]["event"], "on_package_complete");
    assert_eq!(hooks_captured[0]["package_name"], "Show-andor");
    assert_eq!(
        hooks_captured[0]["files"],
        serde_json::json!(["andor_ep03_Ep03.mkv"])
    );
    let sentinel_text = std::fs::read_to_string(&sentinel_file).unwrap();
    assert!(sentinel_text.contains("on_package_complete:Show-andor"));
}

#[tokio::test]
async fn segmented_download_retries_transient_429_rate_limits() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let payload = Arc::new(make_test_payload(128 * 1024));
    let chunk2_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&chunk2_hits);
    let payload_clone = Arc::clone(&payload);

    let app = Router::new().route(
        "/rate-limited.bin",
        any(move |method: Method, headers: HeaderMap| {
            let p = Arc::clone(&payload_clone);
            let hits = Arc::clone(&hits_clone);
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

                if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                    if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                        let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", ""));
                        let start: u64 = s_str.parse().unwrap_or(0);
                        let end: u64 = e_str.parse::<u64>().unwrap_or(total - 1).min(total - 1);
                        if start > 0 && hits.fetch_add(1, Ordering::AcqRel) < 2 {
                            return Response::builder()
                                .status(StatusCode::TOO_MANY_REQUESTS)
                                .header(header::RETRY_AFTER, "0")
                                .body(Body::empty())
                                .unwrap();
                        }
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tmp = TestTempDir::new("ratelimit");
    let save_dir = tmp.path().join("downloads");
    let engine = CoreEngine::new(CoreConfig {
        db_path: tmp.path().join("winchr.db"),
        default_save_dir: save_dir.clone(),
        default_chunks: 4,
        ..CoreConfig::default()
    })
    .unwrap();

    let mut rx = engine.subscribe();
    let pkg = engine
        .grab_urls(
            vec![format!("http://{addr}/rate-limited.bin")],
            None,
            None,
            true,
        )
        .await
        .unwrap();

    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for rate-limited download"),
            ev = rx.recv() => {
                if let Ok(ev) = ev {
                    if ev.status == DownloadStatus::Completed {
                        break;
                    } else if ev.status == DownloadStatus::Failed {
                        panic!("download should have retried 429 cleanly: {:?}", ev.error);
                    }
                }
            }
        }
    }

    assert!(chunk2_hits.load(Ordering::Acquire) >= 2);
    assert_eq!(
        std::fs::read(save_dir.join(&pkg.downloads[0].filename)).unwrap(),
        *payload
    );
}

#[tokio::test]
async fn expanded_debrid_providers_failover_and_debrid_accounts_persist() {
    let direct_payload = Arc::new(make_test_payload(4096));
    let direct_clone = Arc::clone(&direct_payload);

    let host_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_addr = host_listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/pm/services/list",
            get(|| async {
                Json(serde_json::json!({
                    "status": "success",
                    "directdl": ["hoster.example"]
                }))
            }),
        )
        .route(
            "/pm/transfer/directdl",
            post(|| async {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "status": "error",
                        "message": "premiumize out of fairuse"
                    })),
                )
            }),
        )
        .route(
            "/oc/sites",
            get(|| async { Json(serde_json::json!(["hoster.example"])) }),
        )
        .route(
            "/oc/instant",
            post(|| async { Json(serde_json::json!({ "not_available": true })) }),
        )
        .route(
            "/dl/downloader/hosts",
            get(|| async {
                Json(serde_json::json!({
                    "success": true,
                    "value": [{ "name": "hoster", "domains": ["hoster.example"] }]
                }))
            }),
        )
        .route(
            "/dl/downloader/add",
            post(move || async move {
                Json(serde_json::json!({
                    "success": true,
                    "value": {
                        "name": "failover_ok.bin",
                        "downloadUrl": format!("http://{host_addr}/cdn/failover_ok.bin"),
                        "size": 4096
                    }
                }))
            }),
        )
        .route(
            "/cdn/failover_ok.bin",
            any(move |method: Method| {
                let p = Arc::clone(&direct_clone);
                async move {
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

    tokio::spawn(async move {
        axum::serve(host_listener, app).await.unwrap();
    });

    let http =
        HttpClient::with_standard(reqwest::Client::new(), Arc::new(CookieJar::default())).unwrap();
    let pm: Arc<dyn DebridProvider> = Arc::new(PremiumizeProvider::with_base_url(
        http.clone(),
        "pm_k",
        format!("http://{host_addr}/pm"),
    ));
    let oc: Arc<dyn DebridProvider> = Arc::new(OffcloudProvider::with_base_url(
        http.clone(),
        "oc_k",
        format!("http://{host_addr}/oc"),
    ));
    let dl: Arc<dyn DebridProvider> = Arc::new(DebridLinkProvider::with_base_url(
        http.clone(),
        "dl_k",
        format!("http://{host_addr}/dl"),
    ));

    let providers = vec![pm, oc, dl];
    let probed = grabber::probe_urls_with_context(
        &http,
        &["https://hoster.example/file/abc".to_string()],
        None,
        &providers,
        None,
        Some(&grabber::MediaProbeOptions {
            debrid_no_free_fallback: true,
            ..grabber::MediaProbeOptions::default()
        }),
    )
    .await;
    assert_eq!(probed.len(), 1);
    assert!(probed[0].online);
    assert!(!probed[0].debrid_failed);
    assert_eq!(
        probed[0].url,
        format!("http://{host_addr}/cdn/failover_ok.bin")
    );
    assert_eq!(probed[0].filename, "failover_ok.bin");
    assert_eq!(
        probed[0].source_url.as_deref(),
        Some("https://hoster.example/file/abc")
    );

    // Verify SQLite debrid_accounts table persistence across CoreEngine restarts
    let tmp = TestTempDir::new("debrid_accounts");
    let db_path = tmp.path().join("winchr.db");
    let save_dir = tmp.path().join("downloads");
    {
        let engine = CoreEngine::new(CoreConfig {
            db_path: db_path.clone(),
            default_save_dir: save_dir.clone(),
            ..CoreConfig::default()
        })
        .unwrap();

        let acc_pm = engine
            .upsert_debrid_account(DebridAccountInput {
                provider: "premiumize".to_string(),
                api_key: "pm_secret_1111".to_string(),
                enabled: true,
                priority: 10,
            })
            .await
            .unwrap();
        assert_eq!(acc_pm.provider, "premiumize");
        assert_eq!(acc_pm.hint, "****1111");

        let acc_oc = engine
            .upsert_debrid_account(DebridAccountInput {
                provider: "offcloud".to_string(),
                api_key: "oc_secret_2222".to_string(),
                enabled: true,
                priority: 5,
            })
            .await
            .unwrap();
        assert_eq!(acc_oc.provider, "offcloud");

        let acc_dl = engine
            .upsert_debrid_account(DebridAccountInput {
                provider: "debrid-link".to_string(),
                api_key: "dl_secret_3333".to_string(),
                enabled: true,
                priority: 1,
            })
            .await
            .unwrap();
        assert_eq!(acc_dl.provider, "debrid_link");

        let view = engine.get_settings().await.unwrap();
        assert!(view.premiumize_configured);
        assert!(view.offcloud_configured);
        assert!(view.debrid_link_configured);
        assert_eq!(view.debrid_accounts.len(), 3);
    }

    let engine2 = CoreEngine::new(CoreConfig {
        db_path,
        default_save_dir: save_dir,
        ..CoreConfig::default()
    })
    .unwrap();
    let reloaded = engine2.list_debrid_accounts().await.unwrap();
    assert_eq!(reloaded.len(), 3);
    assert_eq!(reloaded[0].provider, "premiumize");
    assert_eq!(reloaded[1].provider, "offcloud");
    assert_eq!(reloaded[2].provider, "debrid_link");
}
