use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use uuid::Uuid;
use winchr_core::{CoreConfig, CoreEngine, DownloadStatus, PackageWithDownloads};
use winchr_server::ServerConfig;

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("winchr_srv_{prefix}_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn extract_meta_token(html: &str) -> String {
    let marker = "<meta name=\"winchr-token\" content=\"";
    let start = html.find(marker).expect("missing winchr-token meta tag") + marker.len();
    let end = html[start..]
        .find('"')
        .expect("unterminated winchr-token attribute");
    html[start..start + end].to_string()
}

#[tokio::test]
async fn cnl_disabled_by_default_and_security_guards_enforced() {
    let tmp = TestTempDir::new("sec");
    let save_dir = tmp.0.join("downloads");
    let engine = Arc::new(
        CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: save_dir,
            ..CoreConfig::default()
        })
        .unwrap(),
    );

    let bound = winchr_server::bind(
        Arc::clone(&engine),
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();

    assert!(
        bound.cnl_addr.is_none(),
        "Click'n'Load listener must be disabled by default"
    );

    let api_addr = bound.addr;
    let token = bound.api_token().to_string();
    assert_eq!(token.len(), 64);

    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = bound
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    let client = reqwest::Client::new();

    // Missing token rejected on both GET and mutating endpoints
    for (method, path) in [
        (Method::GET, "/api/packages"),
        (Method::GET, "/api/settings"),
        (Method::GET, "/api/passwords"),
        (Method::GET, "/api/plugins"),
        (Method::GET, "/api/tools"),
        (Method::GET, "/api/rules"),
        (Method::GET, "/api/hooks"),
        (Method::GET, "/api/debrid/accounts"),
        (Method::POST, "/api/grab"),
        (Method::POST, "/api/settings"),
        (Method::POST, "/api/passwords"),
        (Method::POST, "/api/plugins/reload"),
        (Method::DELETE, "/api/cookies"),
    ] {
        let resp = client
            .request(method.clone(), format!("http://{api_addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 without token for {method} {path}"
        );
    }

    // Wrong token rejected on GET and POST
    let bad_get_resp = client
        .get(format!("http://{api_addr}/api/packages"))
        .bearer_auth("wrong_token")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_get_resp.status(), StatusCode::UNAUTHORIZED);

    let bad_tok_resp = client
        .post(format!("http://{api_addr}/api/settings"))
        .header("X-Winchr-Token", "wrong_token")
        .json(&serde_json::json!({ "default_chunks": 2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok_resp.status(), StatusCode::UNAUTHORIZED);

    // Cross-origin GET with valid token also rejected with 403
    let evil_get = client
        .get(format!("http://{api_addr}/api/packages"))
        .bearer_auth(&token)
        .header(header::ORIGIN, "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(evil_get.status(), StatusCode::FORBIDDEN);

    // WebSocket requires token & rejects cross-origin even with valid token
    let ws_no_tok = client
        .get(format!("http://{api_addr}/api/ws"))
        .send()
        .await
        .unwrap();
    assert_eq!(ws_no_tok.status(), StatusCode::UNAUTHORIZED);

    let ws_bad_origin = client
        .get(format!("http://{api_addr}/api/ws?token={token}"))
        .header(header::ORIGIN, "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(ws_bad_origin.status(), StatusCode::FORBIDDEN);

    // Cross-origin CSRF attempts rejected even with valid Bearer token
    for origin in ["https://evil.example", "http://127.0.0.1:9999", "null"] {
        let resp = client
            .post(format!("http://{api_addr}/api/grab"))
            .bearer_auth(&token)
            .header(header::ORIGIN, origin)
            .json(&serde_json::json!({ "urls": ["https://example.org/file.zip"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for forged Origin {origin}"
        );
    }

    let cross_site = client
        .post(format!("http://{api_addr}/api/grab"))
        .bearer_auth(&token)
        .header("Sec-Fetch-Site", "cross-site")
        .json(&serde_json::json!({ "urls": ["https://example.org/file.zip"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    let bad_referer = client
        .post(format!("http://{api_addr}/api/grab"))
        .bearer_auth(&token)
        .header(header::REFERER, "https://attacker.invalid/csrf.html")
        .json(&serde_json::json!({ "urls": ["https://example.org/file.zip"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_referer.status(), StatusCode::FORBIDDEN);

    // Path traversal inside save_dir rejected
    let traversal_resp = client
        .post(format!("http://{api_addr}/api/grab"))
        .header("X-Winchr-Token", &token)
        .json(&serde_json::json!({
            "urls": ["https://example.org/file.zip"],
            "save_dir": "../outside"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(traversal_resp.status(), StatusCode::BAD_REQUEST);

    // Valid runtime opt-in toggle for Click'n'Load works on ephemeral cnl_port 0 via X-Winchr-Token?
    // Verify same-origin header check passes cleanly on authenticated settings call
    let same_origin_ok = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .header(header::ORIGIN, format!("http://{api_addr}"))
        .json(&serde_json::json!({ "debrid_no_free_fallback": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(same_origin_ok.status(), StatusCode::OK);
    let view: serde_json::Value = same_origin_ok.json().await.unwrap();
    assert_eq!(view["debrid_no_free_fallback"], true);
    assert_eq!(view["enable_cnl"], false);

    let _ = tx.send(());
}

#[tokio::test]
async fn server_api_static_ui_and_cnl_endpoints() {
    let payload: Vec<u8> = (0..(32 * 1024)).map(|i| (i % 255) as u8).collect();
    let payload_arc = Arc::new(payload.clone());

    let mock_router = Router::new()
        .route(
            "/archive.tar.gz",
            any({
                let p = Arc::clone(&payload_arc);
                move |method: Method, headers: HeaderMap| {
                    let p = Arc::clone(&p);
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
                                let end: u64 = if e_str.is_empty() {
                                    total - 1
                                } else {
                                    e_str.parse::<u64>().unwrap_or(total - 1).min(total - 1)
                                };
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
                }
            }),
        )
        .route(
            "/lying-range.bin",
            any({
                let p = Arc::clone(&payload_arc);
                move |method: Method| {
                    let p = Arc::clone(&p);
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
                }
            }),
        );

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(mock_listener, mock_router).await.unwrap();
    });

    let tmp = TestTempDir::new("api");
    let save_dir = tmp.0.join("downloads");
    let engine = Arc::new(
        CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: save_dir.clone(),
            ..CoreConfig::default()
        })
        .unwrap(),
    );

    let bound = winchr_server::bind(
        Arc::clone(&engine),
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            enable_cnl: true,
            cnl_host: "127.0.0.1".to_string(),
            cnl_port: 0,
            api_token: None,
        },
    )
    .await
    .unwrap();

    let api_addr = bound.addr;
    let cnl_addr = bound.cnl_addr.expect("CNL should bind on ephemeral port");
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = bound
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    let client = reqwest::Client::new();

    // 1. Static embedded UI check + injected session token extraction
    let ui_resp = client
        .get(format!("http://{api_addr}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    assert_eq!(
        ui_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        ui_resp
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let html = ui_resp.text().await.unwrap();
    assert!(html.contains("LinkGrabber"));
    assert!(html.contains("Downloads"));
    let token = extract_meta_token(&html);
    assert_eq!(token.len(), 64);
    assert_eq!(
        html.matches(&token).count(),
        1,
        "session token must only be injected into the meta tag, not JS sentinel comparisons"
    );

    // 2. Click'n'Load endpoints check (real AES-128-CBC decryption, LinkGrabber-only staging, ignores save_dir/auto_start)
    let jd_resp = client
        .get(format!("http://{cnl_addr}/jdcheck.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(jd_resp.status(), StatusCode::OK);
    assert_eq!(jd_resp.text().await.unwrap(), "jdownloader=true;");

    let hex_key = "0123456789abcdef0123456789abcdef";
    let key_bytes: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let cnl_plain = format!("http://{mock_addr}/archive.tar.gz\n").into_bytes();
    let padded_len = ((cnl_plain.len() / 16) + 1) * 16;
    let mut cnl_buf = vec![0u8; padded_len];
    cnl_buf[..cnl_plain.len()].copy_from_slice(&cnl_plain);
    use aes::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
    use base64::Engine;
    type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
    let ct = Aes128CbcEnc::new(&key_bytes.into(), &key_bytes.into())
        .encrypt_padded_mut::<NoPadding>(&mut cnl_buf, padded_len)
        .unwrap();
    let crypted_b64 = base64::engine::general_purpose::STANDARD.encode(ct);

    let cnl_post = client
        .post(format!("http://{cnl_addr}/flash/addcrypted2"))
        .form(&[
            ("crypted", crypted_b64.as_str()),
            ("jk", &format!("function f(){{ return '{hex_key}';}}")),
            ("source", "CNL Package"),
            ("dir", "../outside_dir"),
            ("auto_start", "true"),
            ("passwords", "cnl-secret-1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(cnl_post.status(), StatusCode::OK);

    let pkgs_from_cnl: Vec<PackageWithDownloads> = client
        .get(format!("http://{api_addr}/api/packages"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pkgs_from_cnl.len(), 1);
    assert_eq!(pkgs_from_cnl[0].package.name, "CNL Package");
    assert_eq!(
        pkgs_from_cnl[0].package.save_dir,
        save_dir.to_string_lossy()
    );
    assert_eq!(
        pkgs_from_cnl[0].package.explicit_passwords,
        vec!["cnl-secret-1".to_string()]
    );
    assert_eq!(pkgs_from_cnl[0].downloads[0].filename, "archive.tar.gz");
    assert_eq!(
        pkgs_from_cnl[0].downloads[0].status,
        DownloadStatus::Grabbed
    );

    let cnl_dl_id = pkgs_from_cnl[0].downloads[0].id.clone();
    client
        .post(format!(
            "http://{api_addr}/api/downloads/{cnl_dl_id}/remove"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();

    // 2b. Settings (including AllDebrid + priority + no_free_fallback) & Cookies API endpoints
    let set_resp = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "default_chunks": 6,
            "real_debrid_key": "test_rd_9999",
            "alldebrid_key": "test_ad_5678",
            "debrid_priority": "alldebrid,real_debrid,torbox",
            "debrid_no_free_fallback": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_resp.status(), StatusCode::OK);
    let set_json: serde_json::Value = set_resp.json().await.unwrap();
    assert_eq!(set_json["default_chunks"], 6);
    assert_eq!(set_json["real_debrid_configured"], true);
    assert_eq!(set_json["real_debrid_hint"], "****9999");
    assert_eq!(set_json["alldebrid_configured"], true);
    assert_eq!(set_json["alldebrid_hint"], "****5678");
    assert_eq!(set_json["debrid_priority"], "alldebrid,real_debrid,torbox");
    assert_eq!(set_json["debrid_no_free_fallback"], true);

    let cookie_resp = client
        .post(format!("http://{api_addr}/api/cookies/import"))
        .header("X-Winchr-Token", &token)
        .body(".example.com\tTRUE\t/\tFALSE\t0\tauth\tval123\n")
        .send()
        .await
        .unwrap();
    assert_eq!(cookie_resp.status(), StatusCode::OK);
    let cookie_json: serde_json::Value = cookie_resp.json().await.unwrap();
    assert_eq!(cookie_json["imported"], 1);
    assert_eq!(cookie_json["total"], 1);

    let get_set: serde_json::Value = client
        .get(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(get_set["cookies_count"], 1);

    let clear_resp = client
        .delete(format!("http://{api_addr}/api/cookies"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(clear_resp.status(), StatusCode::OK);

    // 2c. Passwords & Plugins API endpoints + delete_after_extract toggle
    let set_extract = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "delete_after_extract": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_extract.status(), StatusCode::OK);
    let set_extract_json: serde_json::Value = set_extract.json().await.unwrap();
    assert_eq!(set_extract_json["delete_after_extract"], true);

    let pw_add = client
        .post(format!("http://{api_addr}/api/passwords"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "password": "secret-pass" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pw_add.status(), StatusCode::CREATED);
    let pw_json: serde_json::Value = pw_add.json().await.unwrap();
    let pw_id = pw_json["id"].as_str().unwrap().to_string();

    let pw_list: Vec<serde_json::Value> = client
        .get(format!("http://{api_addr}/api/passwords"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pw_list.len(), 1);
    assert_eq!(pw_list[0]["password"], "secret-pass");

    let pw_del = client
        .delete(format!("http://{api_addr}/api/passwords/{pw_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(pw_del.status(), StatusCode::OK);

    let plugins_list: Vec<serde_json::Value> = client
        .get(format!("http://{api_addr}/api/plugins"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(plugins_list.iter().all(|p| p["name"].is_string()));

    let reload_resp = client
        .post(format!("http://{api_addr}/api/plugins/reload"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(reload_resp.status(), StatusCode::OK);

    // 2d. External tools endpoint, media/clipboard settings persistence, and explicit media fallback
    let tools_resp = client
        .get(format!("http://{api_addr}/api/tools"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(tools_resp.status(), StatusCode::OK);
    let tools_json: serde_json::Value = tools_resp.json().await.unwrap();
    let tools_obj = tools_json.as_object().unwrap();
    for expected_key in ["7z", "unrar", "yt-dlp", "ffmpeg", "looker"] {
        assert!(
            tools_obj.contains_key(expected_key),
            "missing key {expected_key} in /api/tools response"
        );
    }

    let phase3_settings = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "clipboard_watch": false,
            "ytdlp_path": "nonexistent-ytdlp-test-bin",
            "ffmpeg_path": "nonexistent-ffmpeg-test-bin"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(phase3_settings.status(), StatusCode::OK);
    let phase3_settings_json: serde_json::Value = phase3_settings.json().await.unwrap();
    assert_eq!(phase3_settings_json["clipboard_watch"], false);
    assert_eq!(
        phase3_settings_json["ytdlp_path"],
        "nonexistent-ytdlp-test-bin"
    );
    assert_eq!(
        phase3_settings_json["ffmpeg_path"],
        "nonexistent-ffmpeg-test-bin"
    );

    let explicit_media_grab = client
        .post(format!("http://{api_addr}/api/grab"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "urls": [format!("http://{mock_addr}/archive.tar.gz")],
            "media": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(explicit_media_grab.status(), StatusCode::CREATED);
    let media_pkg: PackageWithDownloads = explicit_media_grab.json().await.unwrap();
    assert_eq!(media_pkg.downloads.len(), 1);
    assert_eq!(media_pkg.downloads[0].status, DownloadStatus::Offline);
    assert!(media_pkg.downloads[0]
        .error
        .as_deref()
        .unwrap_or("")
        .contains("yt-dlp"));

    let rm_media_resp = client
        .post(format!(
            "http://{api_addr}/api/downloads/{}/remove",
            media_pkg.downloads[0].id
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(rm_media_resp.status(), StatusCode::OK);

    let reset_phase3_settings = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "clipboard_watch": true,
            "ytdlp_path": "",
            "ffmpeg_path": ""
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reset_phase3_settings.status(), StatusCode::OK);
    let reset_json: serde_json::Value = reset_phase3_settings.json().await.unwrap();
    assert_eq!(reset_json["clipboard_watch"], true);
    assert!(reset_json["ytdlp_path"].is_null());
    assert!(reset_json["ffmpeg_path"].is_null());

    // 3. Grab both true range file and lying-range fallback file -> Start -> Verify -> Remove
    let grab_resp = client
        .post(format!("http://{api_addr}/api/grab"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "urls": [
                format!("http://{mock_addr}/archive.tar.gz"),
                format!("http://{mock_addr}/lying-range.bin")
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grab_resp.status(), StatusCode::CREATED);
    let pkg: PackageWithDownloads = grab_resp.json().await.unwrap();
    assert_eq!(pkg.downloads.len(), 2);

    for (idx, dl) in pkg.downloads.iter().enumerate() {
        let mut req = client
            .post(format!("http://{api_addr}/api/downloads/{}/start", dl.id))
            .bearer_auth(&token);
        if idx == 0 {
            req = req.json(&serde_json::json!({ "format_id": "best" }));
        }
        let start_resp = req.send().await.unwrap();
        assert_eq!(start_resp.status(), StatusCode::OK);
    }

    // Poll packages until both complete
    let mut completed = false;
    for _ in 0..60 {
        let pkgs: Vec<PackageWithDownloads> = client
            .get(format!("http://{api_addr}/api/packages"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if pkgs[0]
            .downloads
            .iter()
            .all(|d| d.status == DownloadStatus::Completed)
        {
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(completed, "downloads did not reach completed status");
    assert_eq!(
        std::fs::read(save_dir.join("archive.tar.gz")).unwrap(),
        payload
    );
    assert_eq!(
        std::fs::read(save_dir.join("lying-range.bin")).unwrap(),
        payload
    );

    for dl in &pkg.downloads {
        let rm_resp = client
            .post(format!("http://{api_addr}/api/downloads/{}/remove", dl.id))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(rm_resp.status(), StatusCode::OK);
    }

    let pkgs_after: Vec<PackageWithDownloads> = client
        .get(format!("http://{api_addr}/api/packages"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(pkgs_after.is_empty());

    let _ = tx.send(());
}

#[tokio::test]
async fn phase4a_rules_hooks_and_container_endpoints() {
    use axum::routing::post;

    let tmp = TestTempDir::new("phase4a_api");
    let save_dir = tmp.0.join("downloads");
    let engine = Arc::new(
        CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: save_dir,
            ..CoreConfig::default()
        })
        .unwrap(),
    );

    let mock_app = Router::new()
        .route("/hook-test", post(|| async { "hook ok" }))
        .route(
            "/demo/file.zip",
            any(|method: Method| async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, "4")
                    .body(if method == Method::HEAD {
                        Body::empty()
                    } else {
                        Body::from("test")
                    })
                    .unwrap()
            }),
        );
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    let bound = winchr_server::bind(
        Arc::clone(&engine),
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    let api_addr = bound.addr;
    let token = bound.api_token().to_string();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = bound
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    let client = reqwest::Client::new();

    // Unauthenticated mutating calls fail with 401
    for path in ["/api/rules", "/api/hooks", "/api/grab/container"] {
        let resp = client
            .post(format!("http://{api_addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 1. Rules CRUD + dry-run /api/rules/test + JSON import
    let create_rule = client
        .post(format!("http://{api_addr}/api/rules"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Zip organizer",
            "enabled": true,
            "priority": 50,
            "stop_on_match": true,
            "conditions": { "extension": "^zip$" },
            "actions": {
                "package_name": "Archives-<host>",
                "filename": "<filename_no_ext>_tagged.<ext>",
                "priority": "low"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_rule.status(), StatusCode::CREATED);
    let rule_json: serde_json::Value = create_rule.json().await.unwrap();
    let rule_id = rule_json["id"].as_str().unwrap().to_string();

    let test_rule = client
        .post(format!("http://{api_addr}/api/rules/test"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "url": format!("http://{mock_addr}/demo/file.zip")
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(test_rule.status(), StatusCode::OK);
    let eval: serde_json::Value = test_rule.json().await.unwrap();
    assert_eq!(eval["filename"], "file_tagged.zip");
    assert_eq!(eval["priority"], "low");

    let put_rule = client
        .put(format!("http://{api_addr}/api/rules/{rule_id}"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Zip organizer updated",
            "enabled": true,
            "priority": 60,
            "stop_on_match": true,
            "conditions": { "extension": "^zip$" },
            "actions": { "package_name": "UpdatedZipPkg" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_rule.status(), StatusCode::OK);
    assert_eq!(
        put_rule.json::<serde_json::Value>().await.unwrap()["name"],
        "Zip organizer updated"
    );

    let rules_list: Vec<serde_json::Value> = client
        .get(format!("http://{api_addr}/api/rules"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rules_list.len(), 1);

    let del_rule = client
        .delete(format!("http://{api_addr}/api/rules/{rule_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_rule.status(), StatusCode::OK);

    // 2. Hooks CRUD + /api/hooks/:id/test
    let create_hook = client
        .post(format!("http://{api_addr}/api/hooks"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Webhook Test",
            "event": "on_package_complete",
            "hook_type": "webhook",
            "target": format!("http://{mock_addr}/hook-test"),
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_hook.status(), StatusCode::CREATED);
    let hook_json: serde_json::Value = create_hook.json().await.unwrap();
    let hook_id = hook_json["id"].as_str().unwrap().to_string();

    let hook_test = client
        .post(format!("http://{api_addr}/api/hooks/{hook_id}/test"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(hook_test.status(), StatusCode::OK);
    let hook_test_res: serde_json::Value = hook_test.json().await.unwrap();
    assert_eq!(hook_test_res["ok"], true);

    let del_hook = client
        .delete(format!("http://{api_addr}/api/hooks/{hook_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_hook.status(), StatusCode::OK);

    // 3. Container import (.meta4 valid vs malformed .dlc 400 Bad Request)
    let bad_dlc = client
        .post(format!("http://{api_addr}/api/grab/container"))
        .bearer_auth(&token)
        .header("X-Filename", "broken.dlc")
        .body("too-short-dlc")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_dlc.status(), StatusCode::BAD_REQUEST);

    let metalink_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
        <metalink xmlns="urn:ietf:params:xml:ns:metalink">
          <identity>Metalink Demo</identity>
          <file name="file.zip"><url>http://{mock_addr}/demo/file.zip</url></file>
        </metalink>"#
    );
    let ok_container = client
        .post(format!("http://{api_addr}/api/grab/container"))
        .bearer_auth(&token)
        .header("X-Filename", "demo.meta4")
        .body(metalink_xml)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_container.status(), StatusCode::CREATED);
    let pkg: PackageWithDownloads = ok_container.json().await.unwrap();
    assert_eq!(pkg.package.name, "Metalink Demo");
    assert_eq!(pkg.downloads.len(), 1);
    assert_eq!(pkg.downloads[0].status, DownloadStatus::Grabbed);

    // 4. Settings TLS profile live switching + /api/tools browser_tls_compiled field
    let tools_json: serde_json::Value = client
        .get(format!("http://{api_addr}/api/tools"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        tools_json["browser_tls_compiled"],
        winchr_core::is_browser_tls_compiled()
    );

    let set_resp = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "tls_profile": "firefox" }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_resp.status(), StatusCode::OK);
    let set_json: serde_json::Value = set_resp.json().await.unwrap();
    assert_eq!(set_json["tls_profile"], "firefox");
    assert_eq!(
        set_json["browser_tls_compiled"],
        winchr_core::is_browser_tls_compiled()
    );

    let _ = tx.send(());
}

#[tokio::test]
async fn session_token_file_lifecycle_and_roundtrip() {
    let tmp = TestTempDir::new("session_token");
    let save_dir = tmp.0.join("downloads");
    let db_path = tmp.0.join("winchr.db");
    let expected_token_path = tmp.0.join("session.token");

    let engine = Arc::new(
        CoreEngine::new(CoreConfig {
            db_path,
            default_save_dir: save_dir,
            ..CoreConfig::default()
        })
        .unwrap(),
    );

    let bound = winchr_server::bind(
        Arc::clone(&engine),
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        bound.session_token_path(),
        Some(expected_token_path.as_path())
    );
    assert!(
        expected_token_path.exists(),
        "session.token should be written on server startup"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&expected_token_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "session.token must have 0600 permissions");
    }

    let api_addr = bound.addr;
    let bound_token = bound.api_token().to_string();
    let file_token = std::fs::read_to_string(&expected_token_path).unwrap();
    assert_eq!(file_token.trim(), bound_token);

    let (tx, rx) = oneshot::channel::<()>();
    let serve_handle = tokio::spawn(async move {
        bound
            .serve(async move {
                let _ = rx.await;
            })
            .await
    });

    // Authenticate against live server using the token read from session.token
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(file_token.trim())
        .json(&serde_json::json!({ "default_chunks": 3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let _ = tx.send(());
    serve_handle.await.unwrap().unwrap();
    assert!(
        !expected_token_path.exists(),
        "session.token should be removed on clean shutdown"
    );

    // Best-effort cleanup when session.token is already removed before shutdown
    let bound2 = winchr_server::bind(
        Arc::clone(&engine),
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    assert!(expected_token_path.exists());
    std::fs::remove_file(&expected_token_path).unwrap();

    let (tx2, rx2) = oneshot::channel::<()>();
    let serve_handle2 = tokio::spawn(async move {
        bound2
            .serve(async move {
                let _ = rx2.await;
            })
            .await
    });
    let _ = tx2.send(());
    serve_handle2.await.unwrap().unwrap();
}

#[tokio::test]
async fn extension_origin_auth_cnl_forward_and_watch_dir_settings() {
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
    use base64::Engine;

    let mock_router = Router::new().route(
        "/{*path}",
        any(|method: Method| async move {
            let mut builder = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, "16")
                .header(header::ACCEPT_RANGES, "bytes");
            if method == Method::HEAD {
                return builder.body(Body::empty()).unwrap();
            }
            builder = builder.header(header::CONTENT_TYPE, "application/octet-stream");
            builder.body(Body::from("0123456789abcdef")).unwrap()
        }),
    );
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(mock_listener, mock_router).await.unwrap();
    });

    let tmp = TestTempDir::new("ext_cnl");
    let save_dir = tmp.0.join("downloads");
    let watch_dir = tmp.0.join("watch");
    let engine = Arc::new(
        CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: save_dir,
            ..CoreConfig::default()
        })
        .unwrap(),
    );

    let bound = winchr_server::bind(
        Arc::clone(&engine),
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            enable_cnl: false,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();

    let api_addr = bound.addr;
    let token = bound.api_token().to_string();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = bound
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    let client = reqwest::Client::new();
    let chrome_origin = "chrome-extension://abcdefghijklmnop";
    let firefox_origin = "moz-extension://12345678-1234-1234-1234-1234567890ab";

    // Build encrypted Click'n'Load payload
    let hex_key = "fedcba9876543210fedcba9876543210";
    let key_bytes: [u8; 16] = [
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    let cnl_plain = format!("http://{mock_addr}/ext-cnl.zip\n").into_bytes();
    let mut cnl_buf = vec![0u8; cnl_plain.len() + 16];
    cnl_buf[..cnl_plain.len()].copy_from_slice(&cnl_plain);
    type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
    let ct = Aes128CbcEnc::new(&key_bytes.into(), &key_bytes.into())
        .encrypt_padded_mut::<Pkcs7>(&mut cnl_buf, cnl_plain.len())
        .unwrap();
    let crypted_b64 = base64::engine::general_purpose::STANDARD.encode(ct);
    let jk_fn = format!("function f(){{ return '{hex_key}';}}");

    // 1. chrome-extension:// WITHOUT Bearer token is rejected (401)
    let no_tok_grab = client
        .post(format!("http://{api_addr}/api/grab"))
        .header(header::ORIGIN, chrome_origin)
        .json(&serde_json::json!({ "urls": [format!("http://{mock_addr}/a.zip")] }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_tok_grab.status(), StatusCode::UNAUTHORIZED);

    let no_tok_cnl = client
        .post(format!("http://{api_addr}/api/cnl/forward"))
        .header(header::ORIGIN, chrome_origin)
        .json(&serde_json::json!({ "crypted": crypted_b64, "jk": jk_fn }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_tok_cnl.status(), StatusCode::UNAUTHORIZED);

    // X-Winchr-Token alone (without Authorization: Bearer) is rejected for extension origins
    let custom_hdr_only = client
        .post(format!("http://{api_addr}/api/grab"))
        .header(header::ORIGIN, chrome_origin)
        .header("X-Winchr-Token", &token)
        .json(&serde_json::json!({ "urls": [format!("http://{mock_addr}/a.zip")] }))
        .send()
        .await
        .unwrap();
    assert_eq!(custom_hdr_only.status(), StatusCode::UNAUTHORIZED);

    // 2. https://evil.example is still rejected (403) even with valid Bearer token
    let evil_grab = client
        .post(format!("http://{api_addr}/api/grab"))
        .bearer_auth(&token)
        .header(header::ORIGIN, "https://evil.example")
        .json(&serde_json::json!({ "urls": [format!("http://{mock_addr}/a.zip")] }))
        .send()
        .await
        .unwrap();
    assert_eq!(evil_grab.status(), StatusCode::FORBIDDEN);

    let evil_cnl = client
        .post(format!("http://{api_addr}/api/cnl/forward"))
        .bearer_auth(&token)
        .header(header::ORIGIN, "https://evil.example")
        .json(&serde_json::json!({ "crypted": crypted_b64, "jk": jk_fn }))
        .send()
        .await
        .unwrap();
    assert_eq!(evil_cnl.status(), StatusCode::FORBIDDEN);

    // 3. chrome-extension:// WITH valid Bearer token is allowed on /api/grab & /api/auth/check
    let auth_check_ok = client
        .get(format!("http://{api_addr}/api/auth/check"))
        .bearer_auth(&token)
        .header(header::ORIGIN, chrome_origin)
        .header("Sec-Fetch-Site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(auth_check_ok.status(), StatusCode::OK);
    assert_eq!(
        auth_check_ok
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some(chrome_origin)
    );

    let ext_grab_ok = client
        .post(format!("http://{api_addr}/api/grab"))
        .bearer_auth(&token)
        .header(header::ORIGIN, chrome_origin)
        .header("Sec-Fetch-Site", "cross-site")
        .json(&serde_json::json!({
            "urls": [format!("http://{mock_addr}/from-ext.bin")],
            "package_name": "Extension Tab",
            "auto_start": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ext_grab_ok.status(), StatusCode::CREATED);
    assert_eq!(
        ext_grab_ok
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some(chrome_origin)
    );

    // 4. POST /api/cnl/forward from chrome-extension:// and moz-extension:// works with Bearer token
    let preflight = client
        .request(
            Method::OPTIONS,
            format!("http://{api_addr}/api/cnl/forward"),
        )
        .header(header::ORIGIN, firefox_origin)
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some(firefox_origin)
    );

    let ext_cnl_ok = client
        .post(format!("http://{api_addr}/api/cnl/forward"))
        .bearer_auth(&token)
        .header(header::ORIGIN, chrome_origin)
        .json(&serde_json::json!({
            "crypted": crypted_b64,
            "jk": jk_fn,
            "passwords": ["cnl-pw-1"],
            "source": "Remote CNL"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ext_cnl_ok.status(), StatusCode::CREATED);
    let cnl_pkg: PackageWithDownloads = ext_cnl_ok.json().await.unwrap();
    assert_eq!(cnl_pkg.package.name, "Remote CNL");
    assert_eq!(
        cnl_pkg.package.explicit_passwords,
        vec!["cnl-pw-1".to_string()]
    );
    assert_eq!(cnl_pkg.downloads[0].filename, "ext-cnl.zip");
    assert_eq!(cnl_pkg.downloads[0].status, DownloadStatus::Grabbed);

    // 5. watch_dir exposed on GET /api/settings and POST /api/settings
    let watch_dir_str = watch_dir.to_string_lossy().into_owned();
    let set_resp = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "watch_dir": watch_dir_str,
            "watch_interval_secs": 3
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_resp.status(), StatusCode::OK);
    let view: serde_json::Value = set_resp.json().await.unwrap();
    assert_eq!(view["watch_dir"], watch_dir.to_string_lossy().as_ref());
    assert_eq!(view["watch_interval_secs"], 3);
    assert!(watch_dir.is_dir());

    let _ = tx.send(());
}

#[tokio::test]
async fn debrid_accounts_and_mirror_merge_split_endpoints() {
    let make_host_app = |route_path: &'static str, payload: &'static [u8]| {
        Router::new().route(
            route_path,
            any(move |method: Method| async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, payload.len().to_string())
                    .header(header::ACCEPT_RANGES, "bytes")
                    .body(if method == Method::HEAD {
                        Body::empty()
                    } else {
                        Body::from(payload.to_vec())
                    })
                    .unwrap()
            }),
        )
    };

    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = l1.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l1, make_host_app("/Game.Part01.rar", b"mirror-bytes-one"))
            .await
            .unwrap();
    });

    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = l2.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l2, make_host_app("/Game_Part01.rar", b"mirror-bytes-two"))
            .await
            .unwrap();
    });

    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = l3.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            l3,
            make_host_app("/CompletelyOther.rar", b"other-bytes-xyz"),
        )
        .await
        .unwrap();
    });

    let tmp = TestTempDir::new("mirrors_debrid");
    let engine = Arc::new(
        CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: tmp.0.join("downloads"),
            ..CoreConfig::default()
        })
        .unwrap(),
    );
    let bound = winchr_server::bind(
        Arc::clone(&engine),
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    let api_addr = bound.addr;
    let token = bound.api_token().to_string();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = bound
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    let client = reqwest::Client::new();

    // 1. /api/debrid/accounts CRUD with Premiumize, Offcloud, Debrid-Link (raw key never leaked)
    for (provider, key, expected_id, expected_hint) in [
        ("premiumize", "pm_token_abcd", "premiumize", "****abcd"),
        ("offcloud", "oc_token_efgh", "offcloud", "****efgh"),
        ("debrid-link", "dl_token_ijkl", "debrid_link", "****ijkl"),
    ] {
        let resp = client
            .post(format!("http://{api_addr}/api/debrid/accounts"))
            .bearer_auth(&token)
            .json(&serde_json::json!({ "provider": provider, "api_key": key }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body_text = resp.text().await.unwrap();
        assert!(
            !body_text.contains(key),
            "raw API key must never be returned"
        );
        let acc: serde_json::Value = serde_json::from_str(&body_text).unwrap();
        assert_eq!(acc["provider"], expected_id);
        assert_eq!(acc["hint"], expected_hint);
    }

    let list_acc: Vec<serde_json::Value> = client
        .get(format!("http://{api_addr}/api/debrid/accounts"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_acc.len(), 3);

    let del_acc = client
        .delete(format!(
            "http://{api_addr}/api/debrid/accounts/{}",
            list_acc[0]["id"].as_str().unwrap()
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_acc.status(), StatusCode::OK);

    // 2. Auto-mirror collapsing on POST /api/grab + /api/grab/mirrors/split + /api/grab/mirrors/merge
    let grab_resp = client
        .post(format!("http://{api_addr}/api/grab"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "urls": [
                format!("http://{addr1}/Game.Part01.rar"),
                format!("http://{addr2}/Game_Part01.rar"),
                format!("http://{addr3}/CompletelyOther.rar")
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grab_resp.status(), StatusCode::CREATED);
    let pkg: PackageWithDownloads = grab_resp.json().await.unwrap();
    assert_eq!(
        pkg.downloads.len(),
        2,
        "Game.Part01 and Game_Part01 should auto-collapse"
    );
    let mirrored_id = pkg.downloads[0].id.clone();
    assert_eq!(pkg.downloads[0].mirrors.len(), 2);
    let other_id = pkg.downloads[1].id.clone();
    assert!(pkg.downloads[1].mirrors.is_empty());

    // Split mirrored entry back into two separate candidates
    let split_resp = client
        .post(format!("http://{api_addr}/api/grab/mirrors/split"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "download_id": mirrored_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(split_resp.status(), StatusCode::OK);
    let split_pkg: PackageWithDownloads = split_resp.json().await.unwrap();
    assert_eq!(split_pkg.downloads.len(), 3);
    assert!(split_pkg.downloads.iter().all(|d| d.mirrors.is_empty()));

    // Force-merge first candidate and the other candidate manually
    let merge_resp = client
        .post(format!("http://{api_addr}/api/grab/mirrors/merge"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "download_ids": [mirrored_id, other_id]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(merge_resp.status(), StatusCode::OK);
    let merged_dl: winchr_core::Download = merge_resp.json().await.unwrap();
    assert_eq!(merged_dl.mirrors.len(), 2);

    let pkgs_after: Vec<PackageWithDownloads> = client
        .get(format!("http://{api_addr}/api/packages"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pkgs_after[0].downloads.len(), 2);

    let _ = tx.send(());
}

#[tokio::test]
async fn cloud_torrent_and_plugin_install_delete_api_contracts() {
    let tmp = TestTempDir::new("v03a_api");
    let plugins_dir = tmp.0.join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    std::fs::write(
        plugins_dir.join("sample.lua"),
        r#"return { name = "Sample", version = "0.1.0", domains = { "sample.example" }, resolve = function(u) return u end }"#,
    )
    .unwrap();

    let engine = Arc::new(
        CoreEngine::new(CoreConfig {
            db_path: tmp.0.join("winchr.db"),
            default_save_dir: tmp.0.join("downloads"),
            plugins_dir: plugins_dir.clone(),
            ..CoreConfig::default()
        })
        .unwrap(),
    );

    let bound = winchr_server::bind(
        Arc::clone(&engine),
        ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            api_token: Some("v03a-test-token".to_string()),
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    let api_addr = bound.addr;
    let token = bound.api_token().to_string();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = bound
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    let client = reqwest::Client::new();

    // GET /api/plugins includes version metadata
    let listed: Vec<serde_json::Value> = client
        .get(format!("http://{api_addr}/api/plugins"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["filename"], "sample.lua");
    assert_eq!(listed[0]["version"], "0.1.0");

    // POST /api/plugins/install requires Bearer auth and rejects non-https URL
    let no_auth = client
        .post(format!("http://{api_addr}/api/plugins/install"))
        .json(&serde_json::json!({ "url": "https://example.com/a.lua" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

    let bad_scheme = client
        .post(format!("http://{api_addr}/api/plugins/install"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "url": "http://example.com/a.lua" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_scheme.status(), StatusCode::BAD_REQUEST);

    // DELETE /api/plugins/{filename} rejects traversal & non-.lua, deletes valid plugin
    let bad_del = client
        .delete(format!("http://{api_addr}/api/plugins/..%2Fsample.lua"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_del.status(), StatusCode::BAD_REQUEST);

    let bad_ext = client
        .delete(format!("http://{api_addr}/api/plugins/sample.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ext.status(), StatusCode::BAD_REQUEST);

    let ok_del = client
        .delete(format!("http://{api_addr}/api/plugins/sample.lua"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_del.status(), StatusCode::OK);
    assert!(!plugins_dir.join("sample.lua").exists());

    let missing_del = client
        .delete(format!("http://{api_addr}/api/plugins/sample.lua"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_del.status(), StatusCode::NOT_FOUND);

    // Magnet & .torrent fail cleanly with 409 Conflict when no Debrid provider is configured
    let mag_resp = client
        .post(format!("http://{api_addr}/api/grab"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "urls": ["magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mag_resp.status(), StatusCode::CONFLICT);

    let tor_resp = client
        .post(format!("http://{api_addr}/api/grab/container"))
        .bearer_auth(&token)
        .header("X-Filename", "distro.torrent")
        .body(b"d8:announce4:test4:infode".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(tor_resp.status(), StatusCode::CONFLICT);

    // v0.3B resilience & proxy settings validation + persistence
    let bad_proxy = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "proxy_list": "ftp://invalid-proxy:21" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_proxy.status(), StatusCode::BAD_REQUEST);

    let ok_resilience = client
        .post(format!("http://{api_addr}/api/settings"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "max_speed_kbps": 512,
            "min_free_disk_mb": 2048,
            "delete_archives_after_extract": true,
            "proxy_list": "http://u:p@127.0.0.1:8080\nsocks5://127.0.0.1:1080"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resilience.status(), StatusCode::OK);
    let saved_res: serde_json::Value = ok_resilience.json().await.unwrap();
    assert_eq!(saved_res["max_speed_kbps"], 512);
    assert_eq!(saved_res["min_free_disk_mb"], 2048);
    assert_eq!(saved_res["delete_archives_after_extract"], true);

    let _ = tx.send(());
}
