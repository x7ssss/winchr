use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use winchr_core::{CoreConfig, CoreEngine, PackageWithDownloads};
use winchr_server::ServerConfig;

#[derive(Debug, Parser)]
#[command(name = "winchr", version, about = "Native zero-bloat download manager")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the headless winchr HTTP/WebSocket daemon
    Daemon {
        /// Host address to bind the HTTP/UI server
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Port to bind the HTTP/UI server
        #[arg(long, default_value_t = 8080)]
        port: u16,

        /// Enable Click'n'Load listener on 127.0.0.1:9666
        #[arg(long, default_value_t = false)]
        cnl: bool,

        /// Path to SQLite database file
        #[arg(long)]
        db: Option<PathBuf>,

        /// Default directory for completed downloads
        #[arg(long)]
        save_dir: Option<PathBuf>,

        /// Optional directory for in-progress downloads (promoted cleanly on completion)
        #[arg(long)]
        incomplete_dir: Option<PathBuf>,

        /// Default concurrent chunks per segmented download
        #[arg(long, default_value_t = 4)]
        chunks: usize,
    },

    /// Probe and send one or more URLs to a running winchr daemon
    Add {
        /// URL(s) to probe and add
        #[arg(required = true)]
        urls: Vec<String>,

        /// Base URL of the running winchr daemon
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        server: String,

        /// API session token (defaults to WINCHR_API_TOKEN or <config_dir>/session.token)
        #[arg(long)]
        token: Option<String>,

        /// Config directory containing session.token (defaults to winchr data dir)
        #[arg(long)]
        config_dir: Option<PathBuf>,

        /// Only probe and add to LinkGrabber without starting downloads
        #[arg(long, default_value_t = false)]
        grab_only: bool,

        /// Optional custom package name
        #[arg(long)]
        package: Option<String>,

        /// Optional target save directory
        #[arg(long)]
        save_dir: Option<String>,
    },
}

#[derive(Debug, Serialize)]
struct GrabPayload {
    urls: Vec<String>,
    package_name: Option<String>,
    save_dir: Option<String>,
    auto_start: bool,
}

#[derive(Debug, Deserialize)]
struct ErrorPayload {
    error: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Daemon {
            host,
            port,
            cnl,
            db,
            save_dir,
            incomplete_dir,
            chunks,
        } => {
            run_daemon(host, port, cnl, db, save_dir, incomplete_dir, chunks).await?;
        }
        Commands::Add {
            urls,
            server,
            token,
            config_dir,
            grab_only,
            package,
            save_dir,
        } => {
            run_add(
                urls, server, token, config_dir, !grab_only, package, save_dir,
            )
            .await?;
        }
    }

    Ok(())
}

async fn run_daemon(
    host: String,
    port: u16,
    enable_cnl: bool,
    db: Option<PathBuf>,
    save_dir: Option<PathBuf>,
    incomplete_dir: Option<PathBuf>,
    chunks: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut core_config = CoreConfig {
        default_chunks: chunks.max(1),
        ..CoreConfig::default()
    };
    if let Some(db_path) = db {
        core_config.db_path = db_path;
    }
    if let Some(dir) = save_dir {
        core_config.default_save_dir = dir;
    }
    if let Some(inc_dir) = incomplete_dir {
        core_config.incomplete_dir = Some(inc_dir);
    }

    let engine = Arc::new(CoreEngine::new(core_config)?);
    if let Err(err) = engine.install_starter_plugins() {
        warn!("failed installing starter plugins: {err}");
    }
    let env_token_configured = std::env::var("WINCHR_API_TOKEN")
        .ok()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let server_config = ServerConfig {
        host,
        port,
        enable_cnl,
        ..ServerConfig::default()
    };

    let bound = winchr_server::bind(Arc::clone(&engine), server_config).await?;
    info!("winchr daemon listening on http://{}", bound.addr);
    if env_token_configured {
        info!("API session token loaded from WINCHR_API_TOKEN");
    } else if let Some(token_path) = bound.session_token_path() {
        info!(
            "API session token generated for this session (written to {})",
            token_path.display()
        );
    } else {
        info!("API session token generated for this session (UI auto-injected; set WINCHR_API_TOKEN for fixed headless auth)");
    }
    if let Some(cnl_addr) = bound.cnl_addr {
        info!("Click'n'Load listening on http://{cnl_addr}");
    }

    let engine_for_shutdown = Arc::clone(&engine);
    let shutdown = async move {
        let _ = tokio::signal::ctrl_c().await;
        info!("shutdown signal received, pausing active downloads...");
        engine_for_shutdown.shutdown().await;
    };

    bound.serve(shutdown).await?;
    Ok(())
}

fn resolve_client_token(
    cli_token: Option<&str>,
    env_token: Option<&str>,
    config_dir: &Path,
) -> Result<String, String> {
    if let Some(tok) = cli_token.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(tok.to_string());
    }
    if let Some(tok) = env_token.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(tok.to_string());
    }

    let token_path = winchr_server::session_token_path(config_dir);
    let raw = match std::fs::read_to_string(&token_path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "no API token found ({} does not exist); start `winchr daemon` or pass `--token`",
                token_path.display()
            ));
        }
        Err(err) => {
            return Err(format!(
                "failed to read session token from {}: {err}; start `winchr daemon` or pass `--token`",
                token_path.display()
            ));
        }
    };

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "session token file {} is empty; restart `winchr daemon` or pass `--token`",
            token_path.display()
        ));
    }

    Ok(trimmed.to_string())
}

async fn run_add(
    urls: Vec<String>,
    server: String,
    token: Option<String>,
    config_dir: Option<PathBuf>,
    auto_start: bool,
    package_name: Option<String>,
    save_dir: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let env_token = std::env::var("WINCHR_API_TOKEN").ok();
    run_add_with_env(
        urls,
        server,
        token,
        config_dir,
        auto_start,
        package_name,
        save_dir,
        env_token.as_deref(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_add_with_env(
    urls: Vec<String>,
    server: String,
    token: Option<String>,
    config_dir: Option<PathBuf>,
    auto_start: bool,
    package_name: Option<String>,
    save_dir: Option<String>,
    env_token: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = format!("{}/api/grab", server.trim_end_matches('/'));
    let effective_config_dir = config_dir.unwrap_or_else(CoreConfig::default_config_dir);
    let resolved_token = resolve_client_token(token.as_deref(), env_token, &effective_config_dir)
        .map_err(std::io::Error::other)?;
    let client = reqwest::Client::new();
    let payload = GrabPayload {
        urls,
        package_name,
        save_dir,
        auto_start,
    };

    let resp = client
        .post(&endpoint)
        .bearer_auth(&resolved_token)
        .json(&payload)
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        let msg = match resp.json::<ErrorPayload>().await {
            Ok(err) => err.error,
            Err(_) => format!("server returned HTTP {status}"),
        };
        return Err(msg.into());
    }

    let pkg: PackageWithDownloads = resp.json().await?;
    println!("Package: {} ({})", pkg.package.name, pkg.package.id);
    for dl in &pkg.downloads {
        let size = dl
            .total_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".to_string());
        println!(
            "  [{}] {} ({}) -> {}",
            dl.status.as_str(),
            dl.filename,
            size,
            dl.id
        );
        if let Some(err) = &dl.error {
            println!("    error: {err}");
        }
    }

    Ok(())
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut unit = 0usize;
    while val >= 1024.0 && unit + 1 < UNITS.len() {
        val /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "winchr_cli_{prefix}_{}_{}",
                std::process::id(),
                seq
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn resolve_client_token_reads_trims_and_respects_precedence() {
        let tmp = TempDirGuard::new("precedence");
        let missing_err = resolve_client_token(None, None, &tmp.0).unwrap_err();
        assert!(
            missing_err.contains("winchr daemon") && missing_err.contains("--token"),
            "missing-token error should guide user: {missing_err}"
        );

        let token_path = winchr_server::session_token_path(&tmp.0);
        std::fs::write(&token_path, "   \r\n ").unwrap();
        let empty_err = resolve_client_token(None, None, &tmp.0).unwrap_err();
        assert!(empty_err.contains("winchr daemon") && empty_err.contains("--token"));

        std::fs::write(&token_path, "  file-tok-123\r\n").unwrap();
        assert_eq!(
            resolve_client_token(None, None, &tmp.0).unwrap(),
            "file-tok-123"
        );
        assert_eq!(
            resolve_client_token(None, Some(" env-tok-456 "), &tmp.0).unwrap(),
            "env-tok-456"
        );
        assert_eq!(
            resolve_client_token(Some(" cli-tok-789 "), Some("env-tok-456"), &tmp.0).unwrap(),
            "cli-tok-789"
        );
    }

    #[tokio::test]
    async fn cli_add_auto_authenticates_via_session_token_roundtrip() {
        let tmp = TempDirGuard::new("roundtrip");
        let save_dir = tmp.0.join("downloads");
        let db_path = tmp.0.join("winchr.db");

        // Minimal HTTP stub for link probing (HEAD /sample.bin -> 200 OK)
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = mock_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let body = b"ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    if !buf.starts_with(b"HEAD ") {
                        let _ = stream.write_all(body).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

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

        let api_addr = bound.addr;
        let token_path = winchr_server::session_token_path(&tmp.0);
        assert!(token_path.exists());
        assert_eq!(
            std::fs::read_to_string(&token_path).unwrap().trim(),
            bound.api_token()
        );

        let (tx, rx) = oneshot::channel::<()>();
        let serve_handle = tokio::spawn(async move {
            bound
                .serve(async move {
                    let _ = rx.await;
                })
                .await
        });

        run_add_with_env(
            vec![format!("http://{mock_addr}/sample.bin")],
            format!("http://{api_addr}"),
            None,
            Some(tmp.0.clone()),
            false,
            Some("CLI Roundtrip".to_string()),
            None,
            None,
        )
        .await
        .expect("winchr add should auto-auth from session.token");

        let pkgs = engine.list_packages().await.unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].package.name, "CLI Roundtrip");
        assert_eq!(pkgs[0].downloads[0].filename, "sample.bin");

        let _ = tx.send(());
        serve_handle.await.unwrap().unwrap();
        assert!(!token_path.exists());
    }
}
