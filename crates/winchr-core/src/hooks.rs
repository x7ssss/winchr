use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tracing::{info, warn};
use url::Url;

use crate::error::{CoreError, CoreResult};

pub const DEFAULT_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_SHELL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    OnPackageComplete,
    OnExtractComplete,
}

impl HookEvent {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OnPackageComplete => "on_package_complete",
            Self::OnExtractComplete => "on_extract_complete",
        }
    }
}

impl FromStr for HookEvent {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "on_package_complete" => Ok(Self::OnPackageComplete),
            "on_extract_complete" => Ok(Self::OnExtractComplete),
            other => Err(CoreError::InvalidInput(format!(
                "unknown hook event: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookType {
    Webhook,
    Shell,
}

impl HookType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Shell => "shell",
        }
    }
}

impl FromStr for HookType {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "webhook" => Ok(Self::Webhook),
            "shell" => Ok(Self::Shell),
            other => Err(CoreError::InvalidInput(format!(
                "unknown hook type: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookEntry {
    pub id: String,
    pub name: String,
    pub event: HookEvent,
    pub hook_type: HookType,
    pub target: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HookInput {
    pub name: String,
    pub event: HookEvent,
    pub hook_type: HookType,
    pub target: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookPayload {
    pub event: HookEvent,
    pub package_id: String,
    pub package_name: String,
    pub save_dir: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookExecutionResult {
    pub hook_id: String,
    pub hook_name: String,
    pub ok: bool,
    pub detail: String,
}

pub fn validate_hook_input(input: &HookInput) -> CoreResult<()> {
    if input.name.trim().is_empty() {
        return Err(CoreError::InvalidInput(
            "hook name cannot be empty".to_string(),
        ));
    }
    let target = input.target.trim();
    if target.is_empty() {
        return Err(CoreError::InvalidInput(
            "hook target cannot be empty".to_string(),
        ));
    }
    if input.hook_type == HookType::Webhook {
        let parsed = Url::parse(target)
            .map_err(|e| CoreError::InvalidInput(format!("invalid webhook URL '{target}': {e}")))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(CoreError::InvalidInput(
                "webhook URL must use http:// or https://".to_string(),
            ));
        }
    }
    Ok(())
}

pub async fn fire_matching_hooks(
    client: &reqwest::Client,
    hooks: &[HookEntry],
    payload: &HookPayload,
    shell_timeout: Duration,
) {
    for hook in hooks {
        if !hook.enabled || hook.event != payload.event {
            continue;
        }
        let res = execute_hook(client, hook, payload, shell_timeout).await;
        if res.ok {
            info!(
                hook_id = %hook.id,
                event = %payload.event.as_str(),
                "executed hook '{}': {}",
                hook.name,
                res.detail
            );
        } else {
            warn!(
                hook_id = %hook.id,
                event = %payload.event.as_str(),
                "hook '{}' failed: {}",
                hook.name,
                res.detail
            );
        }
    }
}

pub async fn execute_hook(
    client: &reqwest::Client,
    hook: &HookEntry,
    payload: &HookPayload,
    shell_timeout: Duration,
) -> HookExecutionResult {
    match hook.hook_type {
        HookType::Webhook => match execute_webhook(client, hook, payload).await {
            Ok(detail) => HookExecutionResult {
                hook_id: hook.id.clone(),
                hook_name: hook.name.clone(),
                ok: true,
                detail,
            },
            Err(err) => HookExecutionResult {
                hook_id: hook.id.clone(),
                hook_name: hook.name.clone(),
                ok: false,
                detail: err,
            },
        },
        HookType::Shell => match execute_shell(hook, payload, shell_timeout).await {
            Ok(detail) => HookExecutionResult {
                hook_id: hook.id.clone(),
                hook_name: hook.name.clone(),
                ok: true,
                detail,
            },
            Err(err) => HookExecutionResult {
                hook_id: hook.id.clone(),
                hook_name: hook.name.clone(),
                ok: false,
                detail: err,
            },
        },
    }
}

async fn execute_webhook(
    client: &reqwest::Client,
    hook: &HookEntry,
    payload: &HookPayload,
) -> Result<String, String> {
    let resp = client
        .post(hook.target.trim())
        .timeout(DEFAULT_WEBHOOK_TIMEOUT)
        .json(payload)
        .send()
        .await
        .map_err(|e| format!("webhook request failed: {e}"))?;

    let status = resp.status();
    if status.is_success() {
        Ok(format!("HTTP {status}"))
    } else {
        let body = resp.text().await.unwrap_or_default();
        let summary = body.lines().next().unwrap_or("").trim();
        if summary.is_empty() {
            Err(format!("webhook returned HTTP {status}"))
        } else {
            Err(format!("webhook returned HTTP {status}: {summary}"))
        }
    }
}

async fn execute_shell(
    hook: &HookEntry,
    payload: &HookPayload,
    shell_timeout: Duration,
) -> Result<String, String> {
    let files_json = serde_json::to_string(&payload.files).unwrap_or_else(|_| "[]".to_string());
    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd");
        c.arg("/C");
        c.as_std_mut().raw_arg(hook.target.trim());
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.arg("-c").arg(hook.target.trim());
        c
    };

    // Pass all untrusted package metadata via env vars instead of command string interpolation.
    cmd.env("WINCHR_EVENT", payload.event.as_str())
        .env("WINCHR_PACKAGE_ID", &payload.package_id)
        .env("WINCHR_PACKAGE_NAME", &payload.package_name)
        .env("WINCHR_SAVE_DIR", &payload.save_dir)
        .env("WINCHR_FILES_JSON", files_json)
        .kill_on_drop(true);

    let timed = tokio::time::timeout(shell_timeout, cmd.output()).await;
    let output = match timed {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => return Err(format!("failed spawning shell hook: {err}")),
        Err(_) => {
            return Err(format!(
                "shell hook timed out after {}s",
                shell_timeout.as_secs()
            ))
        }
    };

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if stdout.is_empty() {
            Ok("exit status 0".to_string())
        } else {
            Ok(stdout)
        }
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!("exit {}: {}", output.status, msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn webhook_hook_serializes_and_posts_expected_payload() {
        let received: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let received_clone = Arc::clone(&received);

        let app = Router::new()
            .route(
                "/hook",
                post(
                    |State(slot): State<Arc<Mutex<Option<serde_json::Value>>>>,
                     Json(body): Json<serde_json::Value>| async move {
                        *slot.lock().unwrap() = Some(body);
                        "ok"
                    },
                ),
            )
            .with_state(received_clone);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let hook = HookEntry {
            id: "h1".to_string(),
            name: "Webhook Notify".to_string(),
            event: HookEvent::OnPackageComplete,
            hook_type: HookType::Webhook,
            target: format!("http://{addr}/hook"),
            enabled: true,
        };
        let payload = HookPayload {
            event: HookEvent::OnPackageComplete,
            package_id: "pkg-42".to_string(),
            package_name: "Linux ISO".to_string(),
            save_dir: "/downloads".to_string(),
            files: vec!["debian.iso".to_string()],
        };

        let res = execute_hook(
            &reqwest::Client::new(),
            &hook,
            &payload,
            DEFAULT_SHELL_TIMEOUT,
        )
        .await;
        assert!(res.ok, "webhook failed: {}", res.detail);

        let captured = received.lock().unwrap().take().expect("payload missing");
        assert_eq!(captured["event"], "on_package_complete");
        assert_eq!(captured["package_id"], "pkg-42");
        assert_eq!(captured["package_name"], "Linux ISO");
        assert_eq!(captured["save_dir"], "/downloads");
        assert_eq!(captured["files"], serde_json::json!(["debian.iso"]));
    }

    #[tokio::test]
    async fn shell_hook_passes_env_vars_cleanly() {
        let target_cmd = if cfg!(windows) {
            "echo %WINCHR_EVENT%;%WINCHR_PACKAGE_NAME%;%WINCHR_SAVE_DIR%;%WINCHR_FILES_JSON%"
        } else {
            "printf '%s;%s;%s;%s' \"$WINCHR_EVENT\" \"$WINCHR_PACKAGE_NAME\" \"$WINCHR_SAVE_DIR\" \"$WINCHR_FILES_JSON\""
        };

        let hook = HookEntry {
            id: "h2".to_string(),
            name: "Shell Env Check".to_string(),
            event: HookEvent::OnExtractComplete,
            hook_type: HookType::Shell,
            target: target_cmd.to_string(),
            enabled: true,
        };
        let payload = HookPayload {
            event: HookEvent::OnExtractComplete,
            package_id: "pkg-99".to_string(),
            package_name: "ArchivePkg".to_string(),
            save_dir: "/tmp/out".to_string(),
            files: vec!["a.part1.rar".to_string(), "a.part2.rar".to_string()],
        };

        let res = execute_hook(
            &reqwest::Client::new(),
            &hook,
            &payload,
            DEFAULT_SHELL_TIMEOUT,
        )
        .await;
        assert!(res.ok, "shell hook failed: {}", res.detail);
        assert!(res.detail.contains("on_extract_complete"));
        assert!(res.detail.contains("ArchivePkg"));
        assert!(res.detail.contains("/tmp/out"));
        assert!(res.detail.contains("a.part1.rar"));
    }
}
