const api = typeof browser !== "undefined" ? browser : chrome;

const el = {
  serverUrl: document.getElementById("server-url"),
  apiToken: document.getElementById("api-token"),
  cnlForward: document.getElementById("cnl-forward"),
  saveBtn: document.getElementById("save-btn"),
  testBtn: document.getElementById("test-btn"),
  statusBox: document.getElementById("status-box")
};

function storageGet(keys) {
  return new Promise((resolve) => {
    try {
      const maybePromise = api.storage.local.get(keys, (res) => resolve(res || {}));
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then((res) => resolve(res || {})).catch(() => resolve({}));
      }
    } catch (_) {
      resolve({});
    }
  });
}

function storageSet(obj) {
  return new Promise((resolve) => {
    try {
      const maybePromise = api.storage.local.set(obj, () => resolve());
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(() => resolve()).catch(() => resolve());
      }
    } catch (_) {
      resolve();
    }
  });
}

function setStatus(text, kind = "") {
  el.statusBox.textContent = text;
  el.statusBox.className = "status-box" + (kind ? " " + kind : "");
}

function normalizeServerUrl(raw) {
  const trimmed = (raw || "").trim().replace(/\/+$/, "");
  if (!trimmed) return "http://127.0.0.1:8080";
  const parsed = new URL(trimmed);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Server URL must start with http:// or https://");
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

async function ensurePermissionsForConfig(serverUrl, cnlForward) {
  const parsed = new URL(serverUrl);
  const origins = [];
  const isLocal = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  if (!isLocal) {
    origins.push(`${parsed.origin}/*`);
  }
  if (cnlForward) {
    origins.push("http://*/*", "https://*/*");
  }
  if (origins.length === 0 || !api.permissions || !api.permissions.request) {
    return;
  }

  let granted = true;
  try {
    granted = await api.permissions.request({ origins });
  } catch (_) {
    granted = true;
  }
  if (!granted) {
    throw new Error(
      cnlForward
        ? "Host/site permissions are required for remote URL or Click'n'Load forwarding"
        : `Host permission denied for ${parsed.origin}`
    );
  }
}

async function saveConfig() {
  const serverUrl = normalizeServerUrl(el.serverUrl.value);
  const apiToken = el.apiToken.value.trim();
  const cnlForward = el.cnlForward.checked;

  await ensurePermissionsForConfig(serverUrl, cnlForward);
  el.serverUrl.value = serverUrl;

  await storageSet({ serverUrl, apiToken, cnlForward });
  try {
    await api.runtime.sendMessage({ type: "winchr:sync-cnl" });
  } catch (_) {}

  return { serverUrl, apiToken, cnlForward };
}

async function testConnection() {
  el.testBtn.disabled = true;
  el.saveBtn.disabled = true;
  setStatus("Checking connection...");

  try {
    const cfg = await saveConfig();
    const headers = {};
    if (cfg.apiToken) {
      headers["Authorization"] = `Bearer ${cfg.apiToken}`;
    }

    const toolsResp = await fetch(`${cfg.serverUrl}/api/tools`, {
      method: "GET",
      headers
    });

    if (toolsResp.status === 401) {
      setStatus(
        cfg.apiToken ? "Online, but API token rejected (401)" : "Online, API token required (401)",
        "err"
      );
      return;
    }
    if (!toolsResp.ok) {
      setStatus(`Server error: HTTP ${toolsResp.status}`, "err");
      return;
    }

    const tools = await toolsResp.json().catch(() => ({}));
    if (!cfg.apiToken) {
      setStatus("Online, but API token is empty (mutating calls require token)", "warn");
      return;
    }

    const authResp = await fetch(`${cfg.serverUrl}/api/auth/check`, {
      method: "GET",
      headers: { "Authorization": `Bearer ${cfg.apiToken}` }
    });

    if (authResp.status === 401) {
      setStatus("Online, but API token is invalid (401)", "err");
      return;
    }
    if (!authResp.ok) {
      setStatus(`Auth check returned HTTP ${authResp.status}`, "err");
      return;
    }

    const available = [];
    if (tools["7z"]) available.push("7z");
    if (tools["unrar"]) available.push("unrar");
    if (tools["yt-dlp"]) available.push("yt-dlp");
    const toolsSummary = available.length > 0 ? ` | tools: ${available.join(", ")}` : "";
    setStatus(`Online & authenticated${toolsSummary}`, "ok");
  } catch (err) {
    setStatus(`Connection failed: ${err.message}`, "err");
  } finally {
    el.testBtn.disabled = false;
    el.saveBtn.disabled = false;
  }
}

el.saveBtn.addEventListener("click", async () => {
  try {
    await saveConfig();
    setStatus("Settings saved.", "ok");
  } catch (err) {
    setStatus(err.message, "err");
  }
});

el.testBtn.addEventListener("click", () => {
  void testConnection();
});

document.addEventListener("DOMContentLoaded", async () => {
  const stored = await storageGet(["serverUrl", "apiToken", "cnlForward", "lastStatus"]);
  el.serverUrl.value = stored.serverUrl || "http://127.0.0.1:8080";
  el.apiToken.value = stored.apiToken || "";
  el.cnlForward.checked = Boolean(stored.cnlForward);
  if (stored.lastStatus) {
    const kind = stored.lastStatus.startsWith("Error") ? "err" : "";
    setStatus(stored.lastStatus, kind);
  }
});
