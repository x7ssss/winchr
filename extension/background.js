const api = typeof browser !== "undefined" ? browser : chrome;

const DEFAULT_CONFIG = {
  serverUrl: "http://127.0.0.1:8080",
  apiToken: "",
  cnlForward: false,
  lastStatus: ""
};

const MENU_SEND_LINK = "winchr-send-link";
const MENU_GRAB_PAGE = "winchr-grab-page";
const CNL_SCRIPT_ID = "winchr-cnl-forwarder";

function storageGet(keys) {
  return new Promise((resolve) => {
    try {
      const maybePromise = api.storage.local.get(keys, (res) => {
        resolve(res || {});
      });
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

async function getConfig() {
  const stored = await storageGet(["serverUrl", "apiToken", "cnlForward"]);
  return {
    serverUrl: (stored.serverUrl || DEFAULT_CONFIG.serverUrl).trim().replace(/\/+$/, ""),
    apiToken: (stored.apiToken || "").trim(),
    cnlForward: Boolean(stored.cnlForward)
  };
}

function flashBadge(text, color) {
  const actionApi = api.action || api.browserAction;
  if (!actionApi) return;
  try {
    actionApi.setBadgeBackgroundColor({ color });
    actionApi.setBadgeText({ text });
    setTimeout(() => {
      try {
        actionApi.setBadgeText({ text: "" });
      } catch (_) {}
    }, 3500);
  } catch (_) {}
}

function setupContextMenus() {
  if (!api.contextMenus) return;
  try {
    api.contextMenus.removeAll(() => {
      void api.runtime?.lastError;
      api.contextMenus.create({
        id: MENU_SEND_LINK,
        title: "Send link to winchr",
        contexts: ["link"]
      }, () => { void api.runtime?.lastError; });

      api.contextMenus.create({
        id: MENU_GRAB_PAGE,
        title: "Grab all links on page",
        contexts: ["page", "selection"]
      }, () => { void api.runtime?.lastError; });
    });
  } catch (_) {}
}

function isHttpUrl(raw) {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch (_) {
    return false;
  }
}

function extractUrlsFromText(text) {
  if (!text) return [];
  const matches = text.match(/https?:\/\/[^\s<>"')\]\}]+/gi) || [];
  const seen = new Set();
  const out = [];
  for (const m of matches) {
    const cleaned = m.replace(/[.,;:!?]+$/, "");
    if (isHttpUrl(cleaned) && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
}

function pageLinkExtractor(preferSelection) {
  const seen = new Set();
  const out = [];

  function addUrl(raw) {
    if (!raw || typeof raw !== "string") return;
    try {
      const parsed = new URL(raw, document.baseURI);
      if ((parsed.protocol === "http:" || parsed.protocol === "https:") && !seen.has(parsed.href)) {
        seen.add(parsed.href);
        out.push(parsed.href);
      }
    } catch (_) {}
  }

  const sel = window.getSelection ? window.getSelection() : null;
  if (preferSelection && sel && !sel.isCollapsed && sel.rangeCount > 0) {
    for (let i = 0; i < sel.rangeCount; i++) {
      const frag = sel.getRangeAt(i).cloneContents();
      const anchors = frag.querySelectorAll ? frag.querySelectorAll("a[href]") : [];
      for (const a of anchors) {
        addUrl(a.getAttribute("href"));
      }
    }
    const textMatches = sel.toString().match(/https?:\/\/[^\s<>"')\]\}]+/gi) || [];
    for (const m of textMatches) {
      addUrl(m.replace(/[.,;:!?]+$/, ""));
    }
    if (out.length > 0) {
      return out;
    }
  }

  const anchors = document.querySelectorAll("a[href]");
  for (const a of anchors) {
    addUrl(a.href || a.getAttribute("href"));
  }
  return out;
}

async function postJsonToWinchr(path, body) {
  const cfg = await getConfig();
  if (!cfg.apiToken) {
    const msg = "API token is not configured in winchr extension popup";
    await storageSet({ lastStatus: "Error: " + msg });
    flashBadge("ERR", "#ef4444");
    throw new Error(msg);
  }

  const resp = await fetch(`${cfg.serverUrl}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${cfg.apiToken}`
    },
    body: JSON.stringify(body)
  });

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const errMsg = data.error || `HTTP ${resp.status}`;
    await storageSet({ lastStatus: `Error (${path}): ${errMsg}` });
    flashBadge("ERR", "#ef4444");
    throw new Error(errMsg);
  }

  const count = Array.isArray(data.downloads) ? data.downloads.length : 1;
  await storageSet({ lastStatus: `Sent ${count} link(s) to ${cfg.serverUrl}` });
  flashBadge(`+${count}`, "#4f7df3");
  return data;
}

async function handleContextClick(info, tab) {
  if (info.menuItemId === MENU_SEND_LINK) {
    if (!info.linkUrl || !isHttpUrl(info.linkUrl)) {
      flashBadge("ERR", "#ef4444");
      return;
    }
    await postJsonToWinchr("/api/grab", {
      urls: [info.linkUrl],
      package_name: tab && tab.title ? tab.title : null,
      auto_start: false
    }).catch(() => {});
    return;
  }

  if (info.menuItemId === MENU_GRAB_PAGE) {
    let urls = [];
    if (tab && typeof tab.id === "number" && api.scripting) {
      try {
        const results = await api.scripting.executeScript({
          target: { tabId: tab.id },
          func: pageLinkExtractor,
          args: [Boolean(info.selectionText)]
        });
        if (Array.isArray(results) && results[0] && Array.isArray(results[0].result)) {
          urls = results[0].result;
        }
      } catch (_) {}
    }

    if (urls.length === 0 && info.selectionText) {
      urls = extractUrlsFromText(info.selectionText);
    }

    if (urls.length === 0) {
      await storageSet({ lastStatus: "No HTTP/HTTPS links found on page" });
      flashBadge("0", "#8a8a93");
      return;
    }

    await postJsonToWinchr("/api/grab", {
      urls,
      package_name: tab && tab.title ? tab.title : null,
      auto_start: false
    }).catch(() => {});
  }
}

async function syncCnlContentScript() {
  if (!api.scripting || !api.scripting.registerContentScripts) return;
  const cfg = await getConfig();

  try {
    await api.scripting.unregisterContentScripts({ ids: [CNL_SCRIPT_ID] });
  } catch (_) {}

  if (!cfg.cnlForward) {
    return;
  }

  try {
    await api.scripting.registerContentScripts([
      {
        id: CNL_SCRIPT_ID,
        matches: ["http://*/*", "https://*/*"],
        js: ["cnl_content.js"],
        runAt: "document_start",
        persistAcrossSessions: true
      }
    ]);
  } catch (_) {
    // Registration fails gracefully if optional all-site host permissions were not granted yet.
  }
}

if (api.runtime && api.runtime.onInstalled) {
  api.runtime.onInstalled.addListener(() => {
    setupContextMenus();
    void syncCnlContentScript();
  });
}

if (api.runtime && api.runtime.onStartup) {
  api.runtime.onStartup.addListener(() => {
    setupContextMenus();
    void syncCnlContentScript();
  });
}

setupContextMenus();

if (api.contextMenus && api.contextMenus.onClicked) {
  api.contextMenus.onClicked.addListener((info, tab) => {
    void handleContextClick(info, tab);
  });
}

if (api.storage && api.storage.onChanged) {
  api.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === "local" && changes.cnlForward) {
      void syncCnlContentScript();
    }
  });
}

if (api.runtime && api.runtime.onMessage) {
  api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== "object") return false;

    if (msg.type === "winchr:sync-cnl") {
      syncCnlContentScript()
        .then(() => sendResponse({ ok: true }))
        .catch((err) => sendResponse({ ok: false, error: err.message }));
      return true;
    }

    if (msg.type === "winchr:cnl-forward") {
      const payload = msg.payload || {};
      postJsonToWinchr("/api/cnl/forward", {
        crypted: String(payload.crypted || ""),
        jk: String(payload.jk || ""),
        passwords: payload.passwords || undefined,
        source: payload.source || undefined,
        package: payload.package || undefined
      })
        .then((pkg) => {
          const count = Array.isArray(pkg.downloads) ? pkg.downloads.length : 0;
          sendResponse({ ok: true, count });
        })
        .catch((err) => {
          sendResponse({ ok: false, error: err.message });
        });
      return true;
    }

    return false;
  });
}
