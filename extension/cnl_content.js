(function () {
  const api = typeof browser !== "undefined" ? browser : chrome;
  const CNL_URL_RE = /^https?:\/\/(127\.0\.0\.1|localhost):9666\/flash\/addcrypted2(?:\?|$)/i;
  const hookNonce = typeof crypto !== "undefined" && crypto.randomUUID
    ? crypto.randomUUID()
    : String(Math.random()).slice(2) + String(Date.now());

  function sendToBackground(payload) {
    return new Promise((resolve) => {
      try {
        const maybePromise = api.runtime.sendMessage(
          { type: "winchr:cnl-forward", payload },
          (resp) => resolve(resp || { ok: false, error: "no response from background" })
        );
        if (maybePromise && typeof maybePromise.then === "function") {
          maybePromise
            .then((resp) => resolve(resp || { ok: false }))
            .catch((err) => resolve({ ok: false, error: err.message }));
        }
      } catch (err) {
        resolve({ ok: false, error: err.message });
      }
    });
  }

  function extractFormPayload(form) {
    const fd = new FormData(form);
    return {
      crypted: String(fd.get("crypted") || ""),
      jk: String(fd.get("jk") || ""),
      passwords: fd.get("passwords") ? String(fd.get("passwords")) : undefined,
      source: fd.get("source") ? String(fd.get("source")) : undefined,
      package: fd.get("package") ? String(fd.get("package")) : undefined
    };
  }

  document.addEventListener(
    "submit",
    (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      const action = form.getAttribute("action") || form.action || "";
      if (!CNL_URL_RE.test(action)) return;

      const payload = extractFormPayload(form);
      if (!payload.crypted || !payload.jk) return;

      event.preventDefault();
      event.stopImmediatePropagation();
      void sendToBackground(payload);
    },
    true
  );

  window.addEventListener("message", async (event) => {
    if (event.source !== window || !event.data || typeof event.data !== "object") return;
    if (event.data.source !== "winchr-cnl-hook" || event.data.nonce !== hookNonce) return;

    const result = await sendToBackground(event.data.payload);
    window.postMessage(
      {
        source: "winchr-cnl-reply",
        nonce: hookNonce,
        requestId: event.data.requestId,
        result
      },
      "*"
    );
  });

  try {
    const script = document.createElement("script");
    script.src = api.runtime.getURL("cnl_page_hook.js");
    script.dataset.winchrNonce = hookNonce;
    script.onload = () => script.remove();
    (document.head || document.documentElement).appendChild(script);
  } catch (_) {}
})();
