(function () {
  const current = document.currentScript;
  const nonce = current && current.dataset ? current.dataset.winchrNonce : "";
  if (!nonce) return;

  const CNL_ADD_RE = /^https?:\/\/(127\.0\.0\.1|localhost):9666\/flash\/addcrypted2(?:\?|$)/i;
  const CNL_CHECK_RE = /^https?:\/\/(127\.0\.0\.1|localhost):9666\/jdcheck\.js(?:\?|$)/i;

  let seq = 0;
  const pending = new Map();

  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || typeof event.data !== "object") return;
    if (event.data.source !== "winchr-cnl-reply" || event.data.nonce !== nonce) return;
    const cb = pending.get(event.data.requestId);
    if (cb) {
      pending.delete(event.data.requestId);
      cb(event.data.result || { ok: false });
    }
  });

  function forwardPayload(payload) {
    return new Promise((resolve) => {
      const requestId = ++seq;
      pending.set(requestId, resolve);
      window.postMessage(
        { source: "winchr-cnl-hook", nonce, requestId, payload },
        "*"
      );
      setTimeout(() => {
        if (pending.has(requestId)) {
          pending.delete(requestId);
          resolve({ ok: false, error: "timeout" });
        }
      }, 15000);
    });
  }

  function parseBodyParams(body) {
    if (!body) return {};
    if (typeof FormData !== "undefined" && body instanceof FormData) {
      return {
        crypted: String(body.get("crypted") || ""),
        jk: String(body.get("jk") || ""),
        passwords: body.get("passwords") ? String(body.get("passwords")) : undefined,
        source: body.get("source") ? String(body.get("source")) : undefined,
        package: body.get("package") ? String(body.get("package")) : undefined
      };
    }
    const params = new URLSearchParams(typeof body === "string" ? body : String(body));
    return {
      crypted: params.get("crypted") || "",
      jk: params.get("jk") || "",
      passwords: params.get("passwords") || undefined,
      source: params.get("source") || undefined,
      package: params.get("package") || undefined
    };
  }

  const origSubmit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function () {
    const action = this.getAttribute("action") || this.action || "";
    if (CNL_ADD_RE.test(action)) {
      const payload = parseBodyParams(new FormData(this));
      if (payload.crypted && payload.jk) {
        void forwardPayload(payload);
        return;
      }
    }
    return origSubmit.apply(this, arguments);
  };

  const origFetch = window.fetch;
  if (typeof origFetch === "function") {
    window.fetch = async function (input, init) {
      const url = typeof input === "string" ? input : (input && input.url) || "";
      if (CNL_CHECK_RE.test(url)) {
        return new Response("jdownloader=true;", {
          status: 200,
          headers: { "Content-Type": "application/javascript; charset=utf-8" }
        });
      }
      if (CNL_ADD_RE.test(url)) {
        const body = init && init.body ? init.body : "";
        const payload = parseBodyParams(body);
        const res = await forwardPayload(payload);
        return new Response(res.ok ? "success\r\n" : (res.error || "failed"), {
          status: res.ok ? 200 : 500
        });
      }
      return origFetch.apply(this, arguments);
    };
  }

  const origXhrOpen = XMLHttpRequest.prototype.open;
  const origXhrSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (method, url) {
    this.__winchrUrl = typeof url === "string" ? url : String(url || "");
    return origXhrOpen.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function (body) {
    const targetUrl = this.__winchrUrl || "";
    if (CNL_ADD_RE.test(targetUrl)) {
      const payload = parseBodyParams(body);
      void forwardPayload(payload).then((res) => {
        Object.defineProperty(this, "readyState", { value: 4, configurable: true });
        Object.defineProperty(this, "status", { value: res.ok ? 200 : 500, configurable: true });
        Object.defineProperty(this, "responseText", {
          value: res.ok ? "success\r\n" : (res.error || "failed"),
          configurable: true
        });
        if (typeof this.onreadystatechange === "function") this.onreadystatechange();
        try {
          this.dispatchEvent(new Event("readystatechange"));
        } catch (_) {}
        if (typeof this.onload === "function") this.onload();
        try {
          this.dispatchEvent(new Event("load"));
        } catch (_) {}
      });
      return;
    }
    return origXhrSend.apply(this, arguments);
  };
})();
