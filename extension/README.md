# winchr Browser Extension (Manifest V3)

Zero-build vanilla HTML/CSS/JS extension for Chrome 121+ (and Chromium derivatives) and Firefox 121+.

## Loading in Chrome / Brave / Edge
1. Open `chrome://extensions` (`brave://extensions` or `edge://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select this `extension/` directory.
3. Click the **winchr** toolbar icon, paste your active API token (from `<config_dir>/session.token` or `WINCHR_API_TOKEN`), and click **Test Connection**.

## Loading in Firefox (121+)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...** and select `extension/manifest.json` (or install a self-signed `.xpi` via Mozilla AMO / Firefox Developer Edition for persistence across restarts).
3. Click the **winchr** toolbar icon, configure your **Server URL** (e.g. `http://127.0.0.1:8080` or LAN/Tailscale URL) and **API Token**, and click **Test Connection**.
