# winchr

A native, auditable download manager written in Rust. Built as a lightweight replacement for JDownloader 2 without a Java runtime, bundled adware, or heavy frontend frameworks.

## Architecture

- **winchr-core**: Pure Rust download engine backed by SQLite (WAL mode), supporting multi-chunk HTTP range transfers, crash recovery, Netscape `cookies.txt` matching, 6-provider Debrid failover, cloud magnet/`.torrent` Debrid resolution, smart mirror deduplication and failover, rotating proxy pool, FolderWatch ingestion, sandboxed Lua 5.4 hoster plugins (`mlua`), Packagizer regex rules, post-processing hooks, container parsing, `.sfv`/`.md5`/`.sha256` checksum verification, multi-part archive extraction, optional `yt-dlp`/`ffmpeg`/`looker` CLI delegation, and optional browser TLS impersonation (`wreq`).
- **winchr-server**: Axum REST and WebSocket server (`/api/ws`) with embedded vanilla HTML/CSS/JS UI (`rust-embed`), full session Bearer token enforcement across all `/api/*` endpoints, localhost/extension origin auth (`chrome-extension://` and `moz-extension://` with Bearer token), remote Click'n'Load forwarding (`/api/cnl/forward`), and opt-in local Click'n'Load listener (`127.0.0.1:9666`).
- **winchr-cli**: Headless `winchr` daemon and CLI client (`daemon` and `add` commands) with zero GUI or WebView dependencies.
- **src-tauri**: Thin Tauri v2 desktop wrapper providing the native window, clipboard LinkGrabber watcher (`http://`, `https://`, `magnet:?`), low-memory tray mode (destroying the WebView window on close), and Linux Wayland NVIDIA DMA-BUF guard.
- **extension**: Zero-build vanilla HTML/CSS/JS Manifest V3 browser extension for Chrome 121+ and Firefox 121+ (`extension/`).

## Implemented Capabilities

- **Segmented HTTP Downloader & Resilience Pack**: Configurable concurrent range-request chunks with periodic SQLite progress checkpoints, runtime fallback for servers that ignore `Range`, and atomic promotion from an optional incomplete directory. Includes mid-download expired URL refresh on HTTP `401`/`403` (re-probing `source_url` while keeping completed chunk offsets), a live global speed cap (`max_speed_kbps`), and a low-disk-space auto-pause guard (`min_free_disk_mb`).
- **LinkGrabber & Smart Mirrors**: Online/offline probing, `Content-Disposition` filename decoding, `.dlc`/`.metalink`/`.meta4`/`.torrent` container import, `magnet:?` submission, optional `yt-dlp` format probing, and opt-in Click'n'Load (`127.0.0.1:9666`). Fuzzy filename normalization and 1% size matching automatically collapse duplicate mirrors across different hosters, with manual `Force Mirror` / `Split` controls in LinkGrabber and automatic backup mirror failover (re-running Debrid unrestrict) on terminal hoster errors.
- **Cloud Magnet & `.torrent` Debrid Resolution**: Resolves `magnet:?` links and `.torrent` files via Debrid failover (`Real-Debrid`, `TorBox`, `AllDebrid`, `Premiumize`) and stages the resulting HTTPS file links in LinkGrabber with zero local P2P/BitTorrent engine.
- **Browser Extension (MV3)**: Unpacked Chrome/Chromium and Firefox extension (`winchr-extension-mv3.zip` in releases or `extension/` in repo) with Bearer-authenticated popup connection testing, right-click `Send link to winchr` and `Grab all links on page` context menus, and optional remote Click'n'Load forwarding to local or LAN/Tailscale Docker instances. See [extension/README.md](extension/README.md).
- **FolderWatch Auto-Ingestion**: Configurable watch directory (`watch_dir`, polled every `watch_interval_secs`, default 5s) scanning `.crawljob`, `.dlc`, `.metalink`, `.meta4`, `.torrent`, and `.txt` files, moving processed files into `processed/` and malformed inputs (with `.error.log`) into `failed/`.
- **Accounts & 6-Provider Debrid Failover**: Persistent Netscape `cookies.txt` import plus SQLite `debrid_accounts` and official API adapters for Real-Debrid, TorBox, AllDebrid, Premiumize, Offcloud, and Debrid-Link with configurable failover priority order and strict no-free-fallback mode.
- **Sandboxed Lua Plugins & Starter Pack**: External `.lua` hoster resolvers loaded from `plugins/` without `os`, `io`, `package`, `debug`, `dofile`, `loadfile`, or `require`. Ships with a built-in starter pack (GoFile, Pixeldrain, Buzzheavier, FuckingFast, MediaFire) seeded on first run, plus a 1-click HTTPS plugin installer and delete controls in Settings (`POST /api/plugins/install`, `DELETE /api/plugins/{filename}`). See [plugins/PLUGIN_API.md](plugins/PLUGIN_API.md).
- **Rotating Proxy Pool**: Supports `http://`, `https://`, `socks5://`, and `socks5h://` proxies configured in `proxy_list` with automatic 60-second cooldown rotation on HTTP `429`/`509`/`403` or connection/timeout failures, credential redaction in logs and errors, and automatic proxy bypass on Debrid API calls.
- **External Tools (`yt-dlp`, `ffmpeg`, `looker`, `7z`, `unrar`)**: Detects external tools in `GET /api/tools`, delegating media probing/muxing to `yt-dlp` + `ffmpeg`, MEGA.nz (`mega.nz`, `mega.co.nz`, `mega.io`) links to `looker` CLI (`looker dl`), and archive extraction to `7z`/`unrar`.
- **Packagizer Rules & Hooks**: Priority-ordered regex rules with capture groups, placeholders, dry-run testing, JSON import/export, and `on_package_complete` / `on_extract_complete` webhook or shell hooks.
- **Checksum Verification & Archive Extraction**: Automatic `.sfv` (CRC32), `.md5`, and `.sha256`/`.sha256sum` package verification (`checksum_status`), multi-part `.zip`, `.7z`, `.rar`, `.001` inspection and extraction via system `7z`/`unrar` with password passing over stdin and LRU password tracking, and safe post-extract archive cleanup (`delete_archives_after_extract`) gated on passed checksum checks when manifests are present.
- **API & CSRF Hardening**: Full session token enforcement (`Authorization: Bearer`, `X-Winchr-Token`, or `/api/ws?token=`) across all non-`OPTIONS` `/api/*` endpoints alongside strict `Origin`/`Referer`/`Sec-Fetch-Site` cross-origin rejection.
- **Optional Browser TLS Impersonation**: Compile with `--features browser-tls` to enable Chrome, Firefox, and Safari TLS/HTTP2 fingerprint profiles via `wreq` (`BoringSSL`), switchable live in Settings without restarting.

## Docker (Self-Hosted / NAS)

Headless container runs `winchr` as `PUID:PGID` with `UMASK` and defaults to staging in-progress downloads in `/downloads/incomplete` before promoting finished files into `/downloads/complete`.

```yaml
services:
  winchr:
    image: ghcr.io/x7ssss/winchr:latest
    container_name: winchr
    restart: unless-stopped
    ports:
      - "8080:8080"
    environment:
      PUID: "1000"
      PGID: "1000"
      UMASK: "0002"
      WINCHR_API_TOKEN: "replace-with-a-random-long-secret"
    volumes:
      - /path/to/winchr/incomplete:/downloads/incomplete
      - /path/to/winchr/complete:/downloads/complete
      - /path/to/winchr/config:/config
```

## Verifying Releases

Every tagged release includes `SHA256SUMS.txt` and Sigstore SLSA build provenance attestations via GitHub Actions.

```bash
# Verify file checksums
sha256sum -c SHA256SUMS.txt --ignore-missing

# Verify SLSA provenance for a downloaded binary, installer, or extension bundle
gh attestation verify winchr-cli-0.3.1-linux-x64.tar.gz -R x7ssss/winchr
gh attestation verify winchr-extension-mv3.zip -R x7ssss/winchr

# Verify SLSA provenance for the GHCR container image (by digest)
gh attestation verify oci://ghcr.io/x7ssss/winchr@sha256:DIGEST -R x7ssss/winchr
```

## Building from Source

Default local builds use `reqwest` with `rustls-tls` only and do not require CMake, NASM, Perl, or Node.js.

```bash
# Run headless daemon
cargo run -p winchr-cli -- daemon --port 8080

# Run desktop app (requires Tauri v2 system libraries on Linux)
cargo tauri dev

# Build release CLI with browser TLS fingerprint impersonation enabled
# (requires cmake, perl, pkg-config, libclang-dev on Linux; cmake + nasm on Windows)
cargo build --release -p winchr-cli --features browser-tls
```

## License

GPL-3.0
