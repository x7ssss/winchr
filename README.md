<p align="center">
  <img src="logo.png" width="112" height="112" alt="winchr Logo" />
</p>

<h1 align="center">winchr</h1>

<p align="center">
  <b>Native Rust Download Manager, Multi-Debrid Automation &amp; Headless Docker Web UI</b>
</p>

<p align="center">
  <a href="https://github.com/x7ssss/winchr/releases/latest"><img src="https://img.shields.io/github/v/release/x7ssss/winchr?color=emerald" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-blue.svg" alt="License: GPL-3.0" /></a>
  <a href="https://github.com/x7ssss/winchr/releases/latest"><img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20Docker-informational.svg" alt="Platform" /></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.80+-orange.svg" alt="Rust: 1.80+" /></a>
</p>

<p align="center">
  A local-first, zero-JVM alternative to JDownloader 2 and pyLoad with a native Tauri desktop app, headless CLI daemon, and embedded Web UI—without adware, telemetry, or cloud relays.
</p>

---

## Installation

Download the latest prebuilt binaries and installers from the [Releases](https://github.com/x7ssss/winchr/releases/latest) page. Every tagged release includes `SHA256SUMS.txt` and Sigstore SLSA build provenance (`gh attestation verify`).

### Windows (x64)
1. Download `winchr_0.3.1_x64-setup.exe` (or `winchr_0.3.1_x64_en-US.msi` / portable `winchr-cli-0.3.1-windows-x64.zip`).
2. Run the installer to launch the Tauri desktop app and background daemon.
3. Optional: place `7z.exe`, `yt-dlp.exe`, `ffmpeg.exe`, or `looker.exe` in your `PATH` (or configure custom paths in **Settings**).

### Linux (x64)
1. Download `winchr_0.3.1_amd64.AppImage` or `winchr_0.3.1_amd64.deb` for desktop use, or `winchr-cli-0.3.1-linux-x64.tar.gz` for headless CLI/daemon environments.
2. For the AppImage, make it executable and run:
   ```bash
   chmod +x winchr_0.3.1_amd64.AppImage
   ./winchr_0.3.1_amd64.AppImage
   ```
3. Optional: install `p7zip-full` (`7z`), `unrar`, `yt-dlp`, `ffmpeg`, and `looker` on your `PATH`.

### Docker / Headless Server
The `ghcr.io/x7ssss/winchr:latest` container runs headless `winchr` as `PUID:PGID` with `UMASK`, staging active transfers in `/downloads/incomplete` before promoting completed files into `/downloads/complete`:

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

### MV3 Browser Extension
1. Download `winchr-extension-mv3.zip` from [Releases](https://github.com/x7ssss/winchr/releases/latest) (or load the repository's `extension/` directory).
2. Load unpacked in Chrome/Chromium (`chrome://extensions` with **Developer mode**) or Firefox (`about:debugging`).
3. Configure your server URL and Bearer API token in the extension popup to enable context-menu capture and remote Click'n'Load forwarding. See [extension/README.md](extension/README.md).

## Key Capabilities

- **Debrid Failover & Cloud Magnets**: Resolves `magnet:?` links, `.torrent` files, and supported hoster URLs through configurable Debrid failover (`Real-Debrid`, `TorBox`, `AllDebrid`, `Premiumize`, `Offcloud`, `Debrid-Link`) with zero local P2P/BitTorrent engine and an optional strict no-free-fallback mode.
- **LinkGrabber, Packagizer & Smart Mirrors**: Online/offline probing, `Content-Disposition` filename decoding, `.dlc`/`.metalink`/`.meta4`/`.crawljob` parsing, `FolderWatch` directory ingestion, opt-in local Click'n'Load (`127.0.0.1:9666`), priority-ordered regex Packagizer rules, fuzzy mirror grouping, and automatic backup mirror failover.
- **Browser TLS Impersonation, Lua Plugins & Proxy Pool**: Optional `--features browser-tls` Chrome/Firefox/Safari TLS/HTTP2 profiles (`wreq`), Netscape `cookies.txt` jar, sandboxed Lua 5.4 hoster plugins (with built-in GoFile, Pixeldrain, Buzzheavier, FuckingFast, and MediaFire starter scripts plus 1-click HTTPS plugin installation; see [plugins/PLUGIN_API.md](plugins/PLUGIN_API.md)), and rotating `http://`/`https://`/`socks5://` proxy cooldown on HTTP `429`/`509`/`403`.
- **Resilience, Checksums & Auth Hardening**: SQLite WAL segmented range downloads with crash recovery, mid-download expired URL refresh on HTTP `401`/`403`, live global speed cap (`max_speed_kbps`), low-disk-space auto-pause guard (`min_free_disk_mb`), automatic `.sfv`/`.md5`/`.sha256` verification, post-package webhook/shell hooks, and Bearer token + strict CSRF protection on all `/api/*` endpoints.
- **External CLI Tool Delegation**: Detects and invokes `7z`/`unrar` (multi-part archive extraction with stdin password handling and checksum-gated cleanup), `yt-dlp` + `ffmpeg` (media format probing and muxing), and `looker` (`looker dl` for MEGA.nz links).

## Build from Source

### Prerequisites
- **Rust** (1.80+) & **Cargo**
- **Linux desktop builds only**: Tauri v2 system dependencies (`libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`)
- **Optional `--features browser-tls` builds only**: `cmake`, `perl`, `pkg-config`, and `libclang-dev` (Linux) or `cmake` + `nasm` (Windows) for `wreq` (`BoringSSL`). Standard builds use `rustls-tls` only and require zero C build tools or Node.js.

### Building
```bash
git clone https://github.com/x7ssss/winchr.git
cd winchr

# Run the headless daemon (pure rustls-tls)
cargo run -p winchr-cli -- daemon --port 8080

# Run the native Tauri desktop app
cargo tauri dev

# Build release headless CLI with browser TLS impersonation enabled
cargo build --release -p winchr-cli --features browser-tls
```

## Disclaimer

winchr is an independent open-source download automation utility provided "as is" under the GNU General Public License v3.0 (GPL-3.0) without warranties of any kind. winchr is not affiliated with, endorsed by, or associated with JDownloader, AppWork GmbH, pyLoad, or any third-party file hoster or Debrid service. Users are solely responsible for complying with applicable laws and third-party Terms of Service in their jurisdiction.

## Contact & Support

Questions or bug reports? Open an issue on [GitHub](https://github.com/x7ssss/winchr/issues) or reach out on Discord: **x7sss**.

## License

Copyright (C) 2026 x7sss. Distributed under the [GNU General Public License v3.0](LICENSE).
