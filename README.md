# winchr

A native, auditable download manager written in Rust. Built as a lightweight replacement for JDownloader 2 without a Java runtime, bundled adware, or heavy frontend frameworks.

## Architecture

- **winchr-core**: Pure Rust download engine backed by SQLite (WAL mode), supporting multi-chunk HTTP range transfers, crash recovery, Netscape `cookies.txt` matching, Debrid adapters, sandboxed Lua 5.4 hoster plugins (`mlua`), Packagizer regex rules, post-processing hooks, container parsing, multi-part archive extraction, optional `yt-dlp` + `ffmpeg` media integration, and optional browser TLS impersonation (`wreq`).
- **winchr-server**: Axum REST and WebSocket server (`/api/ws`) with embedded vanilla HTML/CSS/JS UI (`rust-embed`), localhost CSRF origin checks, session bearer auth, and opt-in Click'n'Load listener (`127.0.0.1:9666`).
- **winchr-cli**: Headless `winchr` daemon and CLI client (`daemon` and `add` commands) with zero GUI or WebView dependencies.
- **src-tauri**: Thin Tauri v2 desktop wrapper providing the native window, clipboard LinkGrabber watcher, low-memory tray mode (destroying the WebView window on close), and Linux Wayland NVIDIA DMA-BUF guard.

## Implemented Capabilities

- **Segmented HTTP Downloader**: Configurable concurrent range-request chunks with periodic SQLite progress checkpoints, runtime fallback for servers that ignore `Range`, and atomic promotion from an optional incomplete directory.
- **LinkGrabber**: Online/offline probing, `Content-Disposition` filename decoding, `.dlc`/`.metalink`/`.meta4` container import, optional `yt-dlp` format probing, and opt-in Click'n'Load (`127.0.0.1:9666`).
- **Accounts & Debrid Failover**: Persistent Netscape `cookies.txt` import plus official API adapters for Real-Debrid, TorBox, and AllDebrid with ordered failover and strict no-free-fallback mode.
- **Sandboxed Lua Plugins**: External `.lua` hoster resolvers loaded from `plugins/` without `os`, `io`, `package`, `debug`, `dofile`, `loadfile`, or `require`. See [plugins/PLUGIN_API.md](plugins/PLUGIN_API.md).
- **Packagizer Rules & Hooks**: Priority-ordered regex rules with capture groups, placeholders, dry-run testing, JSON import/export, and `on_package_complete` / `on_extract_complete` webhook or shell hooks.
- **Archive Auto-Extraction**: Multi-part `.zip`, `.7z`, `.rar`, `.001` inspection and extraction via system `7z`/`unrar` with password passing over stdin and LRU password tracking.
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

# Verify SLSA provenance for a downloaded binary or installer
gh attestation verify winchr-cli-0.1.0-linux-x64.tar.gz -R x7ssss/winchr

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
