FROM rust:1-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    g++ \
    libc6-dev \
    cmake \
    git \
    perl \
    pkg-config \
    libclang-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY ui ui
COPY plugins plugins
COPY src-tauri src-tauri

RUN cargo build --release -p winchr-cli --features browser-tls

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    gosu \
    p7zip-full \
    ffmpeg \
    python3 \
    curl \
    && curl -fsSL https://github.com/yt-dlp/yt-dlp/releases/latest/download/yt-dlp -o /usr/local/bin/yt-dlp \
    && chmod a+rx /usr/local/bin/yt-dlp \
    && apt-get purge -y curl \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /build/target/release/winchr /usr/local/bin/winchr
COPY plugins /app/plugins
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh \
    && chmod 0755 /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /downloads/incomplete /downloads/complete /config

ENV WINCHR_PLUGINS_DIR=/app/plugins \
    WINCHR_INCOMPLETE_DIR=/downloads/incomplete \
    PUID=1000 \
    PGID=1000 \
    UMASK=0002

VOLUME ["/downloads", "/config"]

EXPOSE 8080 9666

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["daemon", "--host", "0.0.0.0", "--port", "8080", "--db", "/config/winchr.db", "--save-dir", "/downloads/complete", "--incomplete-dir", "/downloads/incomplete"]
