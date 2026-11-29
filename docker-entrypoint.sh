#!/bin/sh
set -eu

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
UMASK="${UMASK:-0002}"

umask "$UMASK"

mkdir -p /config /downloads/incomplete /downloads/complete

ensure_owner() {
    target="$1"
    cur_owner="$(stat -c '%u:%g' "$target" 2>/dev/null || echo '')"
    if [ "$cur_owner" != "${PUID}:${PGID}" ]; then
        chown "${PUID}:${PGID}" "$target" || true
    fi
}

if [ "$(id -u)" = "0" ]; then
    ensure_owner /config
    ensure_owner /downloads
    ensure_owner /downloads/incomplete
    ensure_owner /downloads/complete
    chown -R "${PUID}:${PGID}" /config 2>/dev/null || true

    if [ "$PUID" = "0" ] && [ "$PGID" = "0" ]; then
        exec winchr "$@"
    fi
    exec gosu "${PUID}:${PGID}" winchr "$@"
fi

exec winchr "$@"
