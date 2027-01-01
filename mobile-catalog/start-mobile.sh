#!/bin/sh
# Only this separately reviewed mobile process, never production start.sh.
set -eu
umask 077
ORIGIN=https://zlib-private-mcp.onrender.com
[ "${MOBILE_PUBLIC_ORIGIN:-}" = "$ORIGIN" ] || { echo "Incorrect verified app link origin" >&2;exit 2; }
[ "${MOBILE_VERIFIED_CALLBACK:-}" = "$ORIGIN/mobile/callback" ] || exit 2
DIR=/run/yuejing-mobile
TOKEN_STORE="$DIR/oauth-tokens.json"
HOME_DIR="$DIR/home"
# Never accept paths supplied by environment or shared with the old issuer.
[ -z "${MOBILE_TOKEN_STORE:-}" ] || [ "$MOBILE_TOKEN_STORE" = "$TOKEN_STORE" ] || exit 2
[ -z "${MOBILE_HOME:-}" ] || [ "$MOBILE_HOME" = "$HOME_DIR" ] || exit 2
UID_NOW=$(id -u);[ "$UID_NOW" != 0 ] || { echo "Mobile gateway requires an independent nonroot owner" >&2;exit 2; }
for d in "$DIR" "$HOME_DIR"; do
    [ -d "$d" ] && [ ! -L "$d" ] && [ "$(readlink -f "$d")" = "$d" ] &&
    [ "$(stat -c '%u' "$d")" = "$UID_NOW" ] && [ "$(stat -c '%a' "$d")" = 700 ] || exit 2
done
for f in "$TOKEN_STORE" "$TOKEN_STORE.lock"; do
    [ ! -L "$f" ] || exit 2
    if [ -e "$f" ]; then [ -f "$f" ] && [ "$(readlink -f "$f")" = "$f" ] && [ "$(stat -c '%u' "$f")" = "$UID_NOW" ] && [ "$(stat -c '%a' "$f")" = 600 ] || exit 2; fi
done
# Account separation must be enforced by OS permissions, not merely an env variable.
[ ! -r /run/zlib-mcp/oauth-tokens.json ] && [ ! -r /root/.config/zlib/session.json ] || exit 2
for d in "$HOME_DIR/.config" "$HOME_DIR/.cache"; do
    [ ! -L "$d" ] || exit 2
    mkdir -p "$d"
    [ "$(readlink -f "$d")" = "$d" ] && [ "$(stat -c '%u' "$d")" = "$UID_NOW" ] && [ "$(stat -c '%a' "$d")" = 700 ] || exit 2
done
# Independent owner-approved upstream session must already be prepared under this HOME.
# Both child processes have sanitized env and loopback-only listeners.
unset MCP_STDIO_SERVE_TOKEN MCP_ADMIN_PASSWORD MCP_ADMIN_USER MCP_MOBILE_OWNER_PASSWORD MCP_MOBILE_OWNER_USER ZLIB_PASSWORD ZLIB_EMAIL ZLIB_SESSION_B64 ZLIB_WEREAD_B64
export HOME="$HOME_DIR" XDG_CONFIG_HOME="$HOME_DIR/.config" XDG_CACHE_HOME="$HOME_DIR/.cache"
python3 /opt/yuejing-mobile/oauth_guard.py &
GUARD_PID=$!
mcp-stdio serve --enable-oauth --public-url "$ORIGIN/mobile" \
    --trusted-user-header X-Mobile-Authenticated-User --allow-redirect-uri "$MOBILE_VERIFIED_CALLBACK" \
    --token-store "$TOKEN_STORE" --host 127.0.0.1 --port 8101 \
    --max-sessions 1 --max-sessions-per-owner 1 --session-idle-ttl 600 --max-message-size 131072 --access-token-ttl 600 \
    -- python3 /opt/yuejing-mobile/metadata_proxy.py /usr/local/bin/zlib mcp --read-only --allowed-dir "$HOME_DIR" &
GATEWAY_PID=$!
cleanup() { kill "$GUARD_PID" "$GATEWAY_PID" 2>/dev/null || true;wait "$GUARD_PID" 2>/dev/null || true;wait "$GATEWAY_PID" 2>/dev/null || true;}
trap cleanup EXIT HUP INT TERM
while kill -0 "$GUARD_PID" 2>/dev/null && kill -0 "$GATEWAY_PID" 2>/dev/null;do sleep 1;done
# Fail closed if either listener dies. Never fall back to the root issuer.
exit 1
