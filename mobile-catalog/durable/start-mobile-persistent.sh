#!/bin/sh
# Alternative controller for the independent mobile issuer only. Do not use
# for the old root ChatGPT/Dot issuer, and do not activate without dedicated DB.
set -eu
: "${MOBILE_PUBLIC_ORIGIN:?Set HTTPS origin}"
: "${MOBILE_VERIFIED_CALLBACK:?Set app-owned HTTPS callback}"
: "${MOBILE_HOME:?Set separate mobile-only HOME}"
: "${MOBILE_OAUTH_DATABASE_URL:?Set isolated mobile database URL in a Render secret}"
: "${MOBILE_OAUTH_STATE_KEY_B64:?Set stable 32-byte AES-GCM key in a Render secret}"
[ "$MOBILE_HOME" = "/run/yuejing-mobile/home" ] || exit 2
[ "$MOBILE_VERIFIED_CALLBACK" = "$MOBILE_PUBLIC_ORIGIN/mobile/callback" ] || exit 2
# Existing reviewed mobile user/UID/HOME provisioning belongs to the mobile
# candidate; maintain that isolation. This script neither starts the guard
# nor mounts/copies the original zlib configuration.
exec env -u MCP_STDIO_SERVE_TOKEN -u MCP_ADMIN_PASSWORD -u MCP_MOBILE_OWNER_PASSWORD -u ZLIB_PASSWORD -u ZLIB_EMAIL -u ZLIB_SESSION_B64 -u ZLIB_WEREAD_B64 \
  HOME="$MOBILE_HOME" XDG_CONFIG_HOME="$MOBILE_HOME/.config" XDG_CACHE_HOME="$MOBILE_HOME/.cache" \
  python3 /opt/yuejing-mobile/durable/durable_oauth.py serve
