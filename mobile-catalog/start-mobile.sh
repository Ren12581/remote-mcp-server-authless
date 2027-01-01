#!/bin/sh
# Intentionally not invoked by the existing production start.sh.
# Run only behind a separately reviewed reverse proxy and exact verified App Link.
set -eu
: "${MOBILE_PUBLIC_ORIGIN:?Set HTTPS origin}"
: "${MOBILE_TOKEN_STORE:?Set path for independent protected token store}"
: "${MOBILE_VERIFIED_CALLBACK:?Set exact app-owned HTTPS callback}"
: "${MOBILE_HOME:?Set a separately provisioned mobile-only HOME}"
[ "$MOBILE_HOME" = "/run/yuejing-mobile/home" ] || exit 2
case "$MOBILE_PUBLIC_ORIGIN" in https://*) ;; *) exit 2;; esac
case "$MOBILE_VERIFIED_CALLBACK" in "$MOBILE_PUBLIC_ORIGIN/mobile/callback") ;; *) echo "Invalid mobile callback" >&2;exit 2;; esac
# Never reuse the original OAuth token-store or exposed owner credentials.
[ "$MOBILE_TOKEN_STORE" != "/run/zlib-mcp/oauth-tokens.json" ] || exit 2
exec env -u MCP_STDIO_SERVE_TOKEN -u MCP_ADMIN_PASSWORD -u MCP_MOBILE_OWNER_PASSWORD -u ZLIB_PASSWORD -u ZLIB_EMAIL -u ZLIB_SESSION_B64 -u ZLIB_WEREAD_B64 HOME="$MOBILE_HOME" XDG_CONFIG_HOME="$MOBILE_HOME/.config" XDG_CACHE_HOME="$MOBILE_HOME/.cache" \
  mcp-stdio serve --enable-oauth --public-url "$MOBILE_PUBLIC_ORIGIN/mobile" \
  --trusted-user-header X-Mobile-Authenticated-User \
  --allow-redirect-uri "$MOBILE_VERIFIED_CALLBACK" \
  --token-store "$MOBILE_TOKEN_STORE" \
  --host 127.0.0.1 --port 8101 --max-sessions 1 --max-sessions-per-owner 1 --session-idle-ttl 600 --max-message-size 131072 --access-token-ttl 600 \
  -- python3 /opt/yuejing-mobile/metadata_proxy.py /usr/local/bin/zlib mcp --read-only --allowed-dir "$MOBILE_HOME"
