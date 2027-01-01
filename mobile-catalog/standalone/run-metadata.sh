#!/bin/sh
set -eu
unset MOBILE_OAUTH_DATABASE_URL MOBILE_OAUTH_STATE_KEY_B64 YUEJING_MOBILE_OWNER_USER YUEJING_MOBILE_OWNER_PASSWORD YUEJING_ZLIB_EMAIL YUEJING_ZLIB_PASSWORD YUEJING_ZLIB_DOMAIN
exec python3 /opt/yuejing-mobile/metadata_proxy.py /usr/local/bin/zlib mcp --read-only --allowed-dir "$HOME"
