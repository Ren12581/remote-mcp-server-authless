#!/bin/sh
# Dedicated new service only. Never use on the old ChatGPT container.
set -eu
umask 077
[ -z "${MOBILE_OAUTH_INIT_DATABASE_URL:-}" ] || { echo "Owner initialization credential is forbidden in runtime" >&2;exit 2; }
# Never consume or pass through legacy connector configuration, even if copied accidentally.
unset MCP_ADMIN_PASSWORD MCP_ADMIN_USER ZLIB_PASSWORD ZLIB_EMAIL ZLIB_DOMAIN ZLIB_SESSION_B64 ZLIB_WEREAD_B64 MCP_STDIO_SERVE_TOKEN MOBILE_TOKEN_STORE MOBILE_ALLOW_EPHEMERAL_TEST
: "${YUEJING_MOBILE_HOST:?Set the approved new Render DNS host}"
: "${YUEJING_MOBILE_OWNER_USER:?Set new mobile browser-owner username}"
: "${YUEJING_MOBILE_OWNER_PASSWORD:?Set new mobile browser-owner password}"
: "${YUEJING_ZLIB_DOMAIN:?Set verified upstream account domain}"
: "${YUEJING_ZLIB_EMAIL:?Set new independent upstream sign-in email}"
: "${YUEJING_ZLIB_PASSWORD:?Set new independent upstream sign-in password}"
: "${MOBILE_OAUTH_DATABASE_URL:?Missing dedicated mobile OAuth database}"
: "${MOBILE_OAUTH_STATE_KEY_B64:?Missing stable encryption key}"
[ -f /opt/yuejing-mobile/durable/durable_oauth.py ] || { echo "Independent durable OAuth adapter not installed" >&2;exit 2; }
PORT="${PORT:-10000}"
export PORT
[ "${RENDER_EXTERNAL_HOSTNAME:-$YUEJING_MOBILE_HOST}" = "$YUEJING_MOBILE_HOST" ] || exit 2
python3 - <<'PY'
import pathlib,os,re,urllib.parse
host=os.environ["YUEJING_MOBILE_HOST"];port=os.environ["PORT"]
if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",host) or host=="zlib-private-mcp.onrender.com" or host.endswith(".invalid"):
    raise SystemExit("approved separate service DNS host required")
if not port.isdigit() or not 1024<=int(port)<=65535:raise SystemExit("invalid port")
if not re.fullmatch(r"[A-Za-z0-9._@-]{1,80}",os.environ["YUEJING_MOBILE_OWNER_USER"]):
    raise SystemExit("invalid browser owner username")
domain=urllib.parse.urlsplit(os.environ["YUEJING_ZLIB_DOMAIN"])
if domain.scheme!="https" or not domain.hostname or domain.username is not None or domain.port not in (None,443) or domain.path not in ("","/") or domain.query or domain.fragment:
    raise SystemExit("verified HTTPS upstream origin required")
marker=pathlib.Path("/opt/yuejing-mobile/verified-host");marker.write_text(host+"\n");marker.chmod(0o444)
pathlib.Path("/etc/nginx/nginx.conf").write_text(pathlib.Path("/opt/yuejing-mobile/nginx-standalone.template").read_text().replace("{{PORT}}",port))
pathlib.Path("/etc/nginx/mobile-routes.conf").write_text(pathlib.Path("/opt/yuejing-mobile/nginx-mobile.conf").read_text().replace("zlib-private-mcp.onrender.com",host))
PY
install -d -m700 -o 10001 -g 10001 /run/yuejing-mobile /run/yuejing-mobile/home /run/yuejing-mobile/home/.config /run/yuejing-mobile/home/.cache
printf '%s\n' "$YUEJING_MOBILE_OWNER_PASSWORD" | htpasswd -cBi /run/yuejing-mobile-htpasswd "$YUEJING_MOBILE_OWNER_USER" >/dev/null
chown root:www-data /run/yuejing-mobile-htpasswd;chmod 640 /run/yuejing-mobile-htpasswd
# New, explicit, owner-provided credentials only. Upstream CLI flag transport is
# used only before any public service starts, inside this separate container/UID.
# No browser cookies, existing ChatGPT session files, environment dumps, or secret logs.
env -u MOBILE_OAUTH_DATABASE_URL -u MOBILE_OAUTH_STATE_KEY_B64 -u MOBILE_OAUTH_INIT_DATABASE_URL -u YUEJING_MOBILE_OWNER_USER -u YUEJING_MOBILE_OWNER_PASSWORD \
    HOME=/run/yuejing-mobile/home XDG_CONFIG_HOME=/run/yuejing-mobile/home/.config XDG_CACHE_HOME=/run/yuejing-mobile/home/.cache \
    setpriv --reuid 10001 --regid 10001 --clear-groups python3 - <<'PY'
import os,subprocess
try:
 r=subprocess.run(["/usr/local/bin/zlib","login","--domain",os.environ["YUEJING_ZLIB_DOMAIN"],"--email",os.environ["YUEJING_ZLIB_EMAIL"],"--password",os.environ["YUEJING_ZLIB_PASSWORD"]],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=100)
 if r.returncode:raise RuntimeError()
except Exception:raise SystemExit("Independent upstream login failed; check owner-provided secure configuration")
PY
unset YUEJING_MOBILE_OWNER_USER YUEJING_MOBILE_OWNER_PASSWORD YUEJING_ZLIB_EMAIL YUEJING_ZLIB_PASSWORD YUEJING_ZLIB_DOMAIN
export MOBILE_PUBLIC_ORIGIN="https://$YUEJING_MOBILE_HOST"
export MOBILE_VERIFIED_CALLBACK="$MOBILE_PUBLIC_ORIGIN/mobile/callback"
# Root owns orchestration. Never leave DB/key in a same-UID parent shell.
# Separate guard UID cannot inspect the gateway/stdio account. The gateway
# execs Python directly, and the durable adapter sets PR_SET_DUMPABLE=0
# before reading secrets and pops both from os.environ before spawning stdio.
[ ! -e /run/zlib-mcp/oauth-tokens.json ] && [ ! -e /root/.config/zlib/session.json ] || exit 2
for d in /run/yuejing-mobile /run/yuejing-mobile/home /run/yuejing-mobile/home/.config /run/yuejing-mobile/home/.cache;do
    [ -d "$d" ] && [ ! -L "$d" ] && [ "$(readlink -f "$d")" = "$d" ] && [ "$(stat -c '%u' "$d")" = 10001 ] && [ "$(stat -c '%a' "$d")" = 700 ] || exit 2
done
unset MOBILE_OAUTH_INIT_DATABASE_URL MOBILE_OAUTH_ADMIN_DATABASE_URL MOBILE_TOKEN_STORE MCP_STDIO_SERVE_TOKEN MCP_ADMIN_PASSWORD MCP_ADMIN_USER MCP_MOBILE_OWNER_PASSWORD MCP_MOBILE_OWNER_USER YUEJING_MOBILE_OWNER_PASSWORD YUEJING_MOBILE_OWNER_USER YUEJING_ZLIB_DOMAIN YUEJING_ZLIB_EMAIL YUEJING_ZLIB_PASSWORD ZLIB_PASSWORD ZLIB_EMAIL ZLIB_SESSION_B64 ZLIB_WEREAD_B64 MOBILE_OAUTH_ENABLE_REVOCATION DATABASE_URL PGPASSWORD POSTGRES_PASSWORD NEON_API_KEY
export MOBILE_HOME=/run/yuejing-mobile/home
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin nginx -t
env -i PATH=/usr/local/bin:/usr/bin:/bin MOBILE_PUBLIC_ORIGIN="$MOBILE_PUBLIC_ORIGIN" \
    /usr/bin/setpriv --reuid 10002 --regid 10002 --clear-groups /usr/local/bin/python3 /opt/yuejing-mobile/oauth_guard.py &
GUARD_PID=$!
HOME="$MOBILE_HOME" XDG_CONFIG_HOME="$MOBILE_HOME/.config" XDG_CACHE_HOME="$MOBILE_HOME/.cache" \
    /usr/bin/setpriv --reuid 10001 --regid 10001 --clear-groups /usr/local/bin/python3 /opt/yuejing-mobile/durable/durable_oauth.py serve &
GATEWAY_PID=$!
NGINX_PID=""
cleanup() {
    kill "$GUARD_PID" "$GATEWAY_PID" 2>/dev/null || true
    if [ -n "$NGINX_PID" ];then kill "$NGINX_PID" 2>/dev/null || true;fi
    wait "$GUARD_PID" 2>/dev/null || true;wait "$GATEWAY_PID" 2>/dev/null || true
    if [ -n "$NGINX_PID" ];then wait "$NGINX_PID" 2>/dev/null || true;fi
}
trap cleanup EXIT HUP INT TERM
# Check both loopback listeners (not authenticated book tools).
python3 - <<'PY'
import socket,time
for _ in range(40):
 try:
  for port in (8101,8102):
   with socket.create_connection(("127.0.0.1",port),timeout=.3):pass
  break
 except OSError:time.sleep(.25)
else:raise SystemExit("Mobile gateway not ready")
PY
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin nginx -g 'daemon off;' &
NGINX_PID=$!
while kill -0 "$GUARD_PID" 2>/dev/null && kill -0 "$GATEWAY_PID" 2>/dev/null && kill -0 "$NGINX_PID" 2>/dev/null;do sleep 1;done
exit 1
