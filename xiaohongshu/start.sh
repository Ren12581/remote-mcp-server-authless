#!/bin/sh
set -eu
: "${MCP_ADMIN_USER:?required}"
: "${MCP_ADMIN_PASSWORD:?required}"
: "${RENDER_EXTERNAL_HOSTNAME:?required}"
PORT="${PORT:-10000}"
mkdir -p /run/xhs-mcp /app/data
chmod 700 /app/data
printf '%s\n' "$MCP_ADMIN_PASSWORD" | htpasswd -cBi /run/xhs-mcp/htpasswd "$MCP_ADMIN_USER" >/dev/null
chgrp www-data /run/xhs-mcp/htpasswd
chmod 640 /run/xhs-mcp/htpasswd
umask 077
python3 - <<'PY'
import os, pathlib, base64, json
v=os.environ.get("XHS_SESSION_B64","")
if v:
    b=base64.b64decode(v,validate=True)
    json.loads(b)
    pathlib.Path("/app/data/cookies.json").write_bytes(b)
PY
sed "s/{{PORT}}/$PORT/g" /opt/xhs/nginx.conf.template > /etc/nginx/nginx.conf
nginx -t
env -u MCP_ADMIN_PASSWORD -u XHS_SESSION_B64 /app/app -port=127.0.0.1:18060 &
UPSTREAM=$!
env -u MCP_ADMIN_PASSWORD -u XHS_SESSION_B64 /opt/gateway/bin/mcp-stdio serve --enable-oauth --public-url "https://$RENDER_EXTERNAL_HOSTNAME" --trusted-user-header X-Forwarded-User --allow-redirect-uri https://chatgpt.com/connector_platform_oauth_redirect --max-sessions 2 --max-sessions-per-owner 2 --session-idle-ttl 900 --token-store /run/xhs-mcp/oauth-tokens.json --host 127.0.0.1 --port 8081 -- python3 /opt/xhs/bridge.py &
GATEWAY=$!
sleep 3
kill -0 "$UPSTREAM"
kill -0 "$GATEWAY"
# Only test protocol and tool names, never account credentials or private content.
python3 - <<'PY' &
import subprocess,json
p=subprocess.Popen(["python3","/opt/xhs/bridge.py"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
def send(m):
    p.stdin.write(json.dumps(m)+"\n");p.stdin.flush()
    if "id" in m:return json.loads(p.stdout.readline())
try:
    r=send({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}})
    assert "result" in r
    send({"jsonrpc":"2.0","method":"notifications/initialized"})
    r=send({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
    assert {x["name"] for x in r["result"]["tools"]}=={"check_login_status","get_login_qrcode","search_feeds","list_feeds","get_feed_detail"}
    r=send({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"publish_content","arguments":{}}})
    assert "error" in r
    print("XHS smoke PASS: MCP initialize, read allowlist, writes rejected",flush=True)
except Exception as e: print("XHS smoke FAIL: "+type(e).__name__,flush=True)
finally: p.terminate()
PY
unset MCP_ADMIN_PASSWORD XHS_SESSION_B64
exec nginx -g 'daemon off;'
