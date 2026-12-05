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
# Wait for real readiness; a browser binary can take time to validate on Free.
for i in $(seq 1 60); do
    kill -0 "$UPSTREAM"
    kill -0 "$GATEWAY"
    if curl -fsS --max-time 2 http://127.0.0.1:18060/health >/dev/null && curl -sS --max-time 2 http://127.0.0.1:8081/mcp >/dev/null; then break; fi
    sleep 2
done
curl -fsS --max-time 3 http://127.0.0.1:18060/health >/dev/null
curl -sS --max-time 3 http://127.0.0.1:8081/mcp >/dev/null
# Single-flight QR generation, independent of phone request lifetime.
env -u MCP_ADMIN_PASSWORD -u XHS_SESSION_B64 python3 - <<'PY' &
import threading,time,json,urllib.request
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
lock=threading.Lock()
state={"status":"idle"}
deadline=0
def generate():
    global state,deadline
    try:
        with urllib.request.urlopen("http://127.0.0.1:18060/api/v1/login/qrcode",timeout=120) as r:
            result=json.load(r).get("data",{})
        if not (result.get("img") or result.get("is_logged_in")): raise ValueError("no QR")
        with lock:
            state={"status":"ready","data":result}
            deadline=time.monotonic()+200
        print("XHS QR generation PASS",flush=True)
    except Exception as e:
        with lock:
            state={"status":"error"}
            deadline=time.monotonic()+30
        print("XHS QR generation FAIL: "+type(e).__name__,flush=True)
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        global state,deadline
        if self.path!="/qr":
            self.send_error(404);return
        with lock:
            if state["status"]!="pending" and (state["status"]=="idle" or time.monotonic()>=deadline):
                state={"status":"pending"}
                threading.Thread(target=generate,daemon=True).start()
            body=json.dumps(state).encode()
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
ThreadingHTTPServer(("127.0.0.1",18061),Handler).serve_forever()
PY
(sleep 10; curl -fsS --max-time 10 http://127.0.0.1:18061/qr >/dev/null || true) &
PUBLIC_URL="https://$RENDER_EXTERNAL_HOSTNAME"
(
python3 - "$PORT" "$PUBLIC_URL" <<'PY'
import os, sys, time, json, secrets, hashlib, base64, urllib.parse, urllib.request, urllib.error
port, public = sys.argv[1:]
base = 'http://127.0.0.1:' + port
host = urllib.parse.urlsplit(public).netloc
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def req(path, method='GET', data=None, headers=None):
    h={'Host':host,'Accept':'application/json, text/event-stream'}
    h.update(headers or {})
    if isinstance(data,dict):
        data=json.dumps(data).encode()
        h['Content-Type']='application/json'
    r=urllib.request.Request(base+path,data=data,headers=h,method=method)
    try: resp=opener.open(r,timeout=25)
    except urllib.error.HTTPError as e: resp=e
    with resp:
        body=resp.read(2*1024*1024)
        return resp.status,resp.headers,body
def obj(body):
    s=body.decode()
    if s.lstrip().startswith('{'): return json.loads(s)
    for line in s.splitlines():
        if line.startswith('data:'):
            val=json.loads(line[5:].strip())
            if 'id' in val: return val
    raise ValueError('unexpected response format')
def check(ok,stage):
    if not ok: raise RuntimeError(stage)
    print('MCP self-test PASS: '+stage,flush=True)
stage='health'
try:
    for _ in range(12):
        try:
            if req('/health')[0]==200: break
        except OSError: time.sleep(1)
    check(req('/mcp')[0]==401,'anonymous rejected')
    stage='DCR'
    redirect='https://chatgpt.com/connector_platform_oauth_redirect'
    s,h,b=req('/register','POST',{'client_name':'Render self-test','redirect_uris':[redirect],'grant_types':['authorization_code','refresh_token'],'response_types':['code'],'token_endpoint_auth_method':'none'})
    check(s in (200,201),'dynamic client registration')
    client=obj(b)['client_id']
    verifier=secrets.token_urlsafe(48)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    state=secrets.token_urlsafe(24)
    q=urllib.parse.urlencode({'client_id':client,'redirect_uri':redirect,'response_type':'code','code_challenge':challenge,'code_challenge_method':'S256','state':state,'resource':public+'/mcp'})
    stage='owner auth'
    check(req('/authorize?'+q)[0]==401,'owner authorization protected')
    basic=base64.b64encode((os.environ['MCP_ADMIN_USER']+':'+os.environ['MCP_ADMIN_PASSWORD']).encode()).decode()
    s,h,b=req('/authorize?'+q,headers={'Authorization':'Basic '+basic})
    check(s in (302,303),'owner authorization redirect')
    params=urllib.parse.parse_qs(urllib.parse.urlsplit(h['Location']).query)
    check(params.get('state')==[state] and bool(params.get('code')),'ChatGPT callback and PKCE code')
    stage='token'
    data=urllib.parse.urlencode({'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'code':params['code'][0],'code_verifier':verifier,'resource':public+'/mcp'}).encode()
    s,h,b=req('/token','POST',data,{'Content-Type':'application/x-www-form-urlencoded'})
    check(s==200,'OAuth token exchange')
    token=obj(b)['access_token']
    auth={'Authorization':'Bearer '+token}
    def rpc(method,params,id):
        msg={'jsonrpc':'2.0','method':method,'params':params}
        if id is not None: msg['id']=id
        s,h,b=req('/mcp','POST',msg,auth)
        if not 200<=s<300: raise RuntimeError(method+' HTTP '+str(s))
        if id is None: return {}
        out=obj(b)
        if 'error' in out: raise RuntimeError(method+' RPC error')
        if h.get('Mcp-Session-Id'): auth['Mcp-Session-Id']=h['Mcp-Session-Id']
        return out['result']
    stage='initialize'
    init=rpc('initialize',{'protocolVersion':'2025-03-26','capabilities':{},'clientInfo':{'name':'Render smoke test','version':'1'}},1)
    auth['MCP-Protocol-Version']=init['protocolVersion']
    rpc('notifications/initialized',{},None)
    check(True,'Streamable HTTP initialize')
    stage='tools/list'
    tools=rpc('tools/list',{},2)['tools']
    names={t['name'] for t in tools}
    check(names == {'check_login_status','get_login_qrcode','search_feeds','list_feeds','get_feed_detail'},'read-only tools available')
    stage='write restriction'
    try:
        rpc('tools/call',{'name':'publish_content','arguments':{}},3)
    except RuntimeError:
        check(True,'write operation rejected')
    else:
        raise RuntimeError('write operation unexpectedly accepted')
    if 'Mcp-Session-Id' in auth:
        req('/mcp','DELETE',headers=auth)
except Exception as e:
    print('MCP self-test FAIL: '+stage+' ('+type(e).__name__+')',flush=True)
PY
) &
unset MCP_ADMIN_PASSWORD XHS_SESSION_B64
exec nginx -g 'daemon off;'
