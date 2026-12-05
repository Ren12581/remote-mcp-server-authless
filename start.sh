#!/bin/sh
set -eu

: "${MCP_ADMIN_USER:?MCP_ADMIN_USER is required}"
: "${MCP_ADMIN_PASSWORD:?MCP_ADMIN_PASSWORD is required}"
PORT="${PORT:-10000}"
case "$PORT" in *[!0-9]*|'') echo "Invalid PORT" >&2; exit 1;; esac
PUBLIC_URL="${MCP_PUBLIC_URL:-}"
if [ -z "$PUBLIC_URL" ]; then
    : "${RENDER_EXTERNAL_HOSTNAME:?RENDER_EXTERNAL_HOSTNAME or MCP_PUBLIC_URL required}"
    PUBLIC_URL="https://${RENDER_EXTERNAL_HOSTNAME}"
fi
case "$PUBLIC_URL" in https://*) ;; *) echo "MCP_PUBLIC_URL must be HTTPS" >&2; exit 1;; esac

mkdir -p /run/zlib-mcp /root/.config/zlib /tmp/books
chmod 750 /run/zlib-mcp
chgrp www-data /run/zlib-mcp
chmod 700 /root/.config/zlib
chgrp www-data /tmp/books
chmod 2750 /tmp/books
printf '%s\n' "$MCP_ADMIN_PASSWORD" | htpasswd -cBi /run/zlib-mcp/htpasswd "$MCP_ADMIN_USER" >/dev/null
chgrp www-data /run/zlib-mcp/htpasswd
chmod 640 /run/zlib-mcp/htpasswd
umask 027

# These files are reconstructed in RAM/ephemeral disk on every cold start.
# Passwords and cookies must be entered in Render secret environment variables, NEVER Git.
python3 - <<'PY'
import base64,os,pathlib,subprocess,sys
cfg=pathlib.Path('/root/.config/zlib')
for key,name in [('ZLIB_SESSION_B64','session.json'),('ZLIB_WEREAD_B64','weread.json')]:
    value=os.environ.get(key,'').strip()
    if value:
        try:
            data=base64.b64decode(value,validate=True)
            if len(data)>1024*1024: raise ValueError('credential file too large')
            import json
            json.loads(data)
            path=cfg/name
            path.write_bytes(data)
            path.chmod(0o600)
            print(f'Restored {name} from Render secret.',file=sys.stderr)
        except Exception as exc:
            print(f'Invalid secret variable {key}: {type(exc).__name__}',file=sys.stderr)
            sys.exit(1)
if not os.environ.get('ZLIB_SESSION_B64') and os.environ.get('ZLIB_EMAIL') and os.environ.get('ZLIB_PASSWORD'):
    domain=os.environ.get('ZLIB_DOMAIN','').strip()
    if not domain:
        print('ZLIB_DOMAIN must be configured to enable automatic login.',file=sys.stderr)
    else:
        result=subprocess.run(['/usr/local/bin/zlib','login',
            '--domain',domain,'--email',os.environ['ZLIB_EMAIL'],
            '--password',os.environ['ZLIB_PASSWORD']],
            capture_output=True,text=True,timeout=100)
        print('Z-Library automatic sign-in '+('succeeded.' if result.returncode==0 else 'failed; check Render secret settings/domain.'),file=sys.stderr)
PY

python3 - "$PORT" <<'PY'
import pathlib,sys
port=sys.argv[1]
p=pathlib.Path('/etc/nginx/nginx.conf.template')
pathlib.Path('/etc/nginx/nginx.conf').write_text(p.read_text().replace('{{PORT}}',port))
PY
nginx -t

# mcp-stdio implements OAuth 2.1 (PKCE, DCR), Streamable HTTP and per-session stdio.
# Token-store is ephemeral on Render Free: the owner may need to reauthorize after sleep.
env -u MCP_ADMIN_PASSWORD -u ZLIB_PASSWORD -u ZLIB_EMAIL -u ZLIB_SESSION_B64 -u ZLIB_WEREAD_B64 mcp-stdio serve --enable-oauth --public-url "$PUBLIC_URL" \
    --trusted-user-header X-Forwarded-User \
    --allow-redirect-uri https://chatgpt.com/connector_platform_oauth_redirect \
    --max-sessions 3 --max-sessions-per-owner 2 --session-idle-ttl 900 \
    --token-store /run/zlib-mcp/oauth-tokens.json \
    --host 127.0.0.1 --port 8081 -- \
    /usr/local/bin/zlib mcp --allowed-dir /tmp/books &
GATEWAY_PID=$!
sleep 2
kill -0 "$GATEWAY_PID" 2>/dev/null || { echo "MCP gateway exited at startup." >&2; exit 1; }
# Run a bounded read-only smoke check on a service boot, without logging tokens,
# passwords, account results, or book metadata. No files are downloaded.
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
    check({'search_books','get_book','get_profile','download_book','import_to_weread'} <= names,'required tools available')
    def call(name,args,id):
        result=rpc('tools/call',{'name':name,'arguments':args},id)
        if result.get('isError'):
            message=json.dumps(result,ensure_ascii=False).lower()
            categories=[('not logged in','not logged in'),('session expired','session expired'),('revoked','session revoked'),('diamwall','mirror protection'),('timeout','timeout'),('deadline exceeded','timeout'),('certificate','certificate error'),('403','HTTP 403'),('401','HTTP 401'),('404','HTTP 404'),('429','rate limited'),('500','upstream HTTP 500'),('502','upstream HTTP 502'),('503','upstream HTTP 503'),('schema','schema validation'),('invalid','invalid data'),('connection','connection error'),('quota','quota error')]
            category=next((label for pattern,label in categories if pattern in message),'unclassified upstream tool error')
            print('MCP self-test DIAG: '+name+' '+category,flush=True)
            raise RuntimeError(name+' tool error')
        return result
    if os.environ.get('ZLIB_EMAIL') and os.environ.get('ZLIB_PASSWORD'):
        stage='profile'
        try:
            call('get_profile',{},3);check(True,'profile and quota')
        except Exception:
            print('MCP self-test FAIL: profile and quota',flush=True)
        try:
            cli=__import__('subprocess').run(['/usr/local/bin/zlib','profile','--json'],stdout=__import__('subprocess').DEVNULL,stderr=__import__('subprocess').PIPE,timeout=25)
            check(cli.returncode==0,'native profile CLI')
        except Exception:
            print('MCP self-test FAIL: native profile CLI',flush=True)
        stage='search'
        search=next(t for t in tools if t['name']=='search_books')['inputSchema']['properties']
        key=next(k for k in ('query','keyword','q','search') if k in search)
        arguments={key:'Pride and Prejudice'}
        if 'count' in search: arguments['count']=1
        result=call('search_books',arguments,4)
        check(True,'public-domain title search')
        def find_id(v):
            if isinstance(v,dict):
                if isinstance(v.get('id'),str) and ':' in v['id']: return v['id']
                for item in v.values():
                    found=find_id(item)
                    if found: return found
            if isinstance(v,list):
                for item in v:
                    found=find_id(item)
                    if found:return found
            if isinstance(v,str) and v.lstrip().startswith(('{','[')):
                try:return find_id(json.loads(v))
                except ValueError:pass
        book=find_id(result)
        if book:
            stage='detail'
            props=next(t for t in tools if t['name']=='get_book')['inputSchema']['properties']
            key=next(k for k in ('id','book_id','bookId') if k in props)
            call('get_book',{key:book},5)
            check(True,'book detail')
        else: print('MCP self-test SKIP: detail (no result ID)',flush=True)
    else: print('MCP self-test SKIP: account tests (not configured)',flush=True)
    if 'Mcp-Session-Id' in auth:
        req('/mcp','DELETE',headers=auth)
except Exception as e:
    print('MCP self-test FAIL: '+stage+' ('+type(e).__name__+')',flush=True)
PY
) &
unset MCP_ADMIN_PASSWORD ZLIB_PASSWORD ZLIB_EMAIL ZLIB_SESSION_B64 ZLIB_WEREAD_B64
exec nginx -g 'daemon off;'
