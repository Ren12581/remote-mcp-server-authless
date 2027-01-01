#!/usr/bin/env python3
"""Standalone image QA. Local HTTP + synthetic account only. Never logs token bodies."""
import base64,hashlib,http.client,json,os,pathlib,secrets,sys,urllib.parse
HOST="reader-mobile-qa.example"
ORIGIN="https://"+HOST
PREFIX="/mobile"
CALLBACK=ORIGIN+PREFIX+"/callback"
PORT=18080
OWNER="Basic "+base64.b64encode(b"fixture-owner:fixture-only-browser-password").decode()
def req(path,method="GET",body=None,h=None):
    heads={"Accept":"application/json, text/event-stream","Host":HOST}
    if h:heads.update(h)
    if isinstance(body,dict):body=json.dumps(body);heads["Content-Type"]="application/json"
    if isinstance(body,str):body=body.encode()
    conn=http.client.HTTPConnection("127.0.0.1",PORT,timeout=20)
    try:
        conn.request(method,path,body=body,headers=heads)
        r=conn.getresponse();data=r.read(2*1024*1024+1)
        assert len(data)<=2*1024*1024,"oversized response"
        return r.status,{k.lower():v for k,v in r.getheaders()},data
    finally:conn.close()
def obj(r):
    raw=r[2]
    if raw.lstrip().startswith((b"{",b"[")):return json.loads(raw)
    for line in raw.splitlines():
        if line.startswith(b"data:"):
            o=json.loads(line[5:].strip())
            if "id" in o:return o
    raise AssertionError("missing JSON response")
def chk(flag,label):
    if not flag:raise AssertionError(label)
    print("PASS",label,flush=True)
def baseChecks():
    chk(req("/health")[0]==200,"new standalone health")
    chk(all(req(p)[0]==404 for p in ("/mcp","/register","/.well-known/oauth-authorization-server","/books/abc.epub","/mobile","/.well-known/oauth-protected-resource/mobile/extra")),"old root/download namespaces absent")
    asmd=obj(req("/.well-known/oauth-authorization-server/mobile"));prm=obj(req("/.well-known/oauth-protected-resource/mobile/mcp"))
    chk(asmd["issuer"]==ORIGIN+PREFIX and prm["resource"]==ORIGIN+PREFIX+"/mcp","actual mobile discovery exact")
    chk(req("/mobile/mcp")[0]==401,"anonymous MCP denied")
    links=obj(req("/.well-known/assetlinks.json"))
    chk(links[0]["target"]["package_name"]=="app.nacre.reader" and links[0]["target"]["sha256_cert_fingerprints"]==["8B:18:54:11:01:06:96:D1:22:05:1A:F9:6D:60:C8:CC:B0:85:6D:84:2D:4F:74:92:92:F5:FC:24:9A:A9:16:93"],"served assetlinks fixed signed package")
def register(cb):
    return req(PREFIX+"/register","POST",{"client_name":"Standalone QA","redirect_uris":[cb],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"})
def exchange(params):
    return req(PREFIX+"/token","POST",urllib.parse.urlencode(params),{"Content-Type":"application/x-www-form-urlencoded"})
def authorize(client):
    verifier=secrets.token_urlsafe(32);state=secrets.token_urlsafe(32)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    params={"client_id":client,"redirect_uri":CALLBACK,"response_type":"code","code_challenge":challenge,"code_challenge_method":"S256","state":state,"resource":ORIGIN+PREFIX+"/mcp"}
    url=PREFIX+"/authorize?"+urllib.parse.urlencode(params)
    chk(req(url,h={"X-Mobile-Authenticated-User":"forged"})[0]==401,"spoofed owner cannot authorize")
    r=req(url,h={"Authorization":OWNER})
    chk(r[0] in (302,303),"owner browser authorization")
    loc=urllib.parse.urlsplit(r[1]["location"]);values=urllib.parse.parse_qs(loc.query)
    chk((loc.scheme,loc.netloc,loc.path)==tuple(urllib.parse.urlsplit(CALLBACK)[:3]) and values["state"]==[state] and values["iss"]==[ORIGIN+PREFIX],"callback exact state and issuer")
    data=exchange({"grant_type":"authorization_code","client_id":client,"redirect_uri":CALLBACK,"code":values["code"][0],"code_verifier":verifier,"resource":ORIGIN+PREFIX+"/mcp"})
    chk(data[0]==200,"PKCE token exchange")
    return obj(data)
def mcp(token):
    h={"Authorization":"Bearer "+token}
    def rpc(method,params=None):
        i=secrets.randbelow(1000000)+1;msg={"jsonrpc":"2.0","method":method,"params":params or {}}
        if not method.startswith("notifications/"):msg["id"]=i
        r=req(PREFIX+"/mcp","POST",msg,h)
        if "mcp-session-id" in r[1]:h["Mcp-Session-Id"]=r[1]["mcp-session-id"]
        assert 200<=r[0]<300,"MCP status "+str(r[0])
        if "id" not in msg:return {}
        d=obj(r);assert d.get("id")==i,"MCP request id mismatch"
        return d
    out=rpc("initialize",{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"standalone QA","version":"1"}})
    h["MCP-Protocol-Version"]=out["result"]["protocolVersion"]
    rpc("notifications/initialized")
    return rpc
def metadata(token):
    rpc=mcp(token)
    chk({t["name"] for t in rpc("tools/list")["result"]["tools"]}=={"search_books","get_book"},"actual tools restricted")
    data=rpc("tools/call",{"name":"search_books","arguments":{"query":"blue lamp","count":2}})["result"]["structuredContent"]
    chk(data["books"][0]["name"]=="Original blue-lamp fixture" and "downloadUrl" not in data["books"][0],"synthetic search result projected")
    data=rpc("tools/call",{"name":"get_book","arguments":{"id":"5:aa"}})["result"]["structuredContent"]
    chk(data["description"]=="Original synthetic metadata only","synthetic detail")
    chk("error" in rpc("tools/call",{"name":"download_book","arguments":{"id":"5:aa"}}),"download rejected")
def initial(state):
    baseChecks()
    chk(register("http://127.0.0.1:5555/callback")[0]==400,"loopback DCR rejected")
    r=register(CALLBACK);chk(r[0]==201,"exact public DCR")
    client=obj(r)["client_id"]
    tok=authorize(client);metadata(tok["access_token"])
    p=pathlib.Path(state);p.write_text(json.dumps({"client":client,"access":tok["access_token"],"refresh":tok["refresh_token"]}))
    p.chmod(0o600)
def restarted(state):
    baseChecks()
    saved=json.loads(pathlib.Path(state).read_text())
    metadata(saved["access"]);chk(True,"previous access grant survives truly replaced container")
    data=exchange({"grant_type":"refresh_token","client_id":saved["client"],"refresh_token":saved["refresh"],"resource":ORIGIN+PREFIX+"/mcp"})
    chk(data[0]==200,"persisted refresh accepted after replacement")
    rot=obj(data);chk(rot["refresh_token"]!=saved["refresh"],"rotating refresh")
    metadata(rot["access_token"])
    rejected=exchange({"grant_type":"refresh_token","client_id":saved["client"],"refresh_token":saved["refresh"],"resource":ORIGIN+PREFIX+"/mcp"})
    chk(rejected[0]==400,"previous refresh cannot be replayed")
if __name__=="__main__":
    if len(sys.argv)!=3 or sys.argv[1] not in ("initial","restarted"):raise SystemExit(2)
    (initial if sys.argv[1]=="initial" else restarted)(sys.argv[2])
