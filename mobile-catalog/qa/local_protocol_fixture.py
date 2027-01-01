import sys,os,time,subprocess,json,urllib.request,urllib.parse,urllib.error,base64,hashlib,secrets,http.client,pathlib,socket
from contextlib import ExitStack
D=pathlib.Path(__file__).parent; PY=sys.executable
OLD="https://fixture.invalid"; MOB="https://fixture.invalid"; CB=MOB+"/mobile/callback"; OLD_CB="https://chatgpt.com/connector_platform_oauth_redirect"
RUN=secrets.token_hex(6)
procs=[]
env={**os.environ,"PYTHONPATH":str(D/"deps"),"MOBILE_PUBLIC_ORIGIN":MOB}
def launch(name,cmd):
 f=open(D/(name+".log"),"wb");p=subprocess.Popen(cmd,env=env,stdout=f,stderr=f,start_new_session=True);procs.append((name,p,f));return p
def aserving(name,port,origin,owner,redirect,backend):
 return launch(name,[str(D/"deps/bin/mcp-stdio"),"serve","--enable-oauth","--public-url",origin,"--trusted-user-header",owner,"--allow-redirect-uri",redirect,"--token-store",str(D/(name+"-"+RUN+".json")),"--host","127.0.0.1","--port",str(port),"--max-sessions","1","--max-sessions-per-owner","1","--session-idle-ttl","600","--max-message-size","131072","--access-token-ttl","600","--",*backend])
request_seq=0
def req(port,path,method="GET",obj=None,h=None):
 global request_seq
 request_seq+=1
 headers={"Accept":"application/json, text/event-stream","Host":"fixture.invalid"}
 if h:headers.update(h)
 if isinstance(obj,dict):obj=json.dumps(obj);headers["Content-Type"]="application/json"
 if obj is not None and not isinstance(obj,bytes):obj=obj.encode()
 conn=http.client.HTTPConnection("127.0.0.1",port,timeout=10,source_address=("127.0.0."+str(2+(request_seq%240)),0))
 try:
  conn.request(method,path,body=obj,headers=headers);r=conn.getresponse(); data=r.read(2*1024*1024);return r.status,dict(r.getheaders()),data
 finally:conn.close()
def j(r):
 b=r[2]
 if b.lstrip().startswith(b"{"):return json.loads(b)
 for l in b.splitlines():
  if l.startswith(b"data:"):
   q=json.loads(l[5:].strip())
   if "id" in q:return q
 raise AssertionError("non-JSON response "+str(r[0]))
def chk(a,name):
 if not a:raise AssertionError(name)
 print("PASS",name,flush=True)
def reg(port,path,callback):
 return req(port,path,"POST",{"client_name":"Synthetic original fixture","redirect_uris":[callback],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"})
def auth(port,prefix,origin,callback,client,header):
 verifier=secrets.token_urlsafe(32); state=secrets.token_urlsafe(32); challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
 params={"client_id":client,"redirect_uri":callback,"response_type":"code","code_challenge":challenge,"code_challenge_method":"S256","state":state,"resource":origin+prefix+"/mcp"}
 path=prefix+"/authorize?"+urllib.parse.urlencode(params)
 r=req(port,path,h=header); chk(r[0] in (302,303),"browser authorization redirects exact destination")
 loc=urllib.parse.urlsplit(r[1]["Location"]); res=urllib.parse.parse_qs(loc.query)
 chk((loc.scheme,loc.netloc,loc.path)==tuple(urllib.parse.urlsplit(callback)[:3]) and res["state"]==[state] and res["iss"]==[origin+prefix],"state and RFC9207 issuer roundtrip")
 return verifier,res["code"][0],params
def token(port,prefix,origin,client,redirect,code,verifier):
 form=urllib.parse.urlencode({"grant_type":"authorization_code","client_id":client,"redirect_uri":redirect,"code":code,"code_verifier":verifier,"resource":origin+prefix+"/mcp"})
 return req(port,prefix+"/token","POST",form,{"Content-Type":"application/x-www-form-urlencoded"})
def mcp(port,path,t):
 h={"Authorization":"Bearer "+t}
 def rpc(method,params={},expected=None):
  i=secrets.randbelow(1000000)+1
  msg={"jsonrpc":"2.0","method":method,"params":params}
  if not method.startswith("notifications/"):msg["id"]=i
  r=req(port,path,"POST",msg,h)
  if "Mcp-Session-Id" in r[1]:h["Mcp-Session-Id"]=r[1]["Mcp-Session-Id"]
  if expected is not None:
   chk(r[0]==expected,method+" expected HTTP "+str(expected));return
  assert 200<=r[0]<300,method+" status "+str(r[0])
  if "id" not in msg:return {}
  out=j(r); assert out.get("id")==i
  return out
 out=rpc("initialize",{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture client","version":"1"}})
 h["MCP-Protocol-Version"]=out["result"]["protocolVersion"];rpc("notifications/initialized")
 return rpc,h
try:
 # Direct gateway ports and guard are loopback-only, Nginx is optional on its own port.
 old=aserving("old",18081,OLD,"X-Forwarded-User",OLD_CB,[PY,str(D/"fake.py")])
 mobile=aserving("mobile",8101,MOB+"/mobile","X-Mobile-Authenticated-User",CB,[PY,str(D/"metadata_proxy.py"),PY,str(D/"fake.py")])
 guard=launch("guard",[PY,str(D/"oauth_guard.py")])
 for port in (18081,8101,8102):
  for i in range(60):
   try:
    with socket.create_connection(("127.0.0.1",port),timeout=.2):break
   except OSError:time.sleep(.1)
  else:raise AssertionError("service unavailable "+str(port))
 # If real nginx binary installed, config build supplied by fixture prep.
 nginx=D/"nginx.conf"
 if nginx.exists():
  launch("nginx",[str(D/"nginx-bin"),"-p",str(D)+"/","-c",str(nginx),"-g","daemon off;"])
  time.sleep(.8)
  op=mp=gp=18080; use_nginx=True
  owner={"Authorization":"Basic "+base64.b64encode(b"fixture-owner:fixture-pass").decode()}
 else:
  op=18081;mp=8101;gp=8102;owner={"X-Mobile-Authenticated-User":"fixture-owner"};use_nginx=False
 chk(req(op,"/mcp")[0]==401 and req(mp,"/mobile/mcp")[0]==401,"anonymous old/mobile rejected")
 oldmd=j(req(op,"/.well-known/oauth-authorization-server"));newmd=j(req(mp,"/.well-known/oauth-authorization-server/mobile"));newprm=j(req(mp,"/.well-known/oauth-protected-resource/mobile/mcp"))
 chk(oldmd["issuer"]==OLD and newmd["issuer"]==MOB+"/mobile" and newprm["resource"]==MOB+"/mobile/mcp","exact OAuth issuer/resource paths")
 if use_nginx:chk(all(req(mp,path)[0]==404 for path in ("/.well-known/oauth-protected-resource/mobile/extra","/.well-known/oauth-authorization-server/mobile/extra","/mobile","/mobile/unknown")),"unspecified mobile metadata/paths denied rather than old issuer")
 for bad in ("http://127.0.0.1:5555/callback",CB+"/",CB+"?oops=1","https://invalid.example/mobile/callback"):
  chk(reg(gp,"/mobile/register",bad)[0]==400,"DCR invalid callback rejected")
 bad={"client_name":"fixture","redirect_uris":[CB,"http://127.0.0.1:5555/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}
 chk(req(gp,"/mobile/register","POST",bad)[0]==400,"DCR multi-redirect rejected")
 mreg=reg(gp,"/mobile/register",CB);chk(mreg[0]==201,"exact mobile DCR accepted");mc=j(mreg)["client_id"]
 oreg=reg(op,"/register",OLD_CB);chk(oreg[0]==201,"legacy DCR separately accepted");oc=j(oreg)["client_id"]
 v,c,params=auth(gp,"/mobile",MOB,CB,mc,owner)
 chk(req(gp,"/mobile/authorize?"+urllib.parse.urlencode(dict(params,redirect_uri="http://127.0.0.1:5555/callback")),h=owner)[0]==400,"mobile authorize loopback rejected")
 chk(req(gp,"/mobile/authorize?"+urllib.parse.urlencode(params)+"&state=extra",h=owner)[0]==400,"duplicate state rejected")
 chk(req(gp,"/mobile/authorize?"+urllib.parse.urlencode(params))[0]==401,"browser owner step protected")
 if use_nginx:
  chk(req(gp,"/mobile/authorize?"+urllib.parse.urlencode(params),h={"X-Mobile-Authenticated-User":"forged"})[0]==401,"spoofed trusted principal denied by Nginx")
  chk(req(gp,"/mobile/authorize?"+urllib.parse.urlencode(params),h={"Authorization":"Basic "+base64.b64encode(b"old-fixture-owner:old-fixture-pass").decode()})[0]==401,"old browser credentials rejected at mobile owner step")
  chk(req(gp,"/mobile/register","POST",{"client_name":"x","redirect_uris":[CB],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"},{"Host":"evil.invalid"})[0]==404,"unverified host denied")
 wrong=token(mp,"/mobile",MOB,mc,CB,c,"x"*43);chk(wrong[0]==400,"wrong PKCE verifier rejected")
 v,c,_=auth(gp,"/mobile",MOB,CB,mc,owner)
 mt=token(mp,"/mobile",MOB,mc,CB,c,v);chk(mt[0]==200,"real mobile PKCE token exchange"); ma=j(mt)["access_token"]
 ov,ocode,_=auth(op,"",OLD,OLD_CB,oc,{"Authorization":"Basic "+base64.b64encode(b"old-fixture-owner:old-fixture-pass").decode()} if use_nginx else {"X-Forwarded-User":"old-fixture-owner"})
 ot=token(op,"",OLD,oc,OLD_CB,ocode,ov);chk(ot[0]==200,"legacy independently exchanged");oa=j(ot)["access_token"]
 # explicit POST cross-token checks, not only GET
 init={"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
 chk(req(mp,"/mobile/mcp","POST",init,{"Authorization":"Bearer "+oa})[0]==401,"old token rejected by mobile")
 chk(req(op,"/mcp","POST",init,{"Authorization":"Bearer "+ma})[0]==401,"mobile token rejected by old")
 orpc,oh=mcp(op,"/mcp",oa);mrpc,mh=mcp(mp,"/mobile/mcp",ma)
 chk({x["name"] for x in orpc("tools/list")["result"]["tools"]}=={"search_books","get_book","download_book"},"old tool catalog untouched")
 chk({x["name"] for x in mrpc("tools/list")["result"]["tools"]}=={"search_books","get_book"},"mobile tool catalog strictly restricted")
 sr=mrpc("tools/call",{"name":"search_books","arguments":{"query":"blue lamp","count":2}})["result"]["structuredContent"]
 chk(sr["books"][0]["name"]=="Synthetic blue lamp" and "forbidden_url" not in sr["books"][0],"real synthetic search + output projection")
 chk(mrpc("tools/call",{"name":"get_book","arguments":{"id":"5:aa"}})["result"]["structuredContent"]["name"]=="Synthetic blue lamp","real synthetic detail")
 chk("error" in mrpc("tools/call",{"name":"download_book","arguments":{"id":"5:aa"}}),"download RPC rejected")
 chk(token(mp,"/mobile",MOB,mc,CB,c,v)[0]==400,"authorization code immediate replay rejected")
 chk("result" in mrpc("ping"),"grace-window denied replay retained valid session")
 def rtok(refresh):
  return req(mp,"/mobile/token","POST",urllib.parse.urlencode({"grant_type":"refresh_token","client_id":mc,"refresh_token":refresh,"resource":MOB+"/mobile/mcp"}),{"Content-Type":"application/x-www-form-urlencoded"})
 refresh=j(mt)["refresh_token"]; rotated=rtok(refresh)
 chk(rotated[0]==200 and j(rotated)["refresh_token"]!=refresh,"real refresh rotates token")
 m2=j(rotated)["access_token"]; chk(rtok(refresh)[0]==400,"old refresh replay denied immediately")
 mrpc2,mh2=mcp(mp,"/mobile/mcp",m2)
 chk("result" in mrpc2("ping"),"refreshed token initialized on same scoped resource")
 # Read only process tree of created QA children, not system-wide processes.
 def childids(pid):
  f=pathlib.Path(f"/proc/{pid}/task/{pid}/children")
  try:return [int(x) for x in f.read_text().split()]
  except OSError:return []
 def stats(pid):
  try:
   lines=pathlib.Path(f"/proc/{pid}/status").read_text().splitlines()
   rss=int(next(x.split()[1] for x in lines if x.startswith("VmRSS:")))
   return rss+sum(stats(c) for c in childids(pid))
  except (OSError,StopIteration):return 0

 def cputicks(pid):
  try:
   s=pathlib.Path(f"/proc/{pid}/stat").read_text().split(") ",1)[1].split()
   return int(s[11])+int(s[12])+sum(cputicks(c) for c in childids(pid))
  except (OSError,IndexError,ValueError):return 0
 import concurrent.futures
 def bursts(rpc):
  for _ in range(8):assert "result" in rpc("tools/call",{"name":"search_books","arguments":{"query":"blue lamp","count":2}})
 started=time.monotonic();cpu0=sum(cputicks(p.pid) for _,p,_ in procs);rss=[]
 with concurrent.futures.ThreadPoolExecutor(2) as pool:
  fs=[pool.submit(bursts,rpc) for rpc in [orpc,mrpc2]]
  while not all(f.done() for f in fs):
   rss.append(sum(stats(p.pid) for _,p,_ in procs));time.sleep(.02)
  for f in fs:f.result()
 cpu1=sum(cputicks(p.pid) for _,p,_ in procs)
 print("SYNTHETIC overlapping 16 tool calls time_seconds=%.3f peak_summed_RSS_KiB=%d CPU_seconds=%.3f"%(time.monotonic()-started,max(rss+[sum(stats(p.pid)for _,p,_ in procs)]),(cpu1-cpu0)/os.sysconf("SC_CLK_TCK")),flush=True)
 time.sleep(10.2)
 chk(rtok(refresh)[0]==400,"refresh replay after grace denied")
 chk(req(mp,"/mobile/mcp","POST",init,{"Authorization":"Bearer "+m2})[0]==401,"replay after grace revoked rotated grant family")
 chk(token(mp,"/mobile",MOB,mc,CB,c,v)[0]==400,"authorization code repeat after grace denied")
 chk(req(mp,"/mobile/mcp","POST",init,{"Authorization":"Bearer "+ma})[0]==401,"old family access token denied")
 chk("result" in orpc("ping"),"replayed mobile grant did not revoke old session")
 print("NGINX actual",use_nginx,flush=True)
finally:
 for name,p,f in reversed(procs):
  if p.poll() is None:
   try:os.killpg(p.pid,15)
   except ProcessLookupError:pass
  try:p.wait(timeout=3)
  except subprocess.TimeoutExpired:p.kill();p.wait()
  f.close()
