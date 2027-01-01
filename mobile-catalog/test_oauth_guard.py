"""Offline strict DCR/authorize validation, no network or credentials."""
from pathlib import Path
import sys
sys.argv.insert(1,Path(__file__).with_name("oauth_guard.py").read_text())
import json,urllib.parse,sys
ns={"__name__":"fixture"};exec(sys.argv[1],ns)
o="https://fixture.example";cb=o+"/mobile/callback"
reg={"client_name":"Fixture","redirect_uris":[cb],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}
ns["register"](json.dumps(reg),o)
q={"client_id":"fixture","response_type":"code","redirect_uri":cb,"code_challenge":"a"*43,"code_challenge_method":"S256","state":"b"*43,"resource":o+"/mobile/mcp"}
valid=urllib.parse.urlencode(q);ns["authorize"](valid,o)
loc=cb+"?"+urllib.parse.urlencode({"state":"b"*43,"iss":o+"/mobile","code":"test"});ns["safe_location"](loc,o,"b"*43)
def reject(f,*a):
 try:f(*a)
 except ValueError:return
 raise AssertionError("unexpected acceptance")
for invalid in ["http://127.0.0.1:123/callback",cb+"/",cb+"?x=1","https://evil.example/mobile/callback"]:
 reg["redirect_uris"]=[invalid];reject(ns["register"],json.dumps(reg),o)
 q["redirect_uri"]=invalid;reject(ns["authorize"],urllib.parse.urlencode(q),o)
reg["redirect_uris"]=[cb,"http://localhost/callback"];reject(ns["register"],json.dumps(reg),o)
reject(ns["register"],'{"redirect_uris":[],"redirect_uris":[]}',o)
reject(ns["authorize"],valid+"&state="+"c"*43,o)
reject(ns["safe_location"],loc.replace(o,"https://evil.example",1),o,"b"*43)
print("PASS strict guard: exact verified callback, no loopback/multiple redirects/query/duplicate keys; S256 and state; upstream response binding")
