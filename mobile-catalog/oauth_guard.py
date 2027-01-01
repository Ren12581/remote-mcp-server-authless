#!/usr/bin/env python3
"""Strict edge gate for the mobile issuer. Only DCR/authorize enter here;
other mobile paths are separately routed by nginx to the loopback OAuth server."""
import http.client
import http.server
import json
import os
import re
import urllib.parse

LIMIT=16384
CALLBACK_PATH="/mobile/callback"
TOKENISH=re.compile(r"^[A-Za-z0-9_-]{43,128}$")
def strict_object(pairs):
    obj={}
    for k,v in pairs:
        if k in obj:raise ValueError("duplicate key")
        obj[k]=v
    return obj
def register(body,origin):
    obj=json.loads(body,object_pairs_hook=strict_object)
    if not isinstance(obj,dict) or set(obj)-{"client_name","redirect_uris","grant_types","response_types","token_endpoint_auth_method"}:
        raise ValueError("unsupported registration fields")
    if obj.get("redirect_uris")!=[origin+CALLBACK_PATH] or obj.get("token_endpoint_auth_method")!="none" or obj.get("response_types")!=["code"]:
        raise ValueError("incorrect mobile client registration")
    grants=obj.get("grant_types")
    if not isinstance(grants,list) or sorted(grants)!=["authorization_code","refresh_token"]:
        raise ValueError("incorrect mobile grant")
    if not isinstance(obj.get("client_name"),str) or len(obj["client_name"])>80:
        raise ValueError("invalid client name")
def authorize(query,origin):
    pairs=urllib.parse.parse_qsl(query,keep_blank_values=True,strict_parsing=True,max_num_fields=12)
    q=strict_object(pairs)
    expected={"client_id","response_type","redirect_uri","code_challenge","code_challenge_method","state","resource"}
    if set(q)!=expected or q["redirect_uri"]!=origin+CALLBACK_PATH or q["resource"]!=origin+"/mobile/mcp" or q["response_type"]!="code" or q["code_challenge_method"]!="S256":
        raise ValueError("incorrect authorization request")
    if not TOKENISH.fullmatch(q["state"]) or not TOKENISH.fullmatch(q["code_challenge"]) or not 1<=len(q["client_id"])<=256:
        raise ValueError("invalid state or challenge")
    return q
def safe_location(value,origin,state):
    if not value:raise ValueError("missing callback")
    p=urllib.parse.urlsplit(value)
    if (p.scheme,p.netloc,p.path,p.fragment)!=("https",urllib.parse.urlsplit(origin).netloc,CALLBACK_PATH,""):
        raise ValueError("unexpected upstream redirect")
    args=strict_object(urllib.parse.parse_qsl(p.query,keep_blank_values=True,strict_parsing=True,max_num_fields=6))
    if args.get("state")!=state or args.get("iss")!=origin+"/mobile" or not (args.get("code") or args.get("error")):
        raise ValueError("incorrect authorization outcome")
    return value
class Guard(http.server.BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def setup(self):super().setup();self.connection.settimeout(12)
    def reject(self,status):
        body=b'{"error":"invalid_request"}'
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    def do_POST(self):self.handle_request("POST")
    def do_GET(self):self.handle_request("GET")
    def handle_request(self,method):
        origin=self.server.origin
        try:
            if len(self.path)>4096:raise ValueError("oversized path")
            path=urllib.parse.urlsplit(self.path)
            if path.scheme or path.netloc or path.fragment:raise ValueError("invalid request target")
            body=b"";headers={"Host":urllib.parse.urlsplit(origin).netloc,"X-Forwarded-Proto":"https"}
            if method=="POST" and path.path=="/mobile/register" and not path.query:
                if self.headers.get("Content-Type","").split(";")[0].strip()!="application/json" or self.headers.get("Transfer-Encoding"):
                    raise ValueError("incorrect content type")
                if len(self.headers.get_all("Content-Length",[]))!=1:raise ValueError("invalid length")
                size=int(self.headers["Content-Length"])
                if not 1<=size<=LIMIT:raise ValueError("oversized body")
                body=self.rfile.read(size);register(body,origin);headers["Content-Type"]="application/json"
            elif method=="GET" and path.path=="/mobile/authorize":
                if self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding"):raise ValueError("unexpected body")
                params=authorize(path.query,origin)
                owner=self.headers.get("X-Mobile-Authenticated-User","")
                if not owner or len(owner)>128: return self.reject(401)
                headers["X-Mobile-Authenticated-User"]=owner
            else:return self.reject(404)
        except (ValueError,TypeError,UnicodeError):return self.reject(400)
        # Private localhost AS; no untrusted bearer/identity headers forwarded.
        conn=http.client.HTTPConnection("127.0.0.1",8101,timeout=12)
        try:
            conn.request(method,self.path,body=body,headers=headers)
            resp=conn.getresponse();data=resp.read(LIMIT+1)
            if len(data)>LIMIT:raise ValueError("oversized reply")
            location=None
            if 300<=resp.status<400:
                if method!="GET":raise ValueError("unexpected registration redirect")
                location=safe_location(resp.getheader("Location"),origin,params["state"])
            self.send_response(resp.status)
            self.send_header("Content-Type",resp.getheader("Content-Type","application/json"))
            self.send_header("Cache-Control","no-store");self.send_header("Referrer-Policy","no-referrer")
            if location:self.send_header("Location",location)
            self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
        except (ValueError,OSError,http.client.HTTPException):self.reject(502)
        finally:conn.close()
def main():
    origin=os.environ["MOBILE_PUBLIC_ORIGIN"]
    if urllib.parse.urlsplit(origin).scheme!="https" or urllib.parse.urlsplit(origin).path or urllib.parse.urlsplit(origin).query or urllib.parse.urlsplit(origin).fragment or urllib.parse.urlsplit(origin).username:
        raise SystemExit("invalid origin")
    server=http.server.ThreadingHTTPServer(("127.0.0.1",8102),Guard);server.origin=origin;server.serve_forever()
if __name__=="__main__":main()
