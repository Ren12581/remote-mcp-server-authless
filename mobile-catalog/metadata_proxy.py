#!/usr/bin/env python3
"""Restricted metadata-only stdio adapter for the independent Yuejing gateway.
No session credentials, file access, download, mutation or arbitrary MCP method is exposed.
"""
import json
import re
import subprocess
import sys
import threading

TOOLS = frozenset(("search_books", "get_book"))
MAX = 2 * 1024 * 1024
ID = re.compile(r"^[1-9][0-9]{0,19}:[0-9a-fA-F]{1,64}$")
FIELDS = {
    "search_books": frozenset(("query", "count", "page", "exact", "extensions", "languages", "from_year", "to_year", "order")),
    "get_book": frozenset(("id",)),
}
def validate(name, args):
    if name not in TOOLS or not isinstance(args, dict) or set(args) - FIELDS[name]:
        raise ValueError("unsupported metadata tool or arguments")
    if name == "get_book":
        if not isinstance(args.get("id"), str) or not ID.fullmatch(args["id"]):
            raise ValueError("invalid book reference")
    else:
        if not isinstance(args.get("query"), str) or not 0 < len(args["query"].strip()) <= 256:
            raise ValueError("invalid query")
        if type(args.get("count", 10)) is not int or not 1 <= args.get("count", 10) <= 25:
            raise ValueError("invalid result count")
        if type(args.get("page", 1)) is not int or not 1 <= args.get("page", 1) <= 100:
            raise ValueError("invalid page")
        for k in ("extensions", "languages"):
            if k in args and (not isinstance(args[k], list) or len(args[k]) > 8 or any(not isinstance(v, str) or len(v) > 32 for v in args[k])):
                raise ValueError("invalid filters")
        if "exact" in args and type(args["exact"]) is not bool:
            raise ValueError("invalid exact")
        for k in ("from_year", "to_year"):
            if k in args and (type(args[k]) is not int or not 1000 <= args[k] <= 9999):
                raise ValueError("invalid year")
        if "order" in args and args["order"] not in ("", "popular", "bestmatch", "date", "titleA", "title", "year", "filesize", "filesizeA"):
            raise ValueError("invalid order")

def error(i, code=-32602, message="Invalid request"):
    return {"jsonrpc":"2.0","id":i,"error":{"code":code,"message":message}}

def read_message(stream):
    line = stream.readline(MAX + 1)
    if not line: return None
    if len(line) > MAX or not line.endswith(b"\n"):
        raise ValueError("invalid or oversized message")
    msg = json.loads(line)
    if not isinstance(msg, dict):
        raise ValueError("expected object")
    return msg

def write_message(stream, msg):
    line = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(line) >= MAX: raise ValueError("oversized result")
    stream.write(line+b"\n");stream.flush()

class RestrictedProxy:
    def __init__(self, upstream):
        self.upstream=upstream
        self.initialized=False
        self.sequence=0
    def request(self, method, params=None, notify=False):
        self.sequence+=1
        request={"jsonrpc":"2.0","method":method}
        if not notify:request["id"]=self.sequence
        if params is not None:request["params"]=params
        # Timeout terminates the worker, rather than leaving stale responses for the next call.
        stop=threading.Timer(20,self.upstream.kill);stop.daemon=True;stop.start()
        try:
            write_message(self.upstream.stdin,request)
            if notify:return None
            while True:
                response=read_message(self.upstream.stdout)
                if response is None:raise ValueError("upstream unavailable")
                if response.get("id")==self.sequence and ("result" in response or "error" in response):
                    return response
        finally:stop.cancel()
    def handle(self,msg):
        i=msg.get("id")
        method=msg.get("method")
        params=msg.get("params",{})
        if msg.get("jsonrpc")!="2.0" or not isinstance(params,dict):
            return error(i)
        if method=="initialize" and not self.initialized:
            result=self.request(method,{"protocolVersion":params.get("protocolVersion","2025-03-26"),"capabilities":{},"clientInfo":{"name":"Yuejing restricted catalog","version":"1.0"}})
            if "error" in result:return error(i,-32603,"Metadata upstream unavailable")
            negotiated=result["result"]["protocolVersion"]
            self.initialized=True
            return {"jsonrpc":"2.0","id":i,"result":{"protocolVersion":negotiated,"capabilities":{"tools":{}},"serverInfo":{"name":"Yuejing restricted metadata","version":"1.0"}}}
        if method=="notifications/initialized" and self.initialized and i is None:
            self.request(method,notify=True);return None
        if not self.initialized:return error(i,-32002,"Initialize first") if i is not None else None
        if i is None:return None
        if method=="ping":return {"jsonrpc":"2.0","id":i,"result":{}}
        if method=="tools/list":
            result=self.request(method,params)
            if "error" in result:return error(i,-32603,"Metadata upstream unavailable")
            source=result["result"]
            # Expose only schemas of the designated metadata methods, and no hidden resources.
            tools=[t for t in source.get("tools",[]) if isinstance(t,dict) and t.get("name") in TOOLS]
            value={"tools":tools}
            if "nextCursor" in source:value["nextCursor"]=source["nextCursor"]
            return {"jsonrpc":"2.0","id":i,"result":value}
        if method=="tools/call":
            name=params.get("name")
            args=params.get("arguments",{})
            try:validate(name,args)
            except (ValueError,TypeError):return error(i,-32602,"Unsupported metadata request")
            result=self.request(method,{"name":name,"arguments":args})
            if "error" in result:return error(i,-32603,"Metadata upstream unavailable")
            return {"jsonrpc":"2.0","id":i,"result":result["result"]}
        return error(i,-32601,"Method unavailable")

def serve(argv):
    upstream=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=-1)
    proxy=RestrictedProxy(upstream)
    try:
        while True:
            msg=read_message(sys.stdin.buffer)
            if msg is None:break
            try:r=proxy.handle(msg)
            except (ValueError,KeyError,TimeoutError,OSError):r=error(msg.get("id"),-32603,"Metadata upstream unavailable")
            if r is not None:write_message(sys.stdout.buffer,r)
    finally:
        upstream.terminate()
        try:upstream.wait(timeout=2)
        except subprocess.TimeoutExpired:upstream.kill();upstream.wait()

if __name__=="__main__":
    if len(sys.argv)<2:raise SystemExit("upstream command required")
    serve(sys.argv[1:])
