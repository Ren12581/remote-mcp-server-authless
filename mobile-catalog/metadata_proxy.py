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

def metadata_result(name,result):
    if result.get("isError"):return {"isError":True,"content":[{"type":"text","text":"Metadata lookup failed"}]}
    data=result.get("structuredContent")
    if not isinstance(data,dict):
        content=result.get("content")
        if not isinstance(content,list) or len(content)!=1 or not isinstance(content[0],dict) or content[0].get("type")!="text":
            raise ValueError("unsupported metadata response")
        data=json.loads(content[0].get("text",""))
    def book(row,detail=False):
        if not isinstance(row,dict) or not isinstance(row.get("id"),str) or not ID.fullmatch(row["id"]):return None
        fields={"id":85,"name":300,"extension":20,"language":50,"publisher":180,"year":20,"edition":60,"size":50,"isbn":40,"isbn_10":40,"isbn_13":40,"pages":20,"rating":20}
        if detail:fields.update({"description":2000,"categories":300})
        selected={k:str(row[k])[:n] for k,n in fields.items() if isinstance(row.get(k),(str,int,float)) and not isinstance(row.get(k),bool)}
        if isinstance(row.get("authors"),list):selected["authors"]=[v[:100] for v in row["authors"][:20] if isinstance(v,str)]
        if not selected.get("name"):return None
        return selected
    if name=="search_books":
        rows=data.get("books")
        if not isinstance(rows,list):raise ValueError("invalid search metadata")
        out={"books":[r for r in (book(row) for row in rows[:25]) if r is not None]}
        for k in ("page","total_pages"):
            if type(data.get(k)) is int:out[k]=max(1,min(data[k],100))
    else:
        out=book(data,True)
        if out is None:raise ValueError("invalid book metadata")
    return {"structuredContent":out,"content":[{"type":"text","text":json.dumps(out,ensure_ascii=False)}]}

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
            return {"jsonrpc":"2.0","id":i,"result":metadata_result(name,result["result"])}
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
