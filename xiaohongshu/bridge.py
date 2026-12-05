"""Relay stdio MCP to a loopback-only Streamable HTTP server; enforce a read allowlist."""
import json, sys, urllib.request, urllib.error, os
ALLOW={"check_login_status","get_login_qrcode","search_feeds","list_feeds","get_feed_detail"}
session=None
version=None
url="http://127.0.0.1:18060/mcp"
def exchange(msg):
    global session,version
    headers={"Content-Type":"application/json","Accept":"application/json, text/event-stream"}
    if session: headers["Mcp-Session-Id"]=session
    if version: headers["MCP-Protocol-Version"]=version
    req=urllib.request.Request(url,data=json.dumps(msg).encode(),headers=headers,method="POST")
    with urllib.request.urlopen(req,timeout=150) as res:
        session=res.headers.get("Mcp-Session-Id",session)
        if "id" not in msg: return None
        if "text/event-stream" in res.headers.get("Content-Type",""):
            for line in res:
                if line.startswith(b"data:"):
                    value=json.loads(line[5:])
                    if value.get("id")==msg["id"]: break
            else: raise RuntimeError("Missing response")
        else: value=json.load(res)
    if msg["method"]=="initialize": version=value.get("result",{}).get("protocolVersion")
    if msg["method"]=="tools/list" and "result" in value:
        value["result"]["tools"]=[t for t in value["result"]["tools"] if t["name"] in ALLOW]
    return value
def handle(msg):
    method=msg.get("method")
    if method=="tools/call":
        p=msg.get("params",{})
        if p.get("name") not in ALLOW:
            return {"jsonrpc":"2.0","id":msg.get("id"),"error":{"code":-32602,"message":"Tool not permitted"}}
        if p["name"]=="get_feed_detail":
            a=p.setdefault("arguments",{})
            if a.get("load_all_comments"): a["limit"]=max(1,min(int(a.get("limit",20)),30))
            if a.get("click_more_replies"): a["reply_limit"]=max(1,min(int(a.get("reply_limit",10)),20))
    elif method not in {"initialize","notifications/initialized","tools/list","ping"}:
        if "id" not in msg: return None
        return {"jsonrpc":"2.0","id":msg["id"],"error":{"code":-32601,"message":"Unsupported method"}}
    return exchange(msg)
for line in sys.stdin:
    try:
        msg=json.loads(line)
        response=handle(msg)
    except Exception as e:
        if "id" not in msg: continue
        response={"jsonrpc":"2.0","id":msg["id"],"error":{"code":-32000,"message":"Upstream MCP failed: "+type(e).__name__}}
    if response is not None:
        print(json.dumps(response,ensure_ascii=False),flush=True)
