#!/usr/bin/env python3
import json,sys
for l in sys.stdin:
 q=json.loads(l); i=q.get("id")
 if i is None:continue
 m=q["method"]
 if m=="initialize": v={"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}
 elif m=="tools/list": v={"tools":[{"name":n,"description":"fixture","inputSchema":{"type":"object"}} for n in ("search_books","get_book","download_book")]}
 elif m=="tools/call":
  n=q["params"]["name"]
  row={"id":"5:aa","name":"Synthetic blue lamp","authors":["Original author"],"forbidden_url":"https://invalid.example"}
  v={"structuredContent":{"books":[row],"page":1,"total_pages":1} if n=="search_books" else row,"content":[{"type":"text","text":"fixture"}]}
 else: v={}
 print(json.dumps({"jsonrpc":"2.0","id":i,"result":v}),flush=True)
