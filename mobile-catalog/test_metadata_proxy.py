"""Offline metadata proxy subprocess test, synthetic original books only."""
from pathlib import Path
import subprocess,sys,json
proxy=Path(__file__).with_name("metadata_proxy.py").read_text()
fake="import sys,json\nfor l in sys.stdin:\n q=json.loads(l);i=q.get(\"id\")\n if i is None: continue\n m=q[\"method\"]\n if m==\"initialize\": v={\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"resources\":{}}}\n elif m==\"tools/list\": v={\"tools\":[{\"name\":\"search_books\"},{\"name\":\"get_book\"},{\"name\":\"download_book\"},{\"name\":\"delete_download_history\"}]}\n elif m==\"tools/call\":\n  n=q[\"params\"][\"name\"]\n  if n==\"search_books\": v={\"structuredContent\":{\"books\":[{\"name\":\"原创青灯\",\"id\":\"5:aa\",\"downloadUrl\":\"https://invalid.example/hidden\"}]}}\n  elif n==\"get_book\": v={\"structuredContent\":{\"name\":\"原创青灯\",\"id\":\"5:aa\"}}\n  else: raise SystemExit(\"FORBIDDEN tool sent upstream\")\n else: raise SystemExit(\"FORBIDDEN method sent upstream\")\n print(json.dumps({\"jsonrpc\":\"2.0\",\"id\":i,\"result\":v}),flush=True)\n"
p=subprocess.Popen([sys.executable,"-c",proxy,sys.executable,"-c",fake],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
def req(i,m,params={}):
 q={"jsonrpc":"2.0","method":m,"params":params}
 if i is not None:q["id"]=i
 p.stdin.write(json.dumps(q)+"\n");p.stdin.flush()
 if i is not None:
  r=json.loads(p.stdout.readline());assert r["id"]==i;return r
assert req(1,"tools/list")["error"]["code"]==-32002
assert req(2,"initialize",{"protocolVersion":"2025-03-26"})["result"]["capabilities"]=={"tools":{}}
req(None,"notifications/initialized")
assert [x["name"] for x in req(3,"tools/list")["result"]["tools"]]==["search_books","get_book"]
row=req(4,"tools/call",{"name":"search_books","arguments":{"query":"青灯","count":2}})["result"]["structuredContent"]["books"][0];assert row["id"]=="5:aa" and "downloadUrl" not in row
assert req(5,"tools/call",{"name":"get_book","arguments":{"id":"5:aa"}})["result"]["structuredContent"]["name"]=="原创青灯"
assert req(6,"tools/call",{"name":"download_book","arguments":{"id":"5:aa"}})["error"]["code"]==-32602
assert req(7,"tools/call",{"name":"search_books","arguments":{"query":"青灯","count":200}})["error"]["code"]==-32602
assert req(8,"tools/call",{"name":"get_book","arguments":{"id":"5:aa","dir":"x"}})["error"]["code"]==-32602
assert req(9,"resources/read",{"uri":"file:///etc/passwd"})["error"]["code"]==-32601
p.stdin.close();assert p.wait(timeout=5)==0
print("PASS: restricted stdio real process: initialization, list, original fixture search and metadata, rejected downloads/excess limits/extra arguments/resources; no forbidden requests reached upstream.")