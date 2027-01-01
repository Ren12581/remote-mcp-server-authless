"""Actual PostgreSQL integration. Only an explicitly provided private local
Unix-socket fixture is accepted. No real account, remote upstream or credential.
Run under the fixed mcp-stdio package and dedicated local test cluster.
"""
from __future__ import annotations
import hashlib
import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import sys
import threading
import subprocess
import unittest
import urllib.parse
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor
import psycopg
from mcp_stdio import server
from durable_store import (PostgresStore, StateCodec, StateUnavailable, blank_state, TABLE, production_connection)
from durable_oauth import DurableOAuthProvider, DurableHandler

ORIGIN="https://original-fixture.example"
ISSUER=ORIGIN+"/mobile"
RESOURCE=ISSUER+"/mcp"
CALLBACK=ISSUER+"/callback"
SOCKET=os.environ.get("MOBILE_OAUTH_TEST_SOCKET","")
PORT=int(os.environ.get("MOBILE_OAUTH_TEST_PORT","0"))
HOST=SOCKET or os.environ.get("MOBILE_OAUTH_TEST_HOST","")
if not PORT or not (HOST=="127.0.0.1" or (HOST.startswith("/tmp/") and Path(HOST).is_dir())):
    raise SystemExit("Tests require an explicit local-only isolated Postgres fixture.")

def admin():
    return psycopg.connect(host=HOST,port=PORT,user="fixture_admin",dbname="postgres",connect_timeout=3)
def runtime():
    return psycopg.connect(host=HOST,port=PORT,user="yuejing_mobile_oauth_runtime",dbname="postgres",connect_timeout=3)
def owner():
    return psycopg.connect(host=HOST,port=PORT,user="yuejing_mobile_oauth_owner",dbname="postgres",connect_timeout=3)

class Clock:
    def __init__(self):self.value=1_800_000_000.0
    def __call__(self):return self.value
    def advance(self,n):self.value+=n

class LivePostgresOAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The test supervisor is admin only for fault injection. Runtime and
        # migration owner are independent SQL logins in this local-only cluster.
        with admin() as c:
            for role in ("yuejing_mobile_oauth_runtime","yuejing_mobile_oauth_owner"):
                if not c.execute("SELECT 1 FROM pg_roles WHERE rolname=%s",(role,)).fetchone():
                    c.execute("CREATE ROLE "+role+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOREPLICATION")
            c.execute("ALTER ROLE yuejing_mobile_oauth_runtime NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOREPLICATION")
            c.execute("ALTER DATABASE postgres OWNER TO yuejing_mobile_oauth_owner")
            c.execute("REVOKE CREATE,TEMPORARY ON DATABASE postgres FROM PUBLIC")
            c.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
            existing=c.execute("SELECT to_regclass(%s)",(TABLE,)).fetchone()[0]
            if existing:
                # Migration from the earlier fixture only; no other database is touched.
                c.execute("ALTER SCHEMA yuejing_mobile_oauth OWNER TO yuejing_mobile_oauth_owner")
                c.execute(f"ALTER TABLE {TABLE} OWNER TO yuejing_mobile_oauth_owner")
                c.execute(f"REVOKE INSERT,DELETE,TRUNCATE ON {TABLE} FROM yuejing_mobile_oauth_runtime")
                c.execute(f"GRANT SELECT ON {TABLE} TO yuejing_mobile_oauth_runtime")
                c.execute(f"GRANT UPDATE (revision,payload) ON {TABLE} TO yuejing_mobile_oauth_runtime")
            c.execute("CREATE TABLE IF NOT EXISTS public.unrelated_original_fixture(id integer)")
            c.execute("REVOKE ALL ON public.unrelated_original_fixture FROM PUBLIC")
            c.commit()
        if not existing:
            with owner() as c:
                c.execute(Path(__file__).with_name("schema.sql").read_text());c.commit()
    def setUp(self):
        # Test-only admin resets the isolated fixture between cases.
        with admin() as c:
            c.execute(f"TRUNCATE {TABLE}")
            c.commit()
        self.clock=Clock()
        self.key=secrets.token_bytes(32)
        self.store=PostgresStore(runtime,StateCodec(self.key,ISSUER))
        self.owner_store=PostgresStore(owner,StateCodec(self.key,ISSUER),runtime_role=False)
        self.assertTrue(self.owner_store.initialize())
        self.assertFalse(self.owner_store.initialize())  # idempotent bootstrap, no reset
        self.store.verify_ready()
    def provider(self,*,revocation=False):
        p=DurableOAuthProvider(self.store,issuer=ISSUER,callback=CALLBACK,now=self.clock,enable_revocation=revocation)
        p.persist_now()
        return p
    def grant(self,p,reopen=None,issuer=ISSUER):
        callback=issuer+"/callback";resource=issuer+"/mcp"
        s,registration=p.register(json.dumps({"client_name":"original fixture","redirect_uris":[callback],
            "grant_types":["authorization_code","refresh_token"],"response_types":["code"],
            "token_endpoint_auth_method":"none"}).encode())
        self.assertEqual(s,201);cid=registration["client_id"]
        if reopen:p=reopen()
        verifier=secrets.token_urlsafe(48)
        challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        outcome=p.authorize({"client_id":cid,"redirect_uri":callback,"response_type":"code",
            "code_challenge":challenge,"code_challenge_method":"S256","state":secrets.token_urlsafe(24),"resource":resource},
            "original-fixture-owner",issuer)
        self.assertEqual(outcome["kind"],"redirect")
        code=urllib.parse.parse_qs(urllib.parse.urlsplit(outcome["location"]).query)["code"][0]
        if reopen:p=reopen()
        s,issued=p.token({"grant_type":"authorization_code","client_id":cid,"redirect_uri":callback,
            "code":code,"code_verifier":verifier,"resource":resource})
        self.assertEqual(s,200)
        self.assertIn("access_token",issued);self.assertIn("refresh_token",issued)
        return cid,issued
    def refresh(self,p,cid,token):
        return p.token({"grant_type":"refresh_token","client_id":cid,"refresh_token":token,"resource":RESOURCE})
    def test_restart_rotation_and_reuse_revokes_durable_family(self):
        first=self.provider();cid,initial=self.grant(first,reopen=self.provider)
        # A fresh provider has no in-process OAuth state. It must read the database.
        second=self.provider()
        self.assertTrue(second.validate_access_token(initial["access_token"],RESOURCE))
        self.assertFalse(second.validate_access_token(initial["access_token"],ORIGIN+"/mcp"))
        # Restart the actual dedicated PostgreSQL process if the fixture
        # supervisor was supplied (never touches any real database). Restart
        # the gateway itself in a fresh Python process, with synthetic
        # credentials via stdin only, so no interpreter cache can pass this.
        cluster=os.environ.get("MOBILE_OAUTH_TEST_CLUSTER","")
        pgctl=os.environ.get("MOBILE_OAUTH_TEST_PG_CTL","")
        if cluster or pgctl:
            self.assertTrue(cluster.startswith("/tmp/dot-zlib-oauth-pg-fixture/"))
            self.assertTrue(pgctl.startswith("/tmp/dot-zlib-oauth-pg-fixture/"))
            subprocess.run([pgctl,"-D",cluster,"-l",str(Path(cluster).parent/"postgres-fixture.log"),"-w","-m","fast","restart"],check=True,stdout=subprocess.DEVNULL)
        child_code="""
import base64,json,os,sys,psycopg
from durable_store import PostgresStore,StateCodec
from durable_oauth import DurableOAuthProvider
v=json.load(sys.stdin)
db=PostgresStore(lambda:psycopg.connect(host=v["host"],port=v["port"],user="yuejing_mobile_oauth_runtime",dbname="postgres",connect_timeout=3),
    StateCodec(base64.b64decode(v["key"]),v["issuer"]))
p=DurableOAuthProvider(db,issuer=v["issuer"],callback=v["issuer"]+"/callback",now=lambda:v["now"])
p.persist_now()
print(json.dumps(p.token({"grant_type":"refresh_token","client_id":v["client"],"refresh_token":v["refresh"],"resource":v["issuer"]+"/mcp"})))
"""
        completed=subprocess.run([sys.executable,"-c",child_code],input=json.dumps({"host":HOST,"port":PORT,
            "issuer":ISSUER,"key":base64.b64encode(self.key).decode(),"now":self.clock(),
            "client":cid,"refresh":initial["refresh_token"]}),text=True,capture_output=True,timeout=30)
        self.assertEqual(completed.returncode,0,"fresh gateway process failed")
        status,rotated=json.loads(completed.stdout)
        self.assertEqual(status,200)
        latest=rotated["refresh_token"]
        active=rotated["access_token"]
        # Upstream pinned10s grace: a benign double submit is denied, but the
        # winner's new token family is not revoked until out-of-window replay.
        self.assertEqual(self.refresh(first,cid,initial["refresh_token"])[0],400)
        self.assertTrue(first.validate_access_token(active,RESOURCE))
        self.clock.advance(server._REUSE_GRACE_SECS+1)
        status,error=self.refresh(self.provider(),cid,initial["refresh_token"])
        self.assertEqual(status,400);self.assertIn("revoked",error["error_description"])
        restarted=self.provider()
        self.assertFalse(restarted.validate_access_token(active,RESOURCE))
        self.assertFalse(restarted.validate_access_token(initial["access_token"],RESOURCE))
        self.assertEqual(self.refresh(restarted,cid,latest)[0],400)
        with admin() as c:
            rev,payload=c.execute(f"SELECT revision,payload FROM {TABLE}").fetchone()
            self.assertGreater(rev,0);self.assertNotIn(initial["refresh_token"].encode(),bytes(payload))
            self.assertNotIn(cid.encode(),bytes(payload))
    def test_two_overlapping_server_instances_cannot_rotate_twice(self):
        p1=self.provider();p2=self.provider();cid,old=self.grant(p1)
        barrier=threading.Barrier(2)
        def rotate(prov):barrier.wait(timeout=3);return self.refresh(prov,cid,old["refresh_token"])
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(rotate,(p1,p2)))
        self.assertEqual(sorted(r[0] for r in results),[200,400])
        new=next(r[1] for r in results if r[0]==200)
        self.assertTrue(self.provider().validate_access_token(new["access_token"],RESOURCE))
        self.clock.advance(server._REUSE_GRACE_SECS+1)
        self.assertEqual(self.refresh(p2,cid,old["refresh_token"])[0],400)
        self.assertFalse(p1.validate_access_token(new["access_token"],RESOURCE))
        self.assertEqual(self.refresh(self.provider(),cid,new["refresh_token"])[0],400)
    def test_explicit_client_revocation_and_isolation(self):
        p=self.provider();cid,first=self.grant(p);other,second=self.grant(p)
        self.assertEqual(p.revoke({"client_id":other,"token":first["refresh_token"]})[0],200)
        self.assertTrue(self.provider().validate_access_token(first["access_token"],RESOURCE))
        self.assertEqual(p.revoke({"client_id":cid,"token":first["refresh_token"]})[0],200)
        fresh=self.provider()
        self.assertFalse(fresh.validate_access_token(first["access_token"],RESOURCE))
        self.assertEqual(self.refresh(fresh,cid,first["refresh_token"])[0],400)
        self.assertTrue(fresh.validate_access_token(second["access_token"],RESOURCE))
        # Runtime role may not delete, drop, or read unrelated owner-only rows.
        with self.assertRaises(psycopg.Error):
            with runtime() as c:c.execute(f"DELETE FROM {TABLE}")
        with self.assertRaises(psycopg.Error):
            with runtime() as c:c.execute("SELECT * FROM public.unrelated_original_fixture")
    def test_db_write_failure_returns_no_tokens_and_rolls_back(self):
        p=self.provider();cid,initial=self.grant(p)
        with admin() as c:
            c.execute("CREATE OR REPLACE FUNCTION yuejing_mobile_oauth.fixture_reject_write() RETURNS trigger LANGUAGE plpgsql AS $fixture$ BEGIN RAISE EXCEPTION 'synthetic write failure'; END; $fixture$")
            c.execute(f"CREATE TRIGGER fixture_reject_write BEFORE UPDATE ON {TABLE} FOR EACH ROW EXECUTE FUNCTION yuejing_mobile_oauth.fixture_reject_write()")
            c.commit()
        try:
            with self.assertRaises(StateUnavailable):
                self.refresh(p,cid,initial["refresh_token"])
            self.assertFalse(p._access) # no local fallback after failed write
        finally:
            with admin() as c:
                c.execute(f"DROP TRIGGER fixture_reject_write ON {TABLE}")
                c.execute("DROP FUNCTION yuejing_mobile_oauth.fixture_reject_write()")
                c.commit()
        self.assertTrue(self.provider().validate_access_token(initial["access_token"],RESOURCE))
        self.assertEqual(self.refresh(self.provider(),cid,initial["refresh_token"])[0],200)
    def test_missing_and_foreign_ciphertext_fail_closed_no_overwrite(self):
        p=self.provider();cid,initial=self.grant(p)
        wrong=PostgresStore(runtime,StateCodec(secrets.token_bytes(32),ISSUER))
        with self.assertRaises(StateUnavailable):wrong.verify_ready()
        self.assertTrue(self.provider().validate_access_token(initial["access_token"],RESOURCE))
        with admin() as c:
            c.execute(f"TRUNCATE {TABLE}");c.commit()
        with self.assertRaises(StateUnavailable):self.store.verify_ready()
        with admin() as c:self.assertEqual(c.execute(f"SELECT count(*) FROM {TABLE}").fetchone()[0],0)
    def test_unrelated_legacy_issuer_file_is_untouched(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="orig-oauth-fixture-") as d:
            path=Path(d)/"root.json"
            legacy_issuer=ORIGIN+"/legacy"
            legacy=server._OAuthProvider(public_url=legacy_issuer,trusted_user_header="X-Forwarded-User",
                dev_user=None,allowed_redirect_uris=frozenset({legacy_issuer+"/callback"}),now=self.clock,store_path=path)
            old_cid,old=self.grant(legacy,issuer=legacy_issuer)
            prior=path.read_bytes()
            mobile=self.provider();cid,issued=self.grant(mobile)
            self.assertEqual(mobile.revoke({"client_id":cid,"token":issued["refresh_token"]})[0],200)
            self.assertFalse(self.provider().validate_access_token(issued["access_token"],RESOURCE))
            self.assertEqual(path.read_bytes(),prior)
            self.assertTrue(legacy.validate_access_token(old["access_token"],legacy_issuer+"/mcp"))

    def test_optional_http_revocation_matches_advertised_endpoint(self):
        p=self.provider(revocation=True);cid,issued=self.grant(p)
        self.assertNotIn("revocation_endpoint",self.provider().metadata(ISSUER))
        self.assertEqual(p.metadata(ISSUER)["revocation_endpoint"],ISSUER+"/revoke")
        original_handler=server._Handler;server._Handler=DurableHandler
        httpd,registry=server.build_server([sys.executable,"-c","import sys; sys.stdin.read()"],
            host="127.0.0.1",port=0,mcp_path="/mcp",oauth=p,max_sessions=1)
        worker=threading.Thread(target=httpd.serve_forever,daemon=True);worker.start()
        local="http://127.0.0.1:"+str(httpd.server_address[1])
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            request=urllib.request.Request(local+"/mobile/revoke",data=urllib.parse.urlencode(
                {"token":issued["refresh_token"],"client_id":cid}).encode(),
                headers={"Content-Type":"application/x-www-form-urlencoded"})
            with opener.open(request,timeout=15) as response:
                self.assertEqual(response.status,200)
                self.assertEqual(response.headers.get("Cache-Control"),"no-store")
            self.assertFalse(self.provider().validate_access_token(issued["access_token"],RESOURCE))
            self.assertEqual(self.refresh(self.provider(),cid,issued["refresh_token"])[0],400)
        finally:
            httpd.shutdown();httpd.server_close();worker.join(3)
            registry.shutdown_all();httpd.modern_pool.shutdown_all();server._Handler=original_handler

    def test_runtime_role_gate_owner_bootstrap_and_elevation(self):
        self.store.verify_ready()
        with self.assertRaises(StateUnavailable):self.store.initialize()
        with self.assertRaises(StateUnavailable):
            self.owner_store.transact(lambda _:(None,None),write=False)
        with self.assertRaises(StateUnavailable):
            PostgresStore(admin,StateCodec(self.key,ISSUER)).verify_ready()
        with self.assertRaises(psycopg.Error):
            with runtime() as c:c.execute(f"INSERT INTO {TABLE}(singleton,revision,payload) VALUES(TRUE,0,%s)",(b"not ciphertext",))
        with self.assertRaises(psycopg.Error):
            with runtime() as c:c.execute("CREATE SCHEMA unrelated_schema")
        with self.assertRaises(psycopg.Error):
            with runtime() as c:c.execute("CREATE TEMP TABLE fixture_temp(id integer)")
        with self.assertRaises(psycopg.Error):
            with runtime() as c:c.execute(f"DROP TABLE {TABLE}")
        cases=[
            (f"GRANT INSERT ON {TABLE} TO yuejing_mobile_oauth_runtime",f"REVOKE INSERT ON {TABLE} FROM yuejing_mobile_oauth_runtime"),
            ("GRANT CREATE ON DATABASE postgres TO yuejing_mobile_oauth_runtime","REVOKE CREATE ON DATABASE postgres FROM yuejing_mobile_oauth_runtime"),
            ("GRANT TEMPORARY ON DATABASE postgres TO yuejing_mobile_oauth_runtime","REVOKE TEMPORARY ON DATABASE postgres FROM yuejing_mobile_oauth_runtime"),
            ("GRANT pg_read_all_data TO yuejing_mobile_oauth_runtime","REVOKE pg_read_all_data FROM yuejing_mobile_oauth_runtime"),
            ("ALTER ROLE yuejing_mobile_oauth_runtime CREATEROLE","ALTER ROLE yuejing_mobile_oauth_runtime NOCREATEROLE"),
            ("GRANT SELECT ON public.unrelated_original_fixture TO yuejing_mobile_oauth_runtime","REVOKE SELECT ON public.unrelated_original_fixture FROM yuejing_mobile_oauth_runtime"),
        ]
        for grant,revoke in cases:
            with self.subTest(grant=grant):
                with admin() as c:c.execute(grant);c.commit()
                try:
                    with self.assertRaises(StateUnavailable):self.store.verify_ready()
                finally:
                    with admin() as c:c.execute(revoke);c.commit()
                self.store.verify_ready()
        # A DSN claiming an owner can never construct a production runtime.
        with self.assertRaises(StateUnavailable):
            production_connection("postgresql://owner:synthetic@fixture.example/postgres")

    def test_strict_mobile_token_and_revoke_http_forms_no_state_mutation(self):
        p=self.provider(revocation=True);cid,issued=self.grant(p)
        original_handler=server._Handler;server._Handler=DurableHandler
        httpd,registry=server.build_server([sys.executable,"-c","import sys; sys.stdin.read()"],
            host="127.0.0.1",port=0,mcp_path="/mcp",oauth=p,max_sessions=1)
        worker=threading.Thread(target=httpd.serve_forever,daemon=True);worker.start()
        port=httpd.server_address[1]
        def send(path,raw,types=("application/x-www-form-urlencoded",)):
            c=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
            try:
                c.putrequest("POST",path)
                c.putheader("Content-Length",str(len(raw)))
                for mime in types:c.putheader("Content-Type",mime)
                c.endheaders(raw)
                response=c.getresponse()
                return response.status,json.loads(response.read())
            finally:c.close()
        refresh=urllib.parse.urlencode({"grant_type":"refresh_token","client_id":cid,
            "refresh_token":issued["refresh_token"],"resource":RESOURCE}).encode()
        try:
            rejected=[
                (refresh,("text/plain",)),(refresh,()),
                (refresh,("application/x-www-form-urlencoded","application/x-www-form-urlencoded")),
                (refresh+b"&client_id=conflict",("application/x-www-form-urlencoded",)),
                (refresh+b"&client%5Fid=conflict",("application/x-www-form-urlencoded",)),
                (refresh+b"&junk=%ZZ",("application/x-www-form-urlencoded",)),
                (refresh+b"&client_secret=unexpected",("application/x-www-form-urlencoded",)),
                (refresh.replace(issued["refresh_token"].encode(),b"x"*257),("application/x-www-form-urlencoded",)),
                (refresh+b"x"*8192,("application/x-www-form-urlencoded",)),
            ]
            for raw,types in rejected:
                status,error=send("/mobile/token",raw,types)
                self.assertEqual(status,400)
                self.assertEqual(error,{"error":"invalid_request"})
            self.assertTrue(self.provider().validate_access_token(issued["access_token"],RESOURCE))
            status,rotated=send("/mobile/token",refresh,("application/x-www-form-urlencoded; charset=UTF-8",))
            self.assertEqual(status,200)
            revoke=urllib.parse.urlencode({"token":rotated["refresh_token"],"client_id":cid}).encode()
            for raw,types in ((revoke+b"&token=conflict",("application/x-www-form-urlencoded",)),(revoke,("text/plain",)),
                              (revoke+b"&token%5Ftype%5Fhint=bad",("application/x-www-form-urlencoded",))):
                status,error=send("/mobile/revoke",raw,types)
                self.assertEqual(status,400);self.assertEqual(error,{"error":"invalid_request"})
            self.assertTrue(self.provider().validate_access_token(rotated["access_token"],RESOURCE))
            self.assertEqual(send("/mobile/revoke",revoke)[0],200)
            self.assertFalse(self.provider().validate_access_token(rotated["access_token"],RESOURCE))
        finally:
            httpd.shutdown();httpd.server_close();worker.join(3)
            registry.shutdown_all();httpd.modern_pool.shutdown_all();server._Handler=original_handler

    def test_http_db_outage_is503_not_invalid_token_or_grant(self):
        p=self.provider();cid,initial=self.grant(p)
        # No backend tool is invoked when database authorization fails.
        base_handler=server._Handler;server._Handler=DurableHandler
        httpd,registry=server.build_server([sys.executable,"-c","import sys; sys.stdin.read()"],
            host="127.0.0.1",port=0,mcp_path="/mcp",oauth=p,max_sessions=1)
        worker=threading.Thread(target=httpd.serve_forever,daemon=True);worker.start()
        local="http://127.0.0.1:"+str(httpd.server_address[1])
        def request(path,body=None,token=None):
            headers={}
            if token:headers["Authorization"]="Bearer "+token
            data=None
            if body is not None:
                data=urllib.parse.urlencode(body).encode()
                headers["Content-Type"]="application/x-www-form-urlencoded"
            req=urllib.request.Request(local+path,data=data,headers=headers)
            try:response=urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=15)
            except urllib.error.HTTPError as e:response=e
            with response:return response.status,response.headers,json.loads(response.read())
        with admin() as c:
            c.execute(f"REVOKE SELECT ON {TABLE} FROM yuejing_mobile_oauth_runtime");c.commit()
        try:
            status,headers,body=request("/mobile/mcp",token=initial["access_token"])
            self.assertEqual(status,503);self.assertEqual(body,{"error":"temporarily_unavailable"})
            self.assertIsNone(headers.get("WWW-Authenticate"))
            status,headers,body=request("/mobile/token",{"grant_type":"refresh_token","client_id":cid,
                "refresh_token":initial["refresh_token"],"resource":RESOURCE})
            self.assertEqual(status,503);self.assertEqual(body,{"error":"temporarily_unavailable"})
            self.assertEqual(headers.get("Cache-Control"),"no-store")
        finally:
            with admin() as c:
                c.execute(f"GRANT SELECT ON {TABLE} TO yuejing_mobile_oauth_runtime");c.commit()
            httpd.shutdown();httpd.server_close();worker.join(3)
            registry.shutdown_all();httpd.modern_pool.shutdown_all();server._Handler=base_handler
        self.assertTrue(self.provider().validate_access_token(initial["access_token"],RESOURCE))
        self.assertEqual(self.refresh(self.provider(),cid,initial["refresh_token"])[0],200)

if __name__=="__main__":
    unittest.main(verbosity=2)
