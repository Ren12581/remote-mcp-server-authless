#!/usr/bin/env python3
"""Dedicated mobile OAuth server adapter, using pinned mcp-stdio 0.46.11.

Only this separate process uses the durable provider. The original root
issuer/CLI/provider and original JSON store are not patched or imported as
state. mcp-stdio's original OAuth/PKCE/refresh implementation is preserved.
"""
from __future__ import annotations
import copy
import importlib.metadata
import json
import os
import ctypes
import resource
import re
import sys
import threading
from typing import Any
from urllib.parse import parse_qsl
from mcp_stdio import server
from durable_store import (StateUnavailable,StateCodec,PostgresStore,blank_state,
    mobile_issuer,parse_key,production_connection)

PIN="0.46.11"
if importlib.metadata.version("mcp-stdio")!=PIN or server._STATE_VERSION!=1:
    raise SystemExit("mobile OAuth adapter requires pinned mcp-stdio 0.46.11")

class DurableOAuthProvider(server._OAuthProvider):
    def __init__(self,store:PostgresStore,*,issuer:str,callback:str,now=None,enable_revocation=False):
        if callback!=issuer+"/callback" or store.codec.issuer!=issuer:
            raise StateUnavailable("mobile OAuth issuer or callback mismatch")
        options={} if now is None else {"now":now}
        super().__init__(
            public_url=issuer,trusted_user_header="X-Mobile-Authenticated-User",
            dev_user=None,access_ttl=600,
            allowed_redirect_uris=frozenset({callback}),store_path=None,
            firestore_ref=None,**options)
        self._db=store
        self._op_lock=threading.Lock()
        self._operation=False
        self._dirty=False
        self.callback=callback
        self.resource=issuer+"/mcp"
        self.revocation_enabled=bool(enable_revocation)

    def persist_now(self):
        self._db.verify_ready()

    def _persist_locked(self):
        # Override upstream's availability-over-durability soft-fail path.
        # Persist the WHOLE public request once, before exposing the result;
        # an auth-code spend + issuance and refresh+rotation are each indivisible.
        if not self._operation:
            raise StateUnavailable("no active mobile authorization transaction")
        self._dirty=True

    def _clear_memory(self):
        with self._lock:
            self._apply_state_locked(blank_state(),"<mobile>",announce=False)

    def _atomic(self,call,*,write:bool):
        with self._op_lock:
            def evaluate(latest):
                with self._lock:
                    self._apply_state_locked(latest,"<mobile>",announce=False)
                self._operation=True
                self._dirty=False
                try:
                    result=call()
                    if self._dirty and not write:
                        raise StateUnavailable("read-only mobile authorization mutated")
                    if self._dirty:
                        with self._lock:
                            replacement=copy.deepcopy(self._snapshot_locked())
                    else:
                        replacement=None
                    return result,replacement
                finally:
                    self._operation=False
                    self._dirty=False
            try:
                return self._db.transact(evaluate,write=write)
            finally:
                # Always discard copies, including after failure or ambiguous commit.
                # No later request can authenticate from a stale in-memory grant.
                self._clear_memory()

    def register(self,raw):
        # Strict mobile issuer defense in depth; the existing edge guard also
        # verifies complete registration shape and duplicate keys.
        try:
            obj=json.loads(raw)
            if not isinstance(obj,dict) or obj.get("redirect_uris")!=[self.callback]:
                return 400,{"error":"invalid_redirect_uri"}
        except (TypeError,ValueError):
            return 400,{"error":"invalid_client_metadata"}
        return self._atomic(lambda:super(DurableOAuthProvider,self).register(raw),write=True)

    def authorize(self,params,user,issuer):
        if issuer!=self.public_url or params.get("redirect_uri")!=self.callback or params.get("resource")!=self.resource:
            return {"kind":"bad_request","message":"invalid mobile audience or callback"}
        return self._atomic(lambda:super(DurableOAuthProvider,self).authorize(params,user,issuer),write=True)

    def token(self,form):
        grant=form.get("grant_type")
        resource=form.get("resource")
        if ((grant=="authorization_code" and resource!=self.resource) or
            (resource is not None and resource!=self.resource)):
            return 400,{"error":"invalid_target"}
        return self._atomic(lambda:super(DurableOAuthProvider,self).token(form),write=True)

    def user_for_token(self,token,expected_resource=None):
        if not token or expected_resource!=self.resource:return None
        return self._atomic(lambda:super(DurableOAuthProvider,self).user_for_token(token,expected_resource),write=False)

    def validate_access_token(self,token,expected_resource=None):
        return self.user_for_token(token,expected_resource) is not None

    def metadata(self,issuer):
        value=super().metadata(issuer)
        if self.revocation_enabled:
            value["revocation_endpoint"]=issuer+"/revoke"
            value["revocation_endpoint_auth_methods_supported"]=["none"]
        return value

    def revoke(self,form):
        """RFC 7009-style public mobile client revocation, only its own family.
        No distinction between invalid/expired tokens and an already revoked one.
        Testable independently of the optional edge integration.
        """
        token=form.get("token","");client=form.get("client_id","")
        if not token or len(token)>256 or not client or len(client)>256:
            return 400,{"error":"invalid_request"}
        def apply():
            with self._lock:
                record=self._refresh.get(token) or self._access.get(token)
                if record and record.get("client_id")==client:
                    family=record.get("family")
                    if family:
                        self._revoke_family_locked(family)
                    else:
                        self._refresh.pop(token,None)
                        self._access.pop(token,None)
                    self._persist_locked()
                # Unknown or another client's secret is deliberately not an oracle.
            return 200,{}
        return self._atomic(apply,write=True)

def strict_form(raw:bytes,content_types:list[str],kind:str)->dict[str,str]:
    """One bounded UTF-8 form; no duplicate, unknown, blank or ambiguous field.
    Mirrors the edge's mobile-only contract instead of relying on parse_qs's
    first value behavior. The fixed public client sends no client secret.
    """
    max_bytes=8192 if kind=="token" else 4096
    if not 1<=len(raw)<=max_bytes or len(content_types)!=1:
        raise ValueError("invalid form length/type")
    parts=[p.strip().lower() for p in content_types[0].split(";")]
    if parts not in (["application/x-www-form-urlencoded"],
                     ["application/x-www-form-urlencoded","charset=utf-8"],
                     ["application/x-www-form-urlencoded",'charset="utf-8"']):
        raise ValueError("invalid form content type")
    text=raw.decode("utf-8",errors="strict")
    if re.search(r"%(?![a-fA-F0-9]{2})",text):
        raise ValueError("invalid form escape")
    pairs=parse_qsl(text,keep_blank_values=True,strict_parsing=True,
                    encoding="utf-8",errors="strict",max_num_fields=8)
    form=dict(pairs)
    if len(form)!=len(pairs):
        raise ValueError("duplicate form fields")
    if kind=="token":
        auth={"grant_type","client_id","redirect_uri","code","code_verifier","resource"}
        refresh={"grant_type","client_id","refresh_token"}
        grant=form.get("grant_type")
        if grant=="authorization_code":
            if set(form)!=auth:raise ValueError("invalid authorization-code form")
        elif grant=="refresh_token":
            if set(form) not in (refresh,refresh|{"resource"}):
                raise ValueError("invalid refresh form")
        else:raise ValueError("unsupported grant type")
        limits={"grant_type":32,"client_id":256,"redirect_uri":2048,"code":256,
                "code_verifier":128,"resource":2048,"refresh_token":256}
    elif kind=="revoke":
        required={"token","client_id"}
        if set(form) not in (required,required|{"token_type_hint"}):
            raise ValueError("invalid revoke form")
        if "token_type_hint" in form and form["token_type_hint"] not in ("refresh_token","access_token"):
            raise ValueError("invalid token type hint")
        limits={"token":256,"client_id":256,"token_type_hint":32}
    else:raise ValueError("unknown form")
    if any(not value or len(value)>limits.get(key,0) or any(ord(c)<33 or ord(c)==127 for c in value)
           for key,value in form.items()):
        raise ValueError("invalid form field")
    return form

class DurableHandler(server._Handler):
    """Installed only in this mobile process. A transient DB outage is 503,
    not 401/invalid_grant; callers must preserve existing encrypted credentials.
    """
    def _temporary(self):
        self._send_oauth_json(503,json.dumps({"error":"temporarily_unavailable"}),no_store=True)
    def _require_auth(self):
        try:return super()._require_auth()
        except StateUnavailable:
            self._temporary()
            return False
    def _handle_register(self,raw):
        try:return super()._handle_register(raw)
        except StateUnavailable:self._temporary()
    def _handle_authorize(self):
        try:return super()._handle_authorize()
        except StateUnavailable:self._temporary()
    def _handle_token(self,raw):
        try:
            form=strict_form(raw,self.headers.get_all("Content-Type",[]),"token")
            status,body=self.oauth.token(form)
        except (UnicodeError,ValueError):
            status,body=400,{"error":"invalid_request"}
        except StateUnavailable:
            self._temporary();return
        self._send_oauth_json(status,json.dumps(body),no_store=True)
    def do_POST(self):
        provider=self.oauth
        if isinstance(provider,DurableOAuthProvider) and provider.revocation_enabled and self.path=="/mobile/revoke":
            if self._reject_bad_origin():return
            raw=self._read_request_body()
            if raw is None:return
            try:
                form=strict_form(raw,self.headers.get_all("Content-Type",[]),"revoke")
                status,body=provider.revoke(form)
            except (UnicodeError,ValueError):
                status,body=400,{"error":"invalid_request"}
            except StateUnavailable:
                self._temporary();return
            self._send_oauth_json(status,json.dumps(body),no_store=True);return
        return super().do_POST()

def load_environment(*,bootstrap:bool=False):
    origin=os.environ.get("MOBILE_PUBLIC_ORIGIN","")
    issuer=mobile_issuer(origin)
    callback=os.environ.get("MOBILE_VERIFIED_CALLBACK","")
    if callback!=issuer+"/callback":
        raise StateUnavailable("incorrect dedicated mobile callback")
    runtime_dsn=os.environ.pop("MOBILE_OAUTH_DATABASE_URL","")
    owner_dsn=os.environ.pop("MOBILE_OAUTH_INIT_DATABASE_URL","")
    if bootstrap:
        if not owner_dsn:raise StateUnavailable("one-time bootstrap owner connection required")
        dsn=owner_dsn
    else:
        if owner_dsn:raise StateUnavailable("owner connection must not be configured in mobile runtime")
        dsn=runtime_dsn
    key=parse_key(os.environ.pop("MOBILE_OAUTH_STATE_KEY_B64",""))
    # Never inherit these secrets in the upstream stdio child's environment;
    # neither is included in CLI args or application logs.
    db=PostgresStore(production_connection(dsn,runtime_role=not bootstrap),StateCodec(key,issuer),runtime_role=not bootstrap)
    return db,issuer,callback

def main(argv):
    # One fixed environment/issuer/table, not a generic remote service installer.
    if argv not in (["serve"],["init-store"],["revoke-all"]):
        raise SystemExit("usage: durable_oauth.py serve|init-store|revoke-all")
    # Linux container: block same-UID ptrace/proc-memory/environment exposure
    # and core dumps from this process before loading durable secrets.
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(4,0,0,0,0)!=0:  # PR_SET_DUMPABLE
        raise StateUnavailable("cannot isolate mobile OAuth process secrets")
    db,issuer,callback=load_environment(bootstrap=argv==["init-store"])
    if argv==["init-store"]:
        created=db.initialize()
        print("mobile OAuth state initialized" if created else "mobile OAuth state already exists")
        return
    if argv==["revoke-all"]:
        db.transact(lambda _:(None,blank_state()),write=True,validate_role=True)
        print("mobile OAuth grants and registrations revoked")
        return
    home=os.environ.get("MOBILE_HOME","")
    if home!="/run/yuejing-mobile/home":
        raise StateUnavailable("invalid mobile-only HOME")
    if os.environ.get("MCP_STDIO_SERVE_TOKEN"):
        raise StateUnavailable("static bearer fallback must be disabled")
    # Until the exact edge route and Android disconnect are separately tested,
    # this endpoint is not advertised. Default persistence does not alter API routes.
    revocation=os.environ.get("MOBILE_OAUTH_ENABLE_REVOCATION","0")=="1"
    provider=DurableOAuthProvider(db,issuer=issuer,callback=callback,enable_revocation=revocation)
    provider.persist_now()
    server._Handler=DurableHandler
    print("mobile OAuth durable state ready",file=sys.stderr)
    server.serve(["python3","/opt/yuejing-mobile/metadata_proxy.py","/usr/local/bin/zlib","mcp","--read-only","--allowed-dir",home],
        host="127.0.0.1",port=8101,mcp_path="/mcp",auth_token=None,oauth=provider,
        max_sessions=1,max_sessions_per_owner=1,idle_ttl=600,max_message_size=131072)

if __name__=="__main__":
    try:main(sys.argv[1:])
    except StateUnavailable:
        # Do not print a DSN, secret, raw URL, token, or exception traceback.
        print("mobile OAuth durable state/configuration unavailable; stopped safely",file=sys.stderr)
        sys.exit(1)
