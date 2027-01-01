"""Synchronous, isolated Postgres persistence for the *mobile* AS only.

No app or upstream account credentials are accepted by this module. The database
contains one AEAD-encrypted opaque-token snapshot with a transaction revision.
A response is never returned until its state transition committed.
"""
from __future__ import annotations
import base64
import json
import os
from typing import Any, Callable
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import psycopg
from psycopg.conninfo import conninfo_to_dict
from mcp_stdio import server

EXPECTED_VERSION=1
STORE_KEYS=frozenset(("clients","codes","access","refresh","consumed_codes","consumed_refresh","consumed_access"))
MAX_CLEAR_BYTES=512*1024
MAGIC=b"YJMO1"
TABLE="yuejing_mobile_oauth.state_v1"
RUNTIME_ROLE="yuejing_mobile_oauth_runtime"

class StateUnavailable(RuntimeError):
    """Never carries a DSN, user identifier, ciphertext or raw token."""

def blank_state()->dict[str,Any]:
    return {"version":EXPECTED_VERSION,**{k:{} for k in sorted(STORE_KEYS)}}

def mobile_issuer(origin:str)->str:
    p=urlsplit(origin)
    if p.scheme!="https" or not p.hostname or p.username is not None or p.password is not None or p.path or p.query or p.fragment:
        raise StateUnavailable("invalid mobile issuer origin")
    if origin.endswith("/") or any(ord(c)<33 for c in origin):
        raise StateUnavailable("invalid mobile issuer origin")
    return origin+"/mobile"

def parse_key(encoded:str)->bytes:
    try:
        key=base64.b64decode(encoded,validate=True)
    except (TypeError,ValueError):
        raise StateUnavailable("invalid mobile OAuth encryption key") from None
    if len(key)!=32:
        raise StateUnavailable("mobile OAuth encryption key must be 32 bytes")
    return key

def validate_state(data:dict[str,Any],issuer:str)->None:
    """Only the pinned provider's shape and exact mobile audience are accepted.
    An expired entry remains structurally valid here; upstream load prunes TTLs.
    """
    if not isinstance(data,dict) or data.get("version")!=EXPECTED_VERSION or set(data)!=STORE_KEYS|{"version"}:
        raise StateUnavailable("unsupported mobile OAuth state")
    validators={
        "clients":server._valid_client_record,
        "codes":server._valid_code_record,
        "access":server._valid_grant_record,
        "refresh":server._valid_grant_record,
        "consumed_codes":server._valid_tombstone_record,
        "consumed_refresh":server._valid_tombstone_record,
        "consumed_access":server._valid_tombstone_record,
    }
    for name,validator in validators.items():
        rows=data[name]
        if not isinstance(rows,dict) or len(rows)>10_000:
            raise StateUnavailable("malformed mobile OAuth state")
        for identity,rec in rows.items():
            if not isinstance(identity,str) or not identity or len(identity)>256 or not validator(rec):
                raise StateUnavailable("malformed mobile OAuth state")
            if name=="clients":
                if rec["redirect_uris"]!=[issuer+"/callback"]:
                    raise StateUnavailable("unexpected mobile callback in state")
            elif name in ("codes","access","refresh"):
                if rec.get("resource")!=issuer+"/mcp":
                    raise StateUnavailable("unexpected mobile audience in state")

class StateCodec:
    def __init__(self,key:bytes,issuer:str):
        if len(key)!=32:raise StateUnavailable("invalid mobile OAuth encryption key")
        self._cipher=AESGCM(key)
        self.issuer=issuer

    def _aad(self,revision:int)->bytes:
        if type(revision) is not int or not 0<=revision<2**63:
            raise StateUnavailable("invalid mobile OAuth revision")
        return b"yuejing-mobile-oauth/v1\0"+self.issuer.encode("utf-8")+b"\0"+revision.to_bytes(8,"big")

    def encode(self,data:dict[str,Any],revision:int)->bytes:
        validate_state(data,self.issuer)
        raw=json.dumps(data,ensure_ascii=True,separators=(",",":"),sort_keys=True,allow_nan=False).encode("utf-8")
        if len(raw)>MAX_CLEAR_BYTES:
            raise StateUnavailable("mobile OAuth state capacity exceeded")
        nonce=os.urandom(12)
        return MAGIC+nonce+self._cipher.encrypt(nonce,raw,self._aad(revision))

    def decode(self,encrypted:bytes,revision:int)->dict[str,Any]:
        payload=bytes(encrypted)
        if not payload.startswith(MAGIC) or not len(MAGIC)+28<=len(payload)<=len(MAGIC)+28+MAX_CLEAR_BYTES:
            raise StateUnavailable("invalid mobile OAuth ciphertext")
        try:
            nonce=payload[len(MAGIC):len(MAGIC)+12]
            plaintext=self._cipher.decrypt(nonce,payload[len(MAGIC)+12:],self._aad(revision))
            data=json.loads(plaintext)
            validate_state(data,self.issuer)
            return data
        except Exception:
            raise StateUnavailable("cannot authenticate mobile OAuth state") from None

def production_connection(dsn:str,*,runtime_role:bool=True)->Callable[[],psycopg.Connection]:
    """Only a full hostname-verified TLS Postgres connection is permitted.
    Production does not have a plaintext or Unix-socket fallback.
    The returned factory contains the DSN in Python memory only.
    """
    try:
        values=conninfo_to_dict(dsn)
        host=values.get("host","")
        if (not host or "." not in host or "," in host or host.startswith("/") or values.get("hostaddr")
            or values.get("service") or values.get("passfile") or values.get("sslkey") or values.get("sslcert") or values.get("options")):
            raise ValueError
        if not values.get("user") or not values.get("dbname") or not values.get("password"):
            raise ValueError
        if (values["user"]==RUNTIME_ROLE)!=runtime_role:
            raise ValueError
        cafile="/etc/ssl/certs/ca-certificates.crt"
        if not os.path.isfile(cafile):
            raise ValueError
    except Exception:
        raise StateUnavailable("invalid or incomplete dedicated mobile database configuration") from None
    def connect():
        return psycopg.connect(dsn,sslmode="verify-full",sslrootcert=cafile,gssencmode="disable",
            connect_timeout=8,application_name="yuejing-mobile-oauth")
    return connect

def runtime_identity(current,session):
    if current!=RUNTIME_ROLE or session!=RUNTIME_ROLE:
        raise StateUnavailable("unexpected mobile database runtime role")

def assert_runtime_privileges(conn):
    """Startup gate. Catalog facts, not merely the DSN's claimed role name.
    No permission to create a schema or object; no role membership, ownership,
    privileged role attributes, or writes beyond the state revision and payload.
    """
    row=conn.execute("""
        SELECT current_user::text, session_user::text, r.rolcanlogin,
            r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolbypassrls,
            r.rolreplication, r.rolinherit,
            r.oid=d.datdba AS owns_database,
            r.oid=n.nspowner AS owns_schema,
            r.oid=c.relowner AS owns_state,
            EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid) AS has_membership,
            has_database_privilege(d.oid,'CREATE') AS can_create_schema,
            has_database_privilege(d.oid,'TEMPORARY') AS can_create_temp,
            has_schema_privilege(n.oid,'USAGE') AS schema_usage,
            has_schema_privilege(n.oid,'USAGE WITH GRANT OPTION') AS grant_schema_usage,
            has_table_privilege(c.oid,'SELECT') AS state_select,
            has_table_privilege(c.oid,'SELECT WITH GRANT OPTION') AS state_select_grant,
            has_column_privilege(c.oid,'revision','UPDATE') AS revision_update,
            has_column_privilege(c.oid,'payload','UPDATE') AS payload_update,
            has_column_privilege(c.oid,'singleton','UPDATE') AS singleton_update,
            has_table_privilege(c.oid,'UPDATE') AS full_table_update,
            has_any_column_privilege(c.oid,'UPDATE WITH GRANT OPTION') AS grant_update,
            (has_table_privilege(c.oid,'INSERT,DELETE,TRUNCATE,REFERENCES,TRIGGER')
              OR has_any_column_privilege(c.oid,'INSERT,REFERENCES')
              OR has_any_column_privilege(c.oid,'SELECT WITH GRANT OPTION')) AS other_state_privilege,
            EXISTS(SELECT 1 FROM pg_namespace ns
                WHERE ns.nspname !~ '^pg_' AND ns.nspname<>'information_schema'
                    AND has_schema_privilege(ns.oid,'CREATE')) AS can_create_objects,
            EXISTS(SELECT 1 FROM pg_class other JOIN pg_namespace ns ON ns.oid=other.relnamespace
                WHERE ns.nspname !~ '^pg_' AND ns.nspname<>'information_schema'
                    AND other.oid<>c.oid AND other.relkind IN ('r','p','v','m','f')
                    AND (has_table_privilege(other.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                         OR has_any_column_privilege(other.oid,'SELECT,INSERT,UPDATE,REFERENCES'))) AS unrelated_user_access
        FROM pg_roles r
        CROSS JOIN pg_database d
        CROSS JOIN pg_namespace n
        JOIN pg_class c ON c.relnamespace=n.oid
        WHERE r.rolname=current_user AND d.datname=current_database()
            AND n.nspname='yuejing_mobile_oauth' AND c.relname='state_v1'
    """).fetchone()
    if row is None:raise StateUnavailable("mobile database role or table missing")
    (current,session,login,superuser,createrole,createdb,bypassrls,replication,inherit,
     dbowner,schemaowner,tableowner,membership,create_schema,create_temp,schema_usage,grant_schema,
     state_select,grant_select,revision_update,payload_update,singleton_update,
     full_update,grant_update,other_state,create_objects,other_access)=row
    runtime_identity(current,session)
    if (not all((login,schema_usage,state_select,revision_update,payload_update)) or
        any((superuser,createrole,createdb,bypassrls,replication,inherit,dbowner,schemaowner,tableowner,
             membership,create_schema,create_temp,grant_schema,grant_select,singleton_update,full_update,
             grant_update,other_state,create_objects,other_access))):
        raise StateUnavailable("mobile database runtime role has unexpected privileges")

class PostgresStore:
    # The injected connection factory allows a dedicated local *test* fixture;
    # production constructs it only through production_connection above.
    def __init__(self,connection:Callable[[],psycopg.Connection],codec:StateCodec,*,runtime_role:bool=True):
        self._connection=connection
        self.codec=codec
        self._runtime_role=runtime_role

    def _limits(self,conn):
        # A finite failure window; no polling, keepalive, or automatic token replay.
        conn.execute("SET LOCAL lock_timeout = '5s'")
        conn.execute("SET LOCAL statement_timeout = '10s'")

    def initialize(self)->bool:
        """Explicit one-time bootstrap. Concurrent runs are idempotent, never overwrite.
        Normal server startup refuses a missing row instead of reinitializing state.
        """
        if self._runtime_role:
            raise StateUnavailable("bootstrap requires the separate schema owner connection")
        try:
            with self._connection() as conn:
                self._limits(conn)
                owner=conn.execute("""
                    SELECT current_user::text,session_user::text,
                           r.oid=n.nspowner,r.oid=c.relowner
                    FROM pg_roles r CROSS JOIN pg_namespace n JOIN pg_class c ON c.relnamespace=n.oid
                    WHERE r.rolname=current_user AND n.nspname='yuejing_mobile_oauth' AND c.relname='state_v1'
                """).fetchone()
                if owner is None:raise StateUnavailable("bootstrap schema or table missing")
                current,session,owns_schema,owns_table=owner
                if current!=session or current==RUNTIME_ROLE or not (owns_schema and owns_table):
                    raise StateUnavailable("bootstrap owner role mismatch")
                payload=self.codec.encode(blank_state(),0)
                cur=conn.execute(f"INSERT INTO {TABLE}(singleton,revision,payload) VALUES(TRUE,0,%s) ON CONFLICT(singleton) DO NOTHING",(payload,))
                created=cur.rowcount==1
                row=conn.execute(f"SELECT revision,payload FROM {TABLE} WHERE singleton=TRUE FOR UPDATE").fetchone()
                if row is None:raise StateUnavailable("mobile state row unavailable")
                self.codec.decode(row[1],row[0])
                conn.commit()
                return created
        except Exception:
            raise StateUnavailable("mobile OAuth store bootstrap unavailable") from None

    def transact(self,action:Callable[[dict[str,Any]],tuple[Any,dict[str,Any]|None]],*,write:bool,validate_role:bool=False)->Any:
        """One state transition: load latest, authenticate, evaluate, CAS, commit.
        FOR UPDATE serializes the WHOLE protocol action across surviving instances.
        A read-only validation authenticates latest committed state and never
        writes a stale snapshot. No in-memory fallback on any error.
        """
        if not self._runtime_role:
            raise StateUnavailable("owner connection cannot issue or validate mobile grants")
        try:
            with self._connection() as conn:
                self._limits(conn)
                if validate_role:assert_runtime_privileges(conn)
                suffix=" FOR UPDATE" if write else ""
                row=conn.execute(f"SELECT revision,payload,current_user::text,session_user::text FROM {TABLE} WHERE singleton=TRUE"+suffix).fetchone()
                if row is None:raise StateUnavailable("mobile OAuth store is not initialized")
                revision,payload,current,session=row
                runtime_identity(current,session)
                state=self.codec.decode(payload,revision)
                result,replacement=action(state)
                if replacement is not None:
                    if not write:raise StateUnavailable("unexpected mobile state mutation")
                    revision2=revision+1
                    encrypted=self.codec.encode(replacement,revision2)
                    cur=conn.execute(f"UPDATE {TABLE} SET revision=%s,payload=%s WHERE singleton=TRUE AND revision=%s",
                        (revision2,encrypted,revision))
                    if cur.rowcount!=1:raise StateUnavailable("concurrent mobile OAuth state change")
                conn.commit() # commit before any token response can leave this function
                return result
        except Exception:
            raise StateUnavailable("mobile authorization storage temporarily unavailable") from None

    def verify_ready(self)->None:
        # A strict startup read/write probe; no token issuance and no state overwrite
        # from a stale local cache. Increments only the isolated singleton revision.
        self.transact(lambda current:(None,current),write=True,validate_role=True)
