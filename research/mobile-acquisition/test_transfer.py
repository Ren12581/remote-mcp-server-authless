"""Real loopback HTTPS body transfer with an original, tiny EPUB fixture.
No network outside loopback, no production credentials, no Z-Library request.
The Grant issuer in this test is intentionally a fixture, not deployed auth.
"""
from __future__ import annotations

import hashlib
import http.client
import http.server
import io
import json
import os
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

from transfer import Denied, Gate, Grant, MAX_BYTES, MIME, SCOPE

REF = "42:abc123"


def original_epub():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("mimetype", "application/epub+zip", zipfile.ZIP_STORED)
        z.writestr("META-INF/container.xml", '<?xml version="1.0"?><container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="OEBPS/book.opf" media-type="application/oebps-package+xml"/></rootfiles></container>')
        z.writestr("OEBPS/book.opf", '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="id"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:fixture:reader</dc:identifier><dc:title>星桥</dc:title><dc:language>zh</dc:language><meta property="dcterms:modified">2027-01-01T00:00:00Z</meta></metadata><manifest><item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/><item id="main" href="main.xhtml" media-type="application/xhtml+xml"/></manifest><spine><itemref idref="main"/></spine></package>')
        z.writestr("OEBPS/nav.xhtml", '<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><head><title>目录</title></head><body><nav epub:type="toc"><ol><li><a href="main.xhtml">星桥</a></li></ol></nav></body></html>')
        z.writestr("OEBPS/main.xhtml", '<html xmlns="http://www.w3.org/1999/xhtml"><head><title>星桥</title></head><body><p>桥上灯亮，归人低语。</p></body></html>')
    return b.getvalue()


class FixtureProvider:
    def __init__(self):
        self.body = original_epub()
        self.known = True
        self.remaining = 1
        self.fetches = 0
        self.estimated = len(self.body)
        self.bad_path = None

    def metadata(self, ref):
        assert ref == REF
        return "epub", self.estimated

    def quota(self):
        return self.known, self.remaining

    def fetch(self, ref, private_dir, limit):
        assert ref == REF and limit == MAX_BYTES
        self.fetches += 1
        p = private_dir / "fixture.epub"
        if self.bad_path is not None:
            p.symlink_to(self.bad_path)
        else:
            p.write_bytes(self.body)
        return p


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.spool = self.root / "spool"
        self.spool.mkdir(mode=0o700)
        self.provider = FixtureProvider()
        self.gate = Gate(self.spool)
        self.seq = 0

    def tearDown(self):
        self.assertEqual(list(self.spool.iterdir()), [])
        self.tmp.cleanup()

    def grant(self, *, scope=SCOPE, rights="authorized-copy", ref=REF, expires=None):
        self.seq += 1
        return Grant("fixture-owner", scope, ref, rights,
                     time.time()+60 if expires is None else expires, f"{self.seq:032d}")

    def test_metadata_token_cannot_acquire(self):
        with self.assertRaises(Denied):
            with self.gate.open(self.provider, self.grant(scope="catalog:metadata"), REF): pass
        self.assertEqual(self.provider.fetches, 0)

    def test_no_rights_wrong_book_and_expiry(self):
        for grant in (self.grant(rights="unknown"), self.grant(ref="81:123"), self.grant(expires=time.time()-1)):
            with self.assertRaises(Denied):
                with self.gate.open(self.provider, grant, REF): pass
        self.assertEqual(self.provider.fetches, 0)

    def test_fail_closed_quota_and_size(self):
        for known, remaining, estimate in ((False, 1, 100),(True,0,100),(True,1,MAX_BYTES+1)):
            self.provider.known, self.provider.remaining, self.provider.estimated = known, remaining, estimate
            with self.assertRaises(Denied):
                with self.gate.open(self.provider,self.grant(),REF): pass
        self.assertEqual(self.provider.fetches,0)

    def test_format_mismatch_and_replay(self):
        self.provider.body = b"not an EPUB"
        grant = self.grant()
        for _ in range(2):
            with self.assertRaises(Denied):
                with self.gate.open(self.provider,grant,REF): pass
        self.assertEqual(self.provider.fetches,1)

    def test_does_not_follow_provider_symlink(self):
        outside = self.root / "outside.epub"
        outside.write_bytes(self.provider.body)
        self.provider.bad_path = outside
        with self.assertRaises(Denied):
            with self.gate.open(self.provider,self.grant(),REF): pass
        self.assertEqual(outside.read_bytes(),self.provider.body)

    def test_real_https_acquisition_fixture(self):
        # A private synthetic CA/leaf only; the ssl context is never unverified.
        key, cert = self.root/"tls.key", self.root/"tls.crt"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1", "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        grants = {"test-authorized":self.grant(),"test-metadata":self.grant(scope="catalog:metadata")}
        gate, provider = self.gate, self.provider
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_POST(self):
                if self.path != "/fixture/acquire": self.send_error(404); return
                try:
                    grant = grants.get(self.headers.get("Authorization", "").removeprefix("Bearer "))
                    n = int(self.headers.get("Content-Length",0))
                    if not 0<n<=1024: raise Denied("invalid")
                    request = json.loads(self.rfile.read(n))
                    if set(request) != {"ref"}: raise Denied("invalid")
                    with gate.open(provider,grant,request["ref"]) as item:
                        self.send_response(200); self.send_header("Content-Type",MIME[item.extension]); self.send_header("Content-Length",str(item.length)); self.send_header("X-Content-SHA256",item.sha256); self.send_header("Cache-Control","no-store"); self.end_headers()
                        while chunk := item.stream.read(4096): self.wfile.write(chunk)
                except Denied:
                    self.send_error(403)
        server=http.server.HTTPServer(("127.0.0.1",0),Handler)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        server.socket=tls.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            ctx=ssl.create_default_context(cafile=str(cert))
            def get(token):
                c=http.client.HTTPSConnection("localhost",server.server_port,context=ctx,timeout=3)
                try:
                    c.request("POST","/fixture/acquire",json.dumps({"ref":REF}),{"Authorization":"Bearer "+token,"Content-Type":"application/json"})
                    r=c.getresponse();return r.status,r.getheaders(),r.read()
                finally: c.close()
            self.assertEqual(get("test-metadata")[0],403)
            status,headers,body=get("test-authorized");self.assertEqual(status,200)
            headers=dict(headers);self.assertEqual(headers["Cache-Control"],"no-store")
            self.assertEqual(int(headers["Content-Length"]),len(body))
            self.assertEqual(headers["X-Content-SHA256"],hashlib.sha256(body).hexdigest())
            self.assertEqual(body,provider.body)
            with zipfile.ZipFile(io.BytesIO(body)) as z:self.assertIn("桥上灯亮",z.read("OEBPS/main.xhtml").decode())
            self.assertEqual(get("test-authorized")[0],403);self.assertEqual(provider.fetches,1)
        finally:
            server.shutdown();server.server_close();thread.join(3)


if __name__ == "__main__": unittest.main(verbosity=2)
