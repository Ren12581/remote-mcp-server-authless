"""Offline-tested acquisition boundary; NOT deployed or an OAuth implementation.

The caller must provide a separately authenticated, one-shot owner grant for
this exact book reference and legal access. Metadata tokens cannot construct
grants in a production adapter. No real Z-Library requests in the test harness.
"""
from __future__ import annotations

import contextlib
import hashlib
import os
import re
import stat
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol

REF = re.compile(r"[1-9][0-9]{0,19}:[0-9a-fA-F]{1,64}\Z")
RIGHTS = frozenset(("public-domain", "authorized-copy"))
SCOPE = "books:acquire"
MAX_BYTES = 32 * 1024 * 1024
MIME = {"epub": "application/epub+zip", "pdf": "application/pdf", "txt": "text/plain"}


class Denied(Exception):
    """Deliberately fixed category; never expose provider output or local paths."""


@dataclass(frozen=True)
class Grant:
    principal: str
    scope: str
    ref: str
    rights: str
    expires: float
    nonce: str


class Provider(Protocol):
    def metadata(self, ref: str) -> tuple[str, int]: ...
    def quota(self) -> tuple[bool, int]: ...
    def fetch(self, ref: str, private_dir: Path, limit: int) -> Path: ...


@dataclass(frozen=True)
class Transfer:
    stream: BinaryIO
    length: int
    sha256: str
    extension: str


class Gate:
    """One inflight transfer, no retries or reusable grants. Prototype store.

    Production must atomically persist issue/consume/revoke in the same durable
    OAuth store, so restart cannot replay a quota-consuming operation.
    """
    def __init__(self, private_root: Path, *, now=time.time, capacity=1024):
        self.root = private_root
        self.now = now
        self.limit = capacity
        self.seen: dict[str, float] = {}
        self.lock = threading.Lock()
        self.flight = threading.Lock()
        info = private_root.stat(follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
            raise Denied("spool-not-private")

    def consume(self, grant: Grant, ref: str):
        stamp = self.now()
        if (not isinstance(grant, Grant) or grant.scope != SCOPE or grant.ref != ref
                or grant.rights not in RIGHTS or not grant.principal or not isinstance(ref, str) or not REF.fullmatch(ref)
                or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", grant.nonce)
                or not stamp < grant.expires <= stamp + 120):
            raise Denied("not-authorized")
        with self.lock:
            self.seen = {k: v for k, v in self.seen.items() if v > stamp}
            if grant.nonce in self.seen or len(self.seen) >= self.limit:
                raise Denied("consent-replayed-or-busy")
            self.seen[grant.nonce] = grant.expires

    @contextlib.contextmanager
    def open(self, provider: Provider, grant: Grant, ref: str):
        # Consuming even a failed attempt prevents accidental quota replay.
        self.consume(grant, ref)
        if not self.flight.acquire(blocking=False):
            raise Denied("busy")
        try:
            kind, estimated = provider.metadata(ref)
            if kind not in MIME or type(estimated) is not int or not 0 < estimated <= MAX_BYTES:
                raise Denied("unsupported-or-unknown-size")
            known, remaining = provider.quota()
            if known is not True or type(remaining) is not int or remaining <= 0:
                raise Denied("quota-not-confirmed")
            with tempfile.TemporaryDirectory(dir=self.root, prefix="transfer-") as folder:
                path = Path(provider.fetch(ref, Path(folder), MAX_BYTES))
                # Provider reports a filename, never arbitrary client-selected path.
                if path.parent.resolve() != Path(folder).resolve() or path.suffix.lower() != "." + kind:
                    raise Denied("unsafe-provider-file")
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as f:
                    st = os.fstat(f.fileno())
                    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= MAX_BYTES:
                        raise Denied("invalid-file")
                    verify(f, kind)
                    f.seek(0)
                    sha = hashlib.file_digest(f, "sha256").hexdigest()
                    f.seek(0)
                    yield Transfer(f, st.st_size, sha, kind)
        except Denied:
            raise
        except (OSError, ValueError, KeyError, RuntimeError, zipfile.BadZipFile):
            raise Denied("transfer-unavailable") from None
        finally:
            self.flight.release()


def verify(f: BinaryIO, kind: str):
    head = f.read(512)
    if kind == "pdf" and not head.startswith(b"%PDF-"):
        raise Denied("format-mismatch")
    elif kind == "txt":
        if b"\x00" in head:
            raise Denied("format-mismatch")
    elif kind == "epub":
        if not head.startswith(b"PK\x03\x04"):
            raise Denied("format-mismatch")
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            entries = z.infolist()
            if len(entries) > 10000 or sum(x.file_size for x in entries) > 256 * 1024 * 1024:
                raise Denied("epub-expansion-limit")
            item = z.getinfo("mimetype")
            if item.file_size != 20 or z.read(item) != b"application/epub+zip":
                raise Denied("format-mismatch")
