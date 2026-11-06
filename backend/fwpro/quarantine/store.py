"""File quarantine (spec §26, §49). Files are stored gzip-compressed under their SHA-256 with mode
0600 and no original name or extension on disk, so they can never be executed by accident (spec
§26: never execute suspicious files). Metadata keeps everything the spec asks for.

"Release" (spec §49) does not hand the file to anyone: it adds the hash to the allowlist so the next
download of the same file is delivered, and it is audited by the API. "Delete" removes the copy.
"""

from __future__ import annotations

import gzip
import json
import os
import threading
import time
from pathlib import Path

from fwpro.agent.store import atomic_write


class QuarantineStore:
    def __init__(self, root: Path, clock=time.time) -> None:
        self.root = root
        self.files = root / "files"
        self.meta = root / "meta"
        self.allow_path = root / "allowlist.json"
        self.clock = clock
        self.lock = threading.Lock()
        for d in (self.files, self.meta):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass

    def put(self, data: bytes, meta: dict) -> dict:
        sha = meta["sha256"]
        with self.lock:
            target = self.files / f"{sha}.gz"
            if not target.exists():
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(gzip.compress(data, compresslevel=6))
            existing = self.get(sha)
            record = {**meta, "quarantined_at": self.clock(), "status": "quarantined",
                      "occurrences": (existing or {}).get("occurrences", 0) + 1}
            if existing:
                record["first_quarantined_at"] = existing.get("first_quarantined_at", existing.get("quarantined_at"))
            else:
                record["first_quarantined_at"] = record["quarantined_at"]
            atomic_write(self.meta / f"{sha}.json", json.dumps(record, default=str))
            return record

    def get(self, sha256: str) -> dict | None:
        p = self.meta / f"{sha256}.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    def read(self, sha256: str) -> bytes | None:
        """Decompressed content, for sending to the sandbox. Never written back to disk uncompressed."""
        p = self.files / f"{sha256}.gz"
        try:
            return gzip.decompress(p.read_bytes())
        except OSError:
            return None

    def update(self, sha256: str, **fields) -> None:
        with self.lock:
            rec = self.get(sha256)
            if rec:
                rec.update(fields)
                atomic_write(self.meta / f"{sha256}.json", json.dumps(rec, default=str))

    def list(self, limit: int = 500) -> list[dict]:
        items = []
        for p in self.meta.glob("*.json"):
            try:
                items.append(json.loads(p.read_text(encoding="utf-8")))
            except ValueError:
                continue
        return sorted(items, key=lambda r: r.get("quarantined_at", 0), reverse=True)[:limit]

    def delete(self, sha256: str) -> bool:
        with self.lock:
            existed = False
            for p in (self.files / f"{sha256}.gz", self.meta / f"{sha256}.json"):
                if p.exists():
                    p.unlink()
                    existed = True
            return existed

    # ---------------------------------------------------------------- allowlist (released hashes)
    def allowlist(self) -> set[str]:
        try:
            return set(json.loads(self.allow_path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return set()

    def release(self, sha256: str) -> bool:
        with self.lock:
            allowed = self.allowlist() | {sha256}
            atomic_write(self.allow_path, json.dumps(sorted(allowed)))
            rec = self.get(sha256)
            if rec:
                rec["status"] = "released"
                atomic_write(self.meta / f"{sha256}.json", json.dumps(rec, default=str))
            return rec is not None

    def purge(self, retention_days: int) -> int:
        cutoff = self.clock() - retention_days * 86400
        n = 0
        for rec in self.list(limit=1_000_000):
            if rec.get("quarantined_at", 0) < cutoff and self.delete(rec["sha256"]):
                n += 1
        return n
