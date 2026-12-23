"""On-disk persistence of the applied state. This is what lets the data plane boot and keep
working without the API, the database or Redis (spec §4)."""

from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

from fwpro.state.models import DesiredState


def atomic_write(path: Path, data: str, mode: int = 0o600) -> None:
    """Write to a temp file, fsync, then rename: readers never observe a partial file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, path)


class StateStore:
    def __init__(self, root: Path, keep_backups: int = 30) -> None:
        self.root = root
        self.state_dir = root / "state"
        self.backup_dir = root / "backups"
        self.keep_backups = keep_backups
        self._cached: tuple[tuple[int, int, int], DesiredState] | None = None

    @property
    def current_path(self) -> Path:
        return self.state_dir / "current.json"

    @property
    def previous_path(self) -> Path:
        return self.state_dir / "previous.json"

    def _load(self, path: Path) -> DesiredState | None:
        if not path.exists():
            return None
        return DesiredState.model_validate_json(path.read_text(encoding="utf-8"))

    def current(self) -> DesiredState | None:
        """The applied state. The agent asks for it several times per second and, with large domain lists,
        parsing it took half a CPU: the (immutable) model is reused until the file is replaced."""
        try:
            st = self.current_path.stat()
        except FileNotFoundError:
            return None
        key = (st.st_ino, st.st_mtime_ns, st.st_size)
        cached = self._cached
        if cached is None or cached[0] != key:
            state = self._load(self.current_path)
            if state is None:
                return None
            cached = self._cached = (key, state)
        return cached[1]

    def previous(self) -> DesiredState | None:
        return self._load(self.previous_path)

    def commit(self, state: DesiredState) -> None:
        """Record `state` as applied; the old current becomes previous."""
        if self.current_path.exists():
            atomic_write(self.previous_path, self.current_path.read_text(encoding="utf-8"))
        atomic_write(self.current_path, state.model_dump_json(indent=2))

    def revert_commit(self) -> None:
        """Undo the last commit after a failed verification: previous becomes current again."""
        if self.previous_path.exists():
            atomic_write(self.current_path, self.previous_path.read_text(encoding="utf-8"))

    @property
    def pristine_path(self) -> Path:
        return self.state_dir / "pristine.json"

    def pristine(self) -> dict | None:
        """What the host looked like before fwpro touched it (see Applier._save_pristine)."""
        if not self.pristine_path.exists():
            return None
        return json.loads(self.pristine_path.read_text(encoding="utf-8"))

    def save_pristine(self, data: dict) -> None:
        atomic_write(self.pristine_path, json.dumps(data))

    def clear(self) -> None:
        """Forget the only configuration ever applied: the agent boots again with nothing to apply."""
        self.current_path.unlink(missing_ok=True)
        self.pristine_path.unlink(missing_ok=True)

    def new_backup(self, files: dict[str, str]) -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        target = self.backup_dir / stamp
        for name, content in files.items():
            atomic_write(target / name, content)
        self._rotate()
        return target

    def _rotate(self) -> None:
        if not self.backup_dir.exists():
            return
        backups = sorted(p for p in self.backup_dir.iterdir() if p.is_dir())
        for old in backups[: max(0, len(backups) - self.keep_backups)]:
            shutil.rmtree(old, ignore_errors=True)


class EventLog:
    """Append-only JSONL with monotonically increasing sequence numbers.

    The API pulls `/events?after=<seq>`; if the API is down, events simply accumulate here.
    """

    def __init__(self, path: Path, max_bytes: int = 50 * 1024 * 1024) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self._seq = self._last_seq()

    def _last_seq(self) -> int:
        # Check the rotated file too, so the sequence never restarts after a rotation + reboot.
        last = 0
        for path in (self.path.with_suffix(".1.jsonl"), self.path):
            if not path.exists():
                continue
            with path.open(encoding="utf-8") as f:
                for line in f:
                    try:
                        last = max(last, json.loads(line)["seq"])
                    except (ValueError, KeyError):
                        continue
        return last

    def append(self, event: dict) -> int:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists() and self.path.stat().st_size > self.max_bytes:
            os.replace(self.path, self.path.with_suffix(".1.jsonl"))
        self._seq += 1
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"seq": self._seq, "event": event}, default=str) + "\n")
        return self._seq

    def read_after(self, seq: int, limit: int = 500) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("seq", 0) > seq:
                    out.append(rec)
                    if len(out) >= limit:
                        break
        return out
