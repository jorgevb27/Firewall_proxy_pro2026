"""Execution of system commands, behind a small interface so tests can substitute a fake."""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass
from typing import Protocol

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class CommandResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandError(RuntimeError):
    def __init__(self, result: CommandResult):
        self.result = result
        super().__init__(f"{' '.join(result.args)} failed ({result.returncode}): {result.stderr.strip()}")


class CommandRunner(Protocol):
    def run(self, args: list[str], *, input: str | None = None, timeout: float = 30.0) -> CommandResult: ...


class SubprocessRunner:
    """Runs commands without a shell: arguments are never interpreted by /bin/sh."""

    def run(self, args: list[str], *, input: str | None = None, timeout: float = 30.0) -> CommandResult:
        log.debug("exec %s", args)
        try:
            proc = subprocess.run(args, input=input, capture_output=True, text=True, timeout=timeout, check=False)
        except FileNotFoundError as exc:
            return CommandResult(tuple(args), 127, "", str(exc))
        except subprocess.TimeoutExpired:
            return CommandResult(tuple(args), 124, "", f"timeout after {timeout}s")
        return CommandResult(tuple(args), proc.returncode, proc.stdout, proc.stderr)


def check(result: CommandResult) -> CommandResult:
    if not result.ok:
        raise CommandError(result)
    return result
