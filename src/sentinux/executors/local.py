"""Local Linux command executor."""

from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path

from sentinux.executors.base import CommandExecutor, CommandResult


class LocalExecutor(CommandExecutor):
    """Runs commands locally via subprocess with safe timeouts and optional sudo."""

    def __init__(self, *, use_sudo: bool = False, sudo_password: str | None = None) -> None:
        self._default_sudo = use_sudo
        self._sudo_password = sudo_password

    @property
    def is_remote(self) -> bool:
        return False

    @property
    def label(self) -> str:
        return "local"

    def run(
        self,
        command: str,
        *,
        timeout: int = 30,
        use_sudo: bool = False,
    ) -> CommandResult:
        elevate = (use_sudo or self._default_sudo) and os.geteuid() != 0
        # Ensure /usr/sbin and /sbin are always in PATH (Debian non-root login shells strip them)
        sbin_wrapped = f'PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; {command}'
        stdin_data: str | None = None
        if elevate:
            if self._sudo_password:
                full_cmd = f"sudo -S -p '' bash -lc {shlex.quote(sbin_wrapped)}"
                stdin_data = f"{self._sudo_password}\n"
            else:
                full_cmd = f"sudo -n bash -lc {shlex.quote(sbin_wrapped)}"
        else:
            full_cmd = sbin_wrapped

        try:
            completed = subprocess.run(
                ["bash", "-lc", full_cmd] if not elevate else full_cmd,
                shell=elevate,
                input=stdin_data,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            return CommandResult(
                command=command,
                returncode=completed.returncode,
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return CommandResult(
                command=command,
                returncode=124,
                stdout=stdout,
                stderr=stderr or f"Timeout after {timeout}s",
            )
        except OSError as exc:
            return CommandResult(
                command=command,
                returncode=127,
                stdout="",
                stderr=str(exc),
            )

    def read_file(self, path: str, *, use_sudo: bool = False) -> str | None:
        p = Path(path)
        try:
            return p.read_text(encoding="utf-8", errors="replace")
        except PermissionError:
            if use_sudo or self._default_sudo:
                res = self.run(f"cat {shlex.quote(path)}", use_sudo=True)
                return res.stdout if res.ok else None
            return None
        except OSError:
            return None

    def file_exists(self, path: str, *, use_sudo: bool = False) -> bool:
        if Path(path).exists():
            return True
        if use_sudo or self._default_sudo:
            res = self.run(f"test -e {shlex.quote(path)}", use_sudo=True)
            return res.ok
        return False
