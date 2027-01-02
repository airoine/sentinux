"""Abstract command execution interface for local and remote targets."""

from __future__ import annotations

import os
import re
import time
from abc import ABC, abstractmethod
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime

from sentinux.i18n import t
from sentinux.models import CommandLogEntry, TargetConfig, TargetMode

_CMD_SECRET_RE = re.compile(
    r"(?i)(password|passwd|token|api[_-]?key|secret|authorization)\s*[:=]\s*(['\"]?)[^\s'\"]+\2"
)

_PRIVILEGED_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ufw",
    "/var/spool/cron",
    "/root/",
)


def sanitize_logged_command(text: str) -> str:
    """Defensively strip any inline secret assignments before persisting a command log entry."""
    cleaned = _CMD_SECRET_RE.sub(r"\1=[REDACTED]", text)
    # Collapse newlines/excess spaces for readable single-line command display
    cleaned = " ".join(cleaned.splitlines()).strip()
    if len(cleaned) > 400:
        cleaned = cleaned[:397] + "..."
    return cleaned


class SudoAuthError(PermissionError):
    """Raised immediately when requested sudo elevation fails before audit probes execute."""


_SUDO_PASSWORD_REQUIRED_PATTERNS = (
    "a password is required",
    "password is required",
    "mot de passe est nécessaire",
    "mot de passe requis",
    "se requiere una contraseña",
    "ein passwort ist erforderlich",
    "no tty present",
    "terminal is required",
    "no askpass program",
)


def verify_sudo_access(executor: CommandExecutor, target: TargetConfig) -> None:
    """Fail-fast check that requested sudo elevation actually grants root (UID 0).

    Runs a single lightweight `id -u` probe before any collector executes so a mistyped
    or missing sudo password aborts immediately instead of running dozens of failing sudo
    commands (which would produce false findings like `firewall-inactive` and risk
    triggering PAM/faillock lockouts).
    """
    if not target.use_sudo:
        return
    if not executor.is_remote and os.geteuid() == 0:
        return

    res = executor.run("id -u", timeout=15, use_sudo=True)
    lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
    if res.ok and lines and lines[-1] == "0":
        return

    low = f"{res.stderr or ''}\n{res.stdout or ''}".lower()
    if res.returncode == 127 or any(
        tok in low
        for tok in (
            "sudo: command not found",
            "sudo: not found",
            "sudo : commande introuvable",
            "sudo: comando no encontrado",
            "sudo: kommando nicht gefunden",
        )
    ):
        raise SudoAuthError(t("err_sudo_not_installed"))

    has_supplied_pw = bool(target.sudo_password) or (
        target.mode == TargetMode.SSH and bool(target.password)
    )
    if any(pat in low for pat in _SUDO_PASSWORD_REQUIRED_PATTERNS) or not has_supplied_pw:
        raise SudoAuthError(t("err_sudo_password_required"))

    raise SudoAuthError(t("err_sudo_auth_failed"))


@dataclass
class CommandResult:
    command: str
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandExecutor(ABC):
    """Unified execution layer supporting local Linux hosts and remote SSH servers."""

    @property
    @abstractmethod
    def is_remote(self) -> bool:
        """True if running on a remote host over SSH."""

    @property
    @abstractmethod
    def label(self) -> str:
        """Human-readable target identifier."""

    @abstractmethod
    def run(
        self,
        command: str,
        *,
        timeout: int = 30,
        use_sudo: bool = False,
    ) -> CommandResult:
        """Run a shell command on the target."""

    @abstractmethod
    def read_file(self, path: str, *, use_sudo: bool = False) -> str | None:
        """Read a UTF-8 text file from the target, returning None if unreadable."""

    @abstractmethod
    def file_exists(self, path: str, *, use_sudo: bool = False) -> bool:
        """Return True if the file exists on the target."""

    def command_exists(self, binary: str) -> bool:
        """Return True if an executable binary is available in PATH on the target."""
        res = self.run(f"command -v {binary}", timeout=5)
        return res.ok and bool(res.stdout.strip())

    def record_external_event(
        self,
        *,
        kind: str,
        command: str,
        duration_ms: int = 0,
        status: str = "ok",
        output_lines: int = 0,
        note: str = "",
        phase: str | None = None,
    ) -> None:
        """Optional hook for non-shell probes (e.g. OSV.dev API batches)."""
        _ = (kind, command, duration_ms, status, output_lines, note, phase)

    def close(self) -> None:  # noqa: B027
        """Release any underlying transport resources (optional hook for subclasses)."""

    def __enter__(self) -> CommandExecutor:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class RecordingExecutor(CommandExecutor):
    """Transparent audit-log wrapper around any CommandExecutor (local, SSH, or mock).

    Records every executed command, file read, existence check, and external API call
    along with its phase, duration, exit code, line count, and status — without EVER
    storing passwords, API keys, or raw stdout contents.
    """

    def __init__(self, inner: CommandExecutor, *, default_sudo: bool = False) -> None:
        self._inner = inner
        self._default_sudo = default_sudo or bool(getattr(inner, "_default_sudo", False))
        if not self._default_sudo and hasattr(inner, "_target"):
            self._default_sudo = bool(getattr(inner._target, "use_sudo", False))
        self._phase = "init"
        self.entries: list[CommandLogEntry] = []

    @property
    def is_remote(self) -> bool:
        return self._inner.is_remote

    @property
    def label(self) -> str:
        return self._inner.label

    def set_phase(self, phase: str) -> None:
        self._phase = phase

    @contextmanager
    def phase(self, name: str) -> Iterator[None]:
        prev = self._phase
        self._phase = name
        try:
            yield
        finally:
            self._phase = prev

    def _append(
        self,
        *,
        kind: str,
        command: str,
        use_sudo: bool,
        returncode: int,
        duration_ms: int,
        output_lines: int,
        status: str,
        note: str = "",
        phase: str | None = None,
    ) -> None:
        self.entries.append(
            CommandLogEntry(
                index=len(self.entries) + 1,
                phase=phase or self._phase,
                kind=kind,
                command=sanitize_logged_command(command),
                use_sudo=use_sudo,
                returncode=returncode,
                duration_ms=max(0, duration_ms),
                output_lines=max(0, output_lines),
                status=status,
                note=sanitize_logged_command(note) if note else "",
                timestamp=datetime.now(UTC).isoformat(),
            )
        )

    def run(
        self,
        command: str,
        *,
        timeout: int = 30,
        use_sudo: bool = False,
    ) -> CommandResult:
        elevated = use_sudo or self._default_sudo
        t0 = time.perf_counter()
        res = self._inner.run(command, timeout=timeout, use_sudo=use_sudo)
        dur_ms = int((time.perf_counter() - t0) * 1000)

        out_lines = len(res.stdout.splitlines()) if res.stdout else 0
        err_low = (res.stderr or "").lower()
        note = ""
        if res.returncode == 124:
            status = "timeout"
            note = f"Timeout ({timeout}s)"
        elif any(
            marker in err_low
            for marker in (
                "permission denied",
                "operation not permitted",
                "a password is required",
                "must be root",
                "need to be root",
                "you need to be root",
                "permission non accordée",
                "opération non permise",
                "vous devez être root",
                "superutilisateur",
                "mot de passe est requis",
                "permiso denegado",
                "debe ser root",
                "keine berechtigung",
                "muss root sein",
            )
        ):
            status = "denied"
            note = "Permission denied (sudo required)"
        elif res.returncode != 0:
            status = "error"
            first_err = next((ln.strip() for ln in (res.stderr or "").splitlines() if ln.strip()), "")
            note = first_err[:140]
        elif out_lines == 0:
            status = "empty"
        else:
            status = "ok"

        self._append(
            kind="command",
            command=command,
            use_sudo=elevated,
            returncode=res.returncode,
            duration_ms=dur_ms,
            output_lines=out_lines,
            status=status,
            note=note,
        )
        return res

    def read_file(self, path: str, *, use_sudo: bool = False) -> str | None:
        elevated = use_sudo or self._default_sudo
        t0 = time.perf_counter()
        content = self._inner.read_file(path, use_sudo=use_sudo)
        dur_ms = int((time.perf_counter() - t0) * 1000)

        if content is not None:
            out_lines = len(content.splitlines())
            status = "ok" if out_lines > 0 else "empty"
            rc = 0
            note = ""
        else:
            out_lines = 0
            rc = -1
            is_denied = False
            if not self.is_remote:
                try:
                    if os.path.lexists(path) and not os.access(path, os.R_OK):
                        is_denied = True
                except OSError:
                    pass
            elif not elevated and any(path.startswith(p) for p in _PRIVILEGED_PATHS):
                is_denied = True
            status = "denied" if is_denied else "empty"
            note = "Permission denied (sudo required)" if is_denied else "File not present"

        self._append(
            kind="read_file",
            command=f"read {path}",
            use_sudo=elevated,
            returncode=rc,
            duration_ms=dur_ms,
            output_lines=out_lines,
            status=status,
            note=note,
        )
        return content

    def file_exists(self, path: str, *, use_sudo: bool = False) -> bool:
        elevated = use_sudo or self._default_sudo
        t0 = time.perf_counter()
        exists = self._inner.file_exists(path, use_sudo=use_sudo)
        dur_ms = int((time.perf_counter() - t0) * 1000)
        self._append(
            kind="file_exists",
            command=f"test -e {path}",
            use_sudo=elevated,
            returncode=0 if exists else 1,
            duration_ms=dur_ms,
            output_lines=0,
            status="ok" if exists else "empty",
            note="exists" if exists else "not found",
        )
        return exists

    def command_exists(self, binary: str) -> bool:
        t0 = time.perf_counter()
        exists = self._inner.command_exists(binary)
        dur_ms = int((time.perf_counter() - t0) * 1000)
        self._append(
            kind="command_exists",
            command=f"command -v {binary}",
            use_sudo=self._default_sudo,
            returncode=0 if exists else 1,
            duration_ms=dur_ms,
            output_lines=1 if exists else 0,
            status="ok" if exists else "empty",
            note="found" if exists else "not installed",
        )
        return exists

    def record_external_event(
        self,
        *,
        kind: str,
        command: str,
        duration_ms: int = 0,
        status: str = "ok",
        output_lines: int = 0,
        note: str = "",
        phase: str | None = None,
    ) -> None:
        self._append(
            kind=kind,
            command=command,
            use_sudo=False,
            returncode=0 if status in ("ok", "empty") else 1,
            duration_ms=duration_ms,
            output_lines=output_lines,
            status=status,
            note=note,
            phase=phase,
        )

    def close(self) -> None:
        self._inner.close()
