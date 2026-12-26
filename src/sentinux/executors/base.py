"""Abstract command execution interface for local and remote targets."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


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

    def close(self) -> None:  # noqa: B027
        """Release any underlying transport resources (optional hook for subclasses)."""

    def __enter__(self) -> CommandExecutor:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
