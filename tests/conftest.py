"""Shared pytest fixtures and mock Linux command executor."""

from __future__ import annotations

import pytest

from sentinux.executors.base import CommandExecutor, CommandResult


class FakeExecutor(CommandExecutor):
    """Deterministic in-memory Linux target for unit tests."""

    def __init__(
        self,
        *,
        files: dict[str, str] | None = None,
        commands: dict[str, CommandResult] | None = None,
        remote: bool = False,
        label: str = "fake-linux",
    ) -> None:
        self.files = dict(files or {})
        self.commands = dict(commands or {})
        self._remote = remote
        self._label = label
        self.ran_commands: list[str] = []

    @property
    def is_remote(self) -> bool:
        return self._remote

    @property
    def label(self) -> str:
        return self._label

    def run(self, command: str, *, timeout: int = 30, use_sudo: bool = False) -> CommandResult:
        self.ran_commands.append(command)
        if command in self.commands:
            return self.commands[command]
        for key, result in self.commands.items():
            if key in command:
                return result
        return CommandResult(command=command, returncode=0, stdout="", stderr="")

    def read_file(self, path: str, *, use_sudo: bool = False) -> str | None:
        return self.files.get(path)

    def file_exists(self, path: str, *, use_sudo: bool = False) -> bool:
        return path in self.files


@pytest.fixture(autouse=True)
def isolated_data_dir(tmp_path, monkeypatch):
    """Redirect Sentinux reports/backups/sessions to a temporary directory per test."""
    monkeypatch.setenv("SENTINUX_DATA_DIR", str(tmp_path / ".sentinux"))
    return tmp_path / ".sentinux"
