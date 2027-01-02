"""Executor factory for local and remote SSH targets."""

from __future__ import annotations

from sentinux.executors.base import (
    CommandExecutor,
    CommandResult,
    SudoAuthError,
    verify_sudo_access,
)
from sentinux.executors.local import LocalExecutor
from sentinux.executors.ssh import SSHExecutor
from sentinux.models import TargetConfig, TargetMode


def create_executor(target: TargetConfig) -> CommandExecutor:
    """Create the appropriate executor for a TargetConfig."""
    if target.mode == TargetMode.SSH:
        return SSHExecutor(target)
    return LocalExecutor(use_sudo=target.use_sudo, sudo_password=target.sudo_password)


__all__ = [
    "CommandExecutor",
    "CommandResult",
    "LocalExecutor",
    "SSHExecutor",
    "SudoAuthError",
    "create_executor",
    "verify_sudo_access",
]
