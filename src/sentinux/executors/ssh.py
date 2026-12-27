"""Agentless remote SSH command executor using Paramiko."""

from __future__ import annotations

import shlex
from pathlib import Path

import paramiko

from sentinux.executors.base import CommandExecutor, CommandResult
from sentinux.models import TargetConfig


class SSHExecutor(CommandExecutor):
    """Executes audit probes and remediations on remote Linux servers over SSH."""

    def __init__(self, target: TargetConfig) -> None:
        self._target = target
        self._client = paramiko.SSHClient()
        self._client.load_system_host_keys()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self._connected = False

    def connect(self) -> None:
        if self._connected:
            return
        kwargs: dict = {
            "hostname": self._target.host,
            "port": self._target.port,
            "username": self._target.username or None,
            "timeout": self._target.connect_timeout,
            "look_for_keys": True,
            "allow_agent": True,
        }
        if self._target.password:
            kwargs["password"] = self._target.password
        if self._target.key_path:
            kwargs["key_filename"] = str(Path(self._target.key_path).expanduser())
        self._client.connect(**kwargs)
        self._connected = True

    @property
    def is_remote(self) -> bool:
        return True

    @property
    def label(self) -> str:
        return self._target.label

    def run(
        self,
        command: str,
        *,
        timeout: int = 30,
        use_sudo: bool = False,
    ) -> CommandResult:
        if not self._connected:
            self.connect()

        elevate = use_sudo or self._target.use_sudo
        # Ensure /usr/sbin and /sbin are always in PATH (Debian non-root login shells strip them)
        sbin_wrapped = f'PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; {command}'
        if elevate:
            sudo_pw = self._target.sudo_password or self._target.password
            if sudo_pw:
                exec_cmd = f"sudo -S -p '' bash -lc {shlex.quote(sbin_wrapped)}"
            else:
                exec_cmd = f"sudo -n bash -lc {shlex.quote(sbin_wrapped)}"
        else:
            exec_cmd = f"bash -lc {shlex.quote(sbin_wrapped)}"

        try:
            stdin, stdout, stderr = self._client.exec_command(exec_cmd, timeout=timeout)
            if elevate and (self._target.sudo_password or self._target.password):
                stdin.write(f"{self._target.sudo_password or self._target.password}\n")
                stdin.flush()
            exit_status = stdout.channel.recv_exit_status()
            out_str = stdout.read().decode("utf-8", errors="replace")
            err_str = stderr.read().decode("utf-8", errors="replace")
            return CommandResult(
                command=command,
                returncode=exit_status,
                stdout=out_str,
                stderr=err_str,
            )
        except Exception as exc:
            return CommandResult(
                command=command,
                returncode=255,
                stdout="",
                stderr=str(exc),
            )

    def read_file(self, path: str, *, use_sudo: bool = False) -> str | None:
        res = self.run(f"cat {shlex.quote(path)}", use_sudo=use_sudo)
        return res.stdout if res.ok else None

    def file_exists(self, path: str, *, use_sudo: bool = False) -> bool:
        res = self.run(f"test -e {shlex.quote(path)}", use_sudo=use_sudo)
        return res.ok

    def close(self) -> None:
        if self._connected:
            self._client.close()
            self._connected = False
