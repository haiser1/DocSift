"""One-shot subprocess sandbox for untrusted document processing."""

from __future__ import annotations

import os
import resource
import shutil
import signal
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

SHORTCUT_COLLECT_CAP = 16 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    cpu_seconds: int = 10
    memory_bytes: int = 512 * 1024 * 1024
    file_size_bytes: int = SHORTCUT_COLLECT_CAP
    open_files: int = 64
    timeout_seconds: float = 15.0


@dataclass(frozen=True, slots=True)
class SandboxResult:
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    files: dict[str, bytes]
    workdir: str

    @property
    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", errors="replace")


def _apply_limits(limits: SandboxLimits) -> None:
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds))
    if hasattr(resource, "RLIMIT_AS"):
        resource.setrlimit(
            resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes)
        )
    resource.setrlimit(
        resource.RLIMIT_FSIZE,
        (limits.file_size_bytes, limits.file_size_bytes),
    )
    resource.setrlimit(
        resource.RLIMIT_NOFILE, (limits.open_files, limits.open_files)
    )


def _safe_relative_path(workdir: str, rel: str) -> Path:
    if not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
        raise ValueError("invalid sandbox file path")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("invalid sandbox file path")
    root = Path(workdir).resolve()
    target = (root / Path(*parts)).resolve(strict=False)
    if root not in target.parents:
        raise ValueError("invalid sandbox file path")
    return target


def _write_input_files(workdir: str, files: Mapping[str, bytes]) -> None:
    for rel, data in files.items():
        target = _safe_relative_path(workdir, rel)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)


def _collect_files(
    workdir: str, names: Sequence[str], limits: SandboxLimits
) -> dict[str, bytes]:
    collected: dict[str, bytes] = {}
    for rel in names:
        try:
            target = _safe_relative_path(workdir, rel)
        except ValueError:
            continue
        if target.is_symlink() or not target.is_file():
            continue
        try:
            with target.open("rb") as handle:
                data = handle.read(limits.file_size_bytes + 1)
        except OSError:
            continue
        if len(data) <= limits.file_size_bytes:
            collected[rel] = data
    return collected


def _safe_env(workdir: str) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": workdir,
    }


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return


def run_in_sandbox(
    command: Sequence[str],
    *,
    stdin_data: bytes | None = None,
    files: Mapping[str, bytes] | None = None,
    collect_files: Sequence[str] = (),
    limits: SandboxLimits | None = None,
    env: Mapping[str, str] | None = None,
) -> SandboxResult:
    active_limits = limits or SandboxLimits()
    workdir = tempfile.mkdtemp(prefix="docsift-sandbox-")
    try:
        os.chmod(workdir, 0o700)
        if files:
            _write_input_files(workdir, files)
        child_env = _safe_env(workdir)
        if env:
            child_env.update(env)
        proc = subprocess.Popen(
            list(command),
            cwd=workdir,
            stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            preexec_fn=lambda: _apply_limits(active_limits),  # noqa: PLW1509
            env=child_env,
        )
        timed_out = False
        try:
            stdout, stderr = proc.communicate(
                input=stdin_data, timeout=active_limits.timeout_seconds
            )
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                stdout, stderr = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()
        collected = _collect_files(workdir, collect_files, active_limits)
        return SandboxResult(
            exit_code=proc.returncode,
            stdout=stdout or b"",
            stderr=stderr or b"",
            timed_out=timed_out,
            files=collected,
            workdir=workdir,
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
