from __future__ import annotations

import json
import resource
import sys
import time
from pathlib import Path

from docsift_worker.sandbox import SandboxLimits, run_in_sandbox


def test_sandbox_collects_files_stdin_and_cleans_up() -> None:
    script = (
        "import pathlib, sys\n"
        "data = sys.stdin.buffer.read()\n"
        "pathlib.Path('out.bin').write_bytes(data + pathlib.Path('in.txt').read_bytes())\n"
        "pathlib.Path('mode.txt').write_text(oct(pathlib.Path('in.txt').stat().st_mode & 0o777))\n"
    )
    result = run_in_sandbox(
        [sys.executable, "-c", script],
        stdin_data=b"P",
        files={"in.txt": b"Q"},
        collect_files=["out.bin", "mode.txt", "missing.txt"],
    )
    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.files["out.bin"] == b"PQ"
    assert result.files["mode.txt"] == b"0o600"
    assert "missing.txt" not in result.files
    assert not Path(result.workdir).exists()


def test_sandbox_timeout_kills_process_group_and_cleans_up() -> None:
    started = time.monotonic()
    result = run_in_sandbox(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        limits=SandboxLimits(timeout_seconds=0.2),
    )
    elapsed = time.monotonic() - started
    assert result.timed_out is True
    assert result.exit_code is not None and result.exit_code != 0
    assert elapsed < 3.0
    assert not Path(result.workdir).exists()


def test_sandbox_crash_returns_exit_code_and_cleans_up() -> None:
    script = "import os, pathlib; pathlib.Path('partial.txt').write_text('x'); os._exit(7)"
    result = run_in_sandbox(
        [sys.executable, "-c", script],
        collect_files=["partial.txt"],
    )
    assert result.exit_code == 7
    assert result.timed_out is False
    assert result.files["partial.txt"] == b"x"
    assert not Path(result.workdir).exists()


def test_sandbox_applies_resource_limits() -> None:
    script = (
        "import json, resource\n"
        "names = ['RLIMIT_CPU', 'RLIMIT_FSIZE', 'RLIMIT_NOFILE']\n"
        "if hasattr(resource, 'RLIMIT_AS'):\n"
        "    names.append('RLIMIT_AS')\n"
        "print(json.dumps({n: list(resource.getrlimit(getattr(resource, n))) for n in names}))\n"
    )
    limits = SandboxLimits(
        cpu_seconds=7,
        memory_bytes=256 * 1024 * 1024,
        file_size_bytes=4096,
        open_files=48,
        timeout_seconds=5.0,
    )
    result = run_in_sandbox([sys.executable, "-c", script], limits=limits)
    assert result.exit_code == 0, result.stderr.decode()
    actual = json.loads(result.stdout)
    assert actual["RLIMIT_CPU"] == [7, 7]
    assert actual["RLIMIT_FSIZE"] == [4096, 4096]
    assert actual["RLIMIT_NOFILE"] == [48, 48]
    if hasattr(resource, "RLIMIT_AS"):
        assert actual["RLIMIT_AS"] == [limits.memory_bytes, limits.memory_bytes]


def test_sandbox_enforces_file_size_limit() -> None:
    script = "open('big.bin', 'wb').write(b'x' * 10000)"
    result = run_in_sandbox(
        [sys.executable, "-c", script],
        limits=SandboxLimits(file_size_bytes=1024, timeout_seconds=5.0),
    )
    assert result.exit_code is not None and result.exit_code != 0
    assert not Path(result.workdir).exists()
