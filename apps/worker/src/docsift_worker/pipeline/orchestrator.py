"""Pipeline input validation and isolated runner invocation."""

from __future__ import annotations

import sys
from pathlib import Path

from pydantic import ValidationError

from ..sandbox import SandboxLimits, run_in_sandbox
from ..schemas import (
    PipelineErrorPayload,
    PipelineOutcome,
    PipelineRequest,
)

ALLOWED_MIME_TYPES = (
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/webp",
)


class PipelineError(Exception):
    def __init__(self, error_code: str) -> None:
        super().__init__(error_code)
        self.error_code = error_code


def _magic_matches(mime_type: str, data: bytes) -> bool:
    match mime_type:
        case "application/pdf":
            return data.startswith(b"%PDF-")
        case "image/png":
            return data.startswith(b"\x89PNG\r\n\x1a\n")
        case "image/jpeg":
            return data.startswith(b"\xff\xd8\xff")
        case "image/webp":
            return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
        case _:
            return False


def run_pipeline(request: PipelineRequest, input_bytes: bytes) -> PipelineOutcome:
    if request.mime_type not in ALLOWED_MIME_TYPES:
        raise PipelineError("unsupported_mime")
    if not _magic_matches(request.mime_type, input_bytes):
        raise PipelineError("parse_failed")
    # shortcut: reject valid files until A4 detectors are wired; remove with the real pipeline
    raise PipelineError("not_implemented")


def run_pipeline_sandboxed(
    request: PipelineRequest,
    input_bytes: bytes,
    limits: SandboxLimits | None = None,
) -> PipelineOutcome:
    request_bytes = request.model_dump_json().encode("utf-8")
    src_root = str(Path(__file__).resolve().parents[2])
    try:
        result = run_in_sandbox(
            [sys.executable, "-m", "docsift_worker.pipeline.runner", "request.json"],
            files={"request.json": request_bytes, "input.bin": input_bytes},
            collect_files=("result.json", "error.json"),
            limits=limits,
            env={"PYTHONPATH": src_root},
        )
    except OSError as exc:
        raise PipelineError("parse_failed") from exc
    if result.timed_out:
        raise PipelineError("timeout")
    if "result.json" in result.files:
        try:
            outcome = PipelineOutcome.model_validate_json(result.files["result.json"])
        except (ValidationError, ValueError) as exc:
            raise PipelineError("parse_failed") from exc
        if outcome.report.job_id != request.job_id:
            raise PipelineError("parse_failed")
        return outcome
    if "error.json" in result.files:
        try:
            payload = PipelineErrorPayload.model_validate_json(result.files["error.json"])
        except (ValidationError, ValueError) as exc:
            raise PipelineError("parse_failed") from exc
        raise PipelineError(payload.error_code)
    raise PipelineError("parse_failed")
