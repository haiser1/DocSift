"""Subprocess entrypoint for running the pipeline inside the sandbox."""

from __future__ import annotations

import sys
from pathlib import Path

from pydantic import ValidationError

from ..schemas import PipelineErrorPayload, PipelineRequest
from .orchestrator import PipelineError, run_pipeline


def _write_error(error_code: str) -> None:
    Path("error.json").write_text(
        PipelineErrorPayload(error_code=error_code).model_dump_json(),
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    request_path = Path(args[0] if args else "request.json")
    try:
        request = PipelineRequest.model_validate_json(request_path.read_text(encoding="utf-8"))
        input_bytes = Path("input.bin").read_bytes()
    except (OSError, ValidationError, ValueError):
        _write_error("parse_failed")
        return 2
    try:
        outcome = run_pipeline(request, input_bytes)
    except PipelineError as exc:
        _write_error(exc.error_code)
        return 2
    except Exception:  # noqa: BLE001
        _write_error("parse_failed")
        return 2
    Path("result.json").write_text(outcome.model_dump_json(), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
