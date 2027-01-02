from __future__ import annotations

import pytest

from docsift_worker.pipeline import orchestrator as orchestrator_module
from docsift_worker.pipeline.orchestrator import (
    PipelineError,
    run_pipeline,
    run_pipeline_sandboxed,
)
from docsift_worker.sandbox import SandboxResult
from docsift_worker.schemas import (
    JobMetrics,
    PipelineOutcome,
    PipelineRequest,
    Report,
    utcnow,
)

JOB_ID = "11111111-1111-4111-8111-111111111111"


def _request(**overrides: object) -> PipelineRequest:
    values: dict[str, object] = {
        "job_id": JOB_ID,
        "filename": "invoice.pdf",
        "profile": "balanced",
        "mime_type": "application/pdf",
        "page_count": 2,
    }
    values.update(overrides)
    return PipelineRequest.model_validate(values)


def test_baseline_pipeline_rejects_valid_input_until_detectors_are_wired() -> None:
    with pytest.raises(PipelineError) as exc:
        run_pipeline(_request(), b"%PDF-1.7\nsynthetic")
    assert exc.value.error_code == "not_implemented"


@pytest.mark.parametrize(
    ("mime_type", "data"),
    [
        ("image/png", b"\x89PNG\r\n\x1a\nrest"),
        ("image/jpeg", b"\xff\xd8\xffrest"),
        ("image/webp", b"RIFF\x00\x00\x00\x00WEBPrest"),
    ],
)
def test_baseline_pipeline_rejects_allowed_image_magic_until_wired(
    mime_type: str, data: bytes
) -> None:
    with pytest.raises(PipelineError) as exc:
        run_pipeline(_request(mime_type=mime_type), data)
    assert exc.value.error_code == "not_implemented"


def test_baseline_pipeline_rejects_unsupported_mime_and_bad_magic() -> None:
    with pytest.raises(PipelineError) as unsupported:
        run_pipeline(_request(mime_type="text/plain"), b"hello")
    assert unsupported.value.error_code == "unsupported_mime"

    with pytest.raises(PipelineError) as bad_magic:
        run_pipeline(_request(), b"not a pdf")
    assert bad_magic.value.error_code == "parse_failed"


def test_sandboxed_pipeline_reports_not_implemented_until_wired() -> None:
    with pytest.raises(PipelineError) as exc:
        run_pipeline_sandboxed(_request(), b"%PDF-1.7\nsynthetic")
    assert exc.value.error_code == "not_implemented"


def test_sandboxed_pipeline_parses_successful_result(monkeypatch) -> None:
    request = _request()
    outcome = PipelineOutcome(
        report=Report(
            job_id=JOB_ID,
            generated_at=utcnow(),
            filename=request.filename,
            mime_type=request.mime_type,
            page_count=request.page_count,
            profile=request.profile,
            verdict="ALLOW",
            risk_score=0.0,
            layers_triggered=[],
            findings=[],
            metrics=JobMetrics(
                processing_ms=0,
                layers_ms={},
                nebius=None,
                tavily_calls=0,
                cost_usd=0.0,
            ),
            nonce=None,
        ),
        progress=[],
    )

    def fake_run_in_sandbox(*args, **kwargs) -> SandboxResult:
        return SandboxResult(
            exit_code=0,
            stdout=b"",
            stderr=b"",
            timed_out=False,
            files={"result.json": outcome.model_dump_json().encode("utf-8")},
            workdir="/tmp",
        )

    monkeypatch.setattr(orchestrator_module, "run_in_sandbox", fake_run_in_sandbox)
    assert run_pipeline_sandboxed(request, b"%PDF-1.7\nsynthetic") == outcome


def test_sandboxed_pipeline_surfaces_runner_error_code() -> None:
    with pytest.raises(PipelineError) as exc:
        run_pipeline_sandboxed(_request(mime_type="image/png"), b"not png")
    assert exc.value.error_code == "parse_failed"
