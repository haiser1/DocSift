from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from docsift_worker.schemas import (
    DoneEvent,
    Finding,
    FindingDraft,
    JobMetrics,
    PipelineOutcome,
    PipelineRequest,
    ProgressEvent,
    QueueJobMessage,
    Report,
    utcnow,
)

MOCKS = Path(__file__).resolve().parents[3] / "contracts" / "mocks"


@pytest.mark.parametrize(
    "name",
    [
        "job-completed-allow.json",
        "job-completed-block.json",
        "job-completed-sanitized.json",
    ],
)
def test_contract_mock_findings_metrics_and_report_match_models(name: str) -> None:
    data = json.loads((MOCKS / name).read_text(encoding="utf-8"))
    findings = [Finding.model_validate(item) for item in data["findings"]]
    metrics = JobMetrics.model_validate(data["metrics"])
    report = Report(
        job_id=data["id"],
        generated_at=datetime.fromisoformat(data["created_at"]),
        filename=data["filename"],
        mime_type=data["mime_type"],
        page_count=data["page_count"],
        profile=data["profile"],
        verdict=data["verdict"],
        risk_score=data["risk_score"],
        layers_triggered=data["layers_triggered"],
        findings=findings,
        metrics=metrics,
        nonce=None,
    )
    assert report.job_id == data["id"]
    assert len(report.findings) == len(data["findings"])


def test_queue_message_is_metadata_only() -> None:
    payload = json.dumps(
        {
            "job_id": "11111111-1111-4111-8111-111111111111",
            "storage_key": "raw/11111111-1111-4111-8111-111111111111.pdf",
            "profile": "balanced",
            "mime_type": "application/pdf",
            "scan_urls": [],
            "delete_raw_immediately": False,
            "content": "JVBERi0xLjQK",
        }
    )
    with pytest.raises(ValidationError):
        QueueJobMessage.model_validate_json(payload)

    message = QueueJobMessage(
        job_id="11111111-1111-4111-8111-111111111111",
        storage_key="raw/11111111-1111-4111-8111-111111111111.pdf",
        profile="balanced",
        mime_type="application/pdf",
    )
    dumped = json.loads(message.model_dump_json())
    assert set(dumped) == {
        "job_id",
        "storage_key",
        "profile",
        "mime_type",
        "scan_urls",
        "delete_raw_immediately",
    }
    assert len(message.model_dump_json()) < 512


@pytest.mark.parametrize("job_id", ["", "not-a-uuid", "12345"])
def test_queue_message_rejects_non_uuid_job_id(job_id: str) -> None:
    with pytest.raises(ValidationError):
        QueueJobMessage(
            job_id=job_id,
            storage_key="raw/11111111-1111-4111-8111-111111111111.pdf",
            profile="balanced",
            mime_type="application/pdf",
        )


def test_finding_draft_builds_contract_finding() -> None:
    draft = FindingDraft(
        page=1,
        finding_type="invisible_text",
        layer="L1",
        severity="high",
        region_hint="p1:1,2,3,4",
        excerpt="redacted",
        action_taken="stripped",
    )
    finding = draft.to_finding("11111111-1111-4111-8111-111111111111")
    assert finding.job_id == "11111111-1111-4111-8111-111111111111"
    assert finding.id
    assert finding.finding_type == "invisible_text"


def test_progress_and_done_events_match_contract() -> None:
    now = utcnow()
    progress = ProgressEvent(
        job_id="11111111-1111-4111-8111-111111111111",
        layer="L1",
        label="L1 Structure & Diff",
        status="skipped",
        at=now,
        elapsed_ms=0,
        detail=None,
        details={"pages_scanned": 0},
    )
    done = DoneEvent(
        job_id="11111111-1111-4111-8111-111111111111",
        status="failed",
        verdict=None,
        risk_score=None,
        layers_triggered=[],
        completed_at=now,
        error_code="timeout",
    )
    assert progress.model_dump()["layer"] == "L1"
    assert done.model_dump()["error_code"] == "timeout"


def test_pipeline_outcome_round_trips() -> None:
    request = PipelineRequest(
        job_id="11111111-1111-4111-8111-111111111111",
        filename="invoice.pdf",
        profile="balanced",
        mime_type="application/pdf",
    )
    now = utcnow()
    outcome = PipelineOutcome(
        report=Report(
            job_id=request.job_id,
            generated_at=now,
            filename=request.filename,
            mime_type=request.mime_type,
            page_count=None,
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
    assert PipelineOutcome.model_validate_json(outcome.model_dump_json()) == outcome
