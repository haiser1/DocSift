"""Pydantic models shared by the worker pipeline, consumer, and storage."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .config import DEFAULT_TEXT_MODEL, DEFAULT_VISION_MODEL

Profile = Literal["strict", "balanced", "audit"]
JobStatus = Literal["queued", "processing", "completed", "failed"]
Verdict = Literal["ALLOW", "SANITIZED", "BLOCK"]
Severity = Literal["low", "medium", "high", "critical"]
Layer = Literal["L1", "L2", "L3", "L4", "L5", "L6"]
ActionTaken = Literal[
    "none",
    "logged",
    "flagged",
    "stripped",
    "rasterized",
    "quarantined",
    "blocked",
]
ProgressStatus = Literal[
    "queued",
    "running",
    "passed",
    "flagged",
    "skipped",
    "failed",
]

LAYERS: tuple[Layer, ...] = ("L1", "L2", "L3", "L4", "L5", "L6")

LAYER_LABELS: dict[Layer, str] = {
    "L1": "L1 Structure & Diff",
    "L2": "L2 Unicode / Meta",
    "L3": "L3 X-Ray Render",
    "L4": "L4 Nebius AI Audit",
    "L5": "L5 URL Quarantine",
    "L6": "L6 CDR Rebuild",
}


def utcnow() -> datetime:
    return datetime.now(UTC)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class QueueJobMessage(StrictModel):
    job_id: str = Field(min_length=1)
    storage_key: str = Field(min_length=1)
    profile: Profile
    mime_type: str = Field(min_length=1)
    scan_urls: list[str] = Field(default_factory=list)
    delete_raw_immediately: bool = False

    @field_validator("job_id")
    @classmethod
    def _valid_job_id(cls, value: str) -> str:
        try:
            UUID(value)
        except ValueError as exc:
            raise ValueError("job_id must be a UUID") from exc
        return value


QueueJob = QueueJobMessage


class Finding(StrictModel):
    id: str
    job_id: str
    page: int | None = Field(default=None, ge=1)
    finding_type: str
    layer: Layer
    severity: Severity
    region_hint: str | None = None
    excerpt: str | None = None
    action_taken: ActionTaken
    created_at: datetime


class FindingDraft(StrictModel):
    page: int | None = Field(default=None, ge=1)
    finding_type: str
    layer: Layer
    severity: Severity
    region_hint: str | None = None
    excerpt: str | None = None
    action_taken: ActionTaken

    def to_finding(
        self,
        job_id: str,
        *,
        finding_id: str | None = None,
        created_at: datetime | None = None,
    ) -> Finding:
        return Finding(
            id=finding_id or str(uuid4()),
            job_id=job_id,
            page=self.page,
            finding_type=self.finding_type,
            layer=self.layer,
            severity=self.severity,
            region_hint=self.region_hint,
            excerpt=self.excerpt,
            action_taken=self.action_taken,
            created_at=created_at or utcnow(),
        )


class ProgressEvent(StrictModel):
    job_id: str
    layer: Layer
    label: str
    status: ProgressStatus
    at: datetime
    elapsed_ms: int | None = None
    detail: str | None = None
    details: dict[str, Any] | None = None


class DoneEvent(StrictModel):
    job_id: str
    status: Literal["completed", "failed"]
    verdict: Verdict | None
    risk_score: float | None
    layers_triggered: list[Layer]
    completed_at: datetime
    error_code: str | None


class NebiusMetrics(StrictModel):
    text_model: str
    vision_model: str
    calls: int = Field(ge=0)
    tokens_in: int = Field(ge=0)
    tokens_out: int = Field(ge=0)
    cost_usd: float = Field(ge=0)


class JobMetrics(StrictModel):
    processing_ms: int = Field(ge=0)
    layers_ms: dict[str, int]
    nebius: NebiusMetrics | None = None
    tavily_calls: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0)


class Report(StrictModel):
    job_id: str
    generated_at: datetime
    filename: str
    mime_type: str
    page_count: int | None
    profile: Profile
    verdict: Verdict
    risk_score: float
    layers_triggered: list[Layer]
    findings: list[Finding]
    metrics: JobMetrics
    nonce: str | None


class PipelineRequest(StrictModel):
    job_id: str = Field(min_length=1)
    filename: str = ""
    profile: Profile
    mime_type: str = Field(min_length=1)
    scan_urls: list[str] = Field(default_factory=list)
    page_count: int | None = None
    text_model: str = DEFAULT_TEXT_MODEL
    vision_model: str = DEFAULT_VISION_MODEL


class PipelineOutcome(StrictModel):
    report: Report
    progress: list[ProgressEvent]


class PipelineErrorPayload(StrictModel):
    error_code: str = Field(min_length=1)
