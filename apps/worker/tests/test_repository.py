from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Self

import pytest

from docsift_worker.repository import JobContext, PostgresJobRepository
from docsift_worker.schemas import (
    FindingDraft,
    JobMetrics,
    Report,
)

JOB_ID = "11111111-1111-4111-8111-111111111111"


class FakeCursor:
    def __init__(self, state: FakeState) -> None:
        self.state = state
        self._row: tuple[Any, ...] | None = None
        self.rowcount = 0

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
        normalized = " ".join(sql.split())
        self.state.executed.append((normalized, params))
        if normalized.startswith("SELECT"):
            self._row = self.state.select_row
            self.rowcount = 1 if self._row is not None else 0
        elif normalized.startswith("UPDATE"):
            self.rowcount = self.state.update_rowcounts.pop(0)
        else:
            self.rowcount = 0

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._row


class FakeState:
    def __init__(
        self,
        *,
        select_row: tuple[Any, ...] | None = None,
        update_rowcounts: list[int] | None = None,
    ) -> None:
        self.select_row = select_row
        self.update_rowcounts = list(update_rowcounts or [1])
        self.executed: list[tuple[str, tuple[Any, ...] | None]] = []
        self.connect_calls: list[tuple[str, dict[str, Any]]] = []


class FakeConnection:
    def __init__(self, state: FakeState) -> None:
        self.state = state

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def cursor(self) -> FakeCursor:
        return FakeCursor(self.state)


def _repository(state: FakeState) -> PostgresJobRepository:
    def connect(dsn: str, **kwargs: Any) -> FakeConnection:
        state.connect_calls.append((dsn, kwargs))
        return FakeConnection(state)

    return PostgresJobRepository("postgresql://local/docsift", connect)


def _report(findings: list[Any] | None = None) -> Report:
    return Report(
        job_id=JOB_ID,
        generated_at=datetime.now(UTC),
        filename="invoice.pdf",
        mime_type="application/pdf",
        page_count=3,
        profile="balanced",
        verdict="ALLOW",
        risk_score=0.0,
        layers_triggered=[],
        findings=findings or [],
        metrics=JobMetrics(
            processing_ms=12,
            layers_ms={"L1": 12},
            nebius=None,
            tavily_calls=0,
            cost_usd=0.0,
        ),
        nonce=None,
    )


def test_get_job_maps_row_and_sets_connect_timeout() -> None:
    expires_at = datetime(2099, 1, 1, tzinfo=UTC)
    state = FakeState(
        select_row=(
            JOB_ID,
            "invoice.pdf",
            "application/pdf",
            "balanced",
            2,
            "queued",
            "raw/key.pdf",
            None,
            expires_at,
            None,
        )
    )
    repo = _repository(state)
    job = repo.get_job(JOB_ID)
    assert job == JobContext(
        id=JOB_ID,
        filename="invoice.pdf",
        mime_type="application/pdf",
        profile="balanced",
        page_count=2,
        status="queued",
        raw_object_key="raw/key.pdf",
        deleted_at=None,
        expires_at=expires_at,
        worker_claim_id=None,
    )
    assert state.connect_calls == [
        ("postgresql://local/docsift", {"connect_timeout": 5})
    ]
    assert "WHERE id = %s::uuid AND expires_at > NOW()" in state.executed[0][0]
    assert state.executed[0][1] == (JOB_ID,)


def test_get_job_returns_none_when_missing() -> None:
    state = FakeState(select_row=None)
    assert _repository(state).get_job(JOB_ID) is None


def test_mark_processing_and_fail_job_guard_status() -> None:
    state = FakeState(update_rowcounts=[1, 1])
    repo = _repository(state)
    assert repo.mark_processing(JOB_ID, "claim-1") is True
    mark_sql, mark_params = state.executed[0]
    assert "worker_claim_id = %s" in mark_sql
    assert "expires_at > NOW()" in mark_sql
    assert "status = 'queued'" in mark_sql
    assert "%s::boolean AND status = 'processing'" in mark_sql
    assert mark_params == ("claim-1", JOB_ID, False)

    assert repo.fail_job(JOB_ID, "parse_failed", claim_token="claim-1") is True
    sql, params = state.executed[1]
    assert "SET status = 'failed'" in sql
    assert "worker_claim_id = NULL" in sql
    assert "AND worker_claim_id = %s" in sql
    assert params == ("parse_failed", JOB_ID, "claim-1")

    state.update_rowcounts = [0, 0, 0]
    assert repo.mark_processing(JOB_ID, "claim-2", reclaim=True) is False
    assert state.executed[2][1] == ("claim-2", JOB_ID, True)
    assert repo.fail_job(JOB_ID, "timeout", claim_token="claim-2") is False
    assert repo.mark_processing(JOB_ID, "claim-3") is False


def test_complete_job_transaction_clears_and_reinserts_findings() -> None:
    state = FakeState()
    repo = _repository(state)
    finding = FindingDraft(
        page=1,
        finding_type="invisible_text",
        layer="L1",
        severity="high",
        region_hint="p1:1,2,3,4",
        excerpt="redacted",
        action_taken="stripped",
    ).to_finding(JOB_ID)
    report = _report([finding])
    assert (
        repo.complete_job(
            JOB_ID,
            claim_token="claim-1",
            report=report,
            report_object_key=f"report/{JOB_ID}/claim-1.json",
            clean_object_key=f"clean/{JOB_ID}.pdf",
        )
        is True
    )
    assert len(state.executed) == 3
    update_sql, update_params = state.executed[0]
    assert update_sql.startswith("UPDATE jobs SET status = 'completed'")
    assert "page_count = COALESCE(%s, page_count)" in update_sql
    assert "WHERE id = %s::uuid AND deleted_at IS NULL AND expires_at > NOW()" in update_sql
    assert "AND status = 'processing' AND worker_claim_id = %s" in update_sql
    assert "worker_claim_id = NULL" in update_sql
    assert "raw_object_key" not in update_sql.split("WHERE")[0]
    assert update_params == (
        3,
        "ALLOW",
        0.0,
        [],
        f"clean/{JOB_ID}.pdf",
        None,
        None,
        f"report/{JOB_ID}/claim-1.json",
        report.metrics.model_dump_json(),
        JOB_ID,
        "claim-1",
    )

    delete_sql, delete_params = state.executed[1]
    assert delete_sql == "DELETE FROM job_findings WHERE job_id = %s::uuid"
    assert delete_params == (JOB_ID,)

    insert_sql, insert_params = state.executed[2]
    assert "INSERT INTO job_findings" in insert_sql
    assert insert_params == (
        finding.id,
        JOB_ID,
        finding.page,
        finding.finding_type,
        finding.layer,
        finding.severity,
        finding.region_hint,
        finding.excerpt,
        finding.action_taken,
        finding.created_at,
    )


def test_complete_job_noop_does_not_touch_findings() -> None:
    state = FakeState(update_rowcounts=[0])
    repo = _repository(state)
    assert (
        repo.complete_job(
            JOB_ID,
            claim_token="claim-1",
            report=_report(),
            report_object_key=f"report/{JOB_ID}/claim-1.json",
        )
        is False
    )
    assert len(state.executed) == 1


def test_clear_raw_key_guards_terminal_state() -> None:
    state = FakeState(update_rowcounts=[1])
    repo = _repository(state)
    assert repo.clear_raw_key(JOB_ID, "raw/key.pdf") is True
    sql, params = state.executed[0]
    assert "SET raw_object_key = NULL" in sql
    assert "raw_object_key = %s" in sql
    assert "status IN ('completed', 'failed')" in sql
    assert params == (JOB_ID, "raw/key.pdf")


def test_repository_requires_dsn() -> None:
    with pytest.raises(ValueError):
        PostgresJobRepository("   ")
