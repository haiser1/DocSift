"""PostgreSQL persistence for job lifecycle and findings."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

import psycopg

from .schemas import Profile, Report


@dataclass(frozen=True, slots=True)
class JobContext:
    id: str
    filename: str
    mime_type: str
    profile: Profile
    page_count: int | None
    status: str
    raw_object_key: str | None
    deleted_at: datetime | None
    expires_at: datetime
    worker_claim_id: str | None


class JobRepository(Protocol):
    def get_job(self, job_id: str) -> JobContext | None: ...

    def mark_processing(
        self, job_id: str, claim_token: str, *, reclaim: bool = False
    ) -> bool: ...

    def complete_job(
        self,
        job_id: str,
        *,
        claim_token: str,
        report: Report,
        report_object_key: str,
        clean_object_key: str | None = None,
        xray_object_key: str | None = None,
        markdown_object_key: str | None = None,
    ) -> bool: ...

    def fail_job(
        self, job_id: str, error_code: str, *, claim_token: str
    ) -> bool: ...

    def clear_raw_key(self, job_id: str, raw_object_key: str) -> bool: ...


class PostgresJobRepository:
    def __init__(self, dsn: str, connect: Callable[..., Any] | None = None) -> None:
        if not dsn.strip():
            raise ValueError("database URL is empty")
        self._dsn = dsn
        self._connect = connect or psycopg.connect

    def _connection(self) -> Any:
        return self._connect(self._dsn, connect_timeout=5)

    def get_job(self, job_id: str) -> JobContext | None:
        with self._connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text, filename_sanitized, mime_type, profile,
                       page_count, status, raw_object_key, deleted_at,
                       expires_at, worker_claim_id
                FROM jobs
                WHERE id = %s::uuid
                  AND expires_at > NOW()
                """,
                (job_id,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return JobContext(
            id=row[0],
            filename=row[1],
            mime_type=row[2],
            profile=row[3],
            page_count=row[4],
            status=row[5],
            raw_object_key=row[6],
            deleted_at=row[7],
            expires_at=row[8],
            worker_claim_id=row[9],
        )

    def mark_processing(
        self, job_id: str, claim_token: str, *, reclaim: bool = False
    ) -> bool:
        with self._connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE jobs
                SET status = 'processing',
                    worker_claim_id = %s
                WHERE id = %s::uuid
                  AND deleted_at IS NULL
                  AND expires_at > NOW()
                  AND (
                    status = 'queued'
                    OR (%s::boolean AND status = 'processing')
                  )
                """,
                (claim_token, job_id, reclaim),
            )
            return cur.rowcount > 0

    def complete_job(
        self,
        job_id: str,
        *,
        claim_token: str,
        report: Report,
        report_object_key: str,
        clean_object_key: str | None = None,
        xray_object_key: str | None = None,
        markdown_object_key: str | None = None,
    ) -> bool:
        with self._connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE jobs
                SET status = 'completed',
                    page_count = COALESCE(%s, page_count),
                    verdict = %s,
                    risk_score = %s,
                    layers_triggered = %s,
                    clean_object_key = %s,
                    xray_object_key = %s,
                    markdown_object_key = %s,
                    report_object_key = %s,
                    metrics_json = %s::jsonb,
                    error_code = NULL,
                    completed_at = NOW(),
                    worker_claim_id = NULL
                WHERE id = %s::uuid
                  AND deleted_at IS NULL
                  AND expires_at > NOW()
                  AND status = 'processing'
                  AND worker_claim_id = %s
                """,
                (
                    report.page_count,
                    report.verdict,
                    report.risk_score,
                    list(report.layers_triggered),
                    clean_object_key,
                    xray_object_key,
                    markdown_object_key,
                    report_object_key,
                    report.metrics.model_dump_json(),
                    job_id,
                    claim_token,
                ),
            )
            if cur.rowcount == 0:
                return False
            cur.execute(
                "DELETE FROM job_findings WHERE job_id = %s::uuid",
                (job_id,),
            )
            for finding in report.findings:
                cur.execute(
                    """
                    INSERT INTO job_findings (
                        id, job_id, page, finding_type, layer, severity,
                        region_hint, excerpt, action_taken, created_at
                    )
                    VALUES (
                        %s::uuid, %s::uuid, %s, %s, %s, %s,
                        %s, %s, %s, %s
                    )
                    """,
                    (
                        finding.id,
                        job_id,
                        finding.page,
                        finding.finding_type,
                        finding.layer,
                        finding.severity,
                        finding.region_hint,
                        finding.excerpt,
                        finding.action_taken,
                        finding.created_at,
                    ),
                )
            return True

    def fail_job(
        self, job_id: str, error_code: str, *, claim_token: str
    ) -> bool:
        with self._connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE jobs
                SET status = 'failed',
                    verdict = NULL,
                    risk_score = NULL,
                    error_code = %s,
                    completed_at = NOW(),
                    worker_claim_id = NULL
                WHERE id = %s::uuid
                  AND deleted_at IS NULL
                  AND expires_at > NOW()
                  AND status = 'processing'
                  AND worker_claim_id = %s
                """,
                (error_code, job_id, claim_token),
            )
            return cur.rowcount > 0

    def clear_raw_key(self, job_id: str, raw_object_key: str) -> bool:
        with self._connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE jobs
                SET raw_object_key = NULL
                WHERE id = %s::uuid
                  AND raw_object_key = %s
                  AND deleted_at IS NULL
                  AND status IN ('completed', 'failed')
                """,
                (job_id, raw_object_key),
            )
            return cur.rowcount > 0
