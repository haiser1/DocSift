from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
import redis
from pydantic import ValidationError

from docsift_worker import main as main_module
from docsift_worker.config import WorkerConfig
from docsift_worker.main import (
    CONSUMER_GROUP,
    STREAM_NAME,
    JobConsumer,
    recover_consumer_group,
)
from docsift_worker.repository import JobContext
from docsift_worker.schemas import (
    LAYER_LABELS,
    LAYERS,
    FindingDraft,
    JobMetrics,
    PipelineOutcome,
    PipelineRequest,
    ProgressEvent,
    QueueJobMessage,
    Report,
    utcnow,
)
from docsift_worker.storage import LocalStorage, ObjectNotFound

JOB_ID = "11111111-1111-4111-8111-111111111111"
RAW_KEY = f"raw/{JOB_ID}.pdf"


class FakeRepository:
    def __init__(self, job: JobContext | None) -> None:
        self.job = job
        self.get_calls = 0
        self.mark_calls = 0
        self.mark_args: list[dict[str, Any]] = []
        self.completed: dict[str, Any] | None = None
        self.failed: dict[str, Any] | None = None
        self.cleared_raw: list[tuple[str, str]] = []
        self.complete_raises: Exception | None = None
        self.fail_raises: Exception | None = None
        self.mark_result = True
        self.complete_result = True
        self.fail_result = True
        self.lose_claim = False

    def get_job(self, job_id: str) -> JobContext | None:
        self.get_calls += 1
        if self.job is not None and self.job.id == job_id:
            return self.job
        return None

    def mark_processing(
        self, job_id: str, claim_token: str, *, reclaim: bool = False
    ) -> bool:
        self.mark_calls += 1
        self.mark_args.append(
            {"job_id": job_id, "claim_token": claim_token, "reclaim": reclaim}
        )
        if not self.mark_result:
            return False
        if self.job is not None:
            self.job = replace(
                self.job, status="processing", worker_claim_id=claim_token
            )
        return True

    def complete_job(self, job_id: str, **kwargs: Any) -> bool:
        if self.complete_raises is not None:
            raise self.complete_raises
        self.completed = {"job_id": job_id, **kwargs}
        if not self.complete_result:
            if self.lose_claim and self.job is not None:
                self.job = replace(self.job, worker_claim_id="other-claim")
            return False
        if self.job is not None:
            self.job = replace(
                self.job, status="completed", worker_claim_id=None
            )
        return True

    def fail_job(self, job_id: str, error_code: str, *, claim_token: str) -> bool:
        if self.fail_raises is not None:
            raise self.fail_raises
        self.failed = {
            "job_id": job_id,
            "error_code": error_code,
            "claim_token": claim_token,
        }
        if not self.fail_result:
            if self.lose_claim and self.job is not None:
                self.job = replace(self.job, worker_claim_id="other-claim")
            return False
        if self.job is not None:
            self.job = replace(self.job, status="failed", worker_claim_id=None)
        return True

    def clear_raw_key(self, job_id: str, raw_object_key: str) -> bool:
        self.cleared_raw.append((job_id, raw_object_key))
        if self.job is not None and self.job.raw_object_key == raw_object_key:
            self.job = replace(self.job, raw_object_key=None)
        return True


class FakeRedis:
    def __init__(
        self,
        *,
        entries: list[tuple[str, dict[str, Any]]] | None = None,
        claimed: list[tuple[str, dict[str, Any]]] | None = None,
    ) -> None:
        self.entries = list(entries or [])
        self.claimed = list(claimed or [])
        self.published: list[tuple[str, str]] = []
        self.acked: list[tuple[Any, ...]] = []
        self.deleted: list[tuple[Any, ...]] = []
        self.claim_calls: list[tuple[Any, ...]] = []
        self.groups_created: list[tuple[Any, ...]] = []
        self.read_calls = 0

    def xgroup_create(self, *args: Any, **kwargs: Any) -> int:
        self.groups_created.append((*args, kwargs))
        return 1

    def xreadgroup(self, **kwargs: Any) -> Any:
        self.read_calls += 1
        if not self.entries:
            return None
        return [[STREAM_NAME, [self.entries.pop(0)]]]

    def xautoclaim(
        self, *args: Any, count: int | None = None
    ) -> list[Any]:
        self.claim_calls.append((*args, count))
        batch = self.claimed[:count] if count else list(self.claimed)
        self.claimed = self.claimed[len(batch) :]
        return ["0-0", batch, []]

    def publish(self, channel: str, message: str) -> int:
        self.published.append((channel, message))
        return 1

    def xack(self, *args: Any) -> int:
        self.acked.append(args)
        return 1

    def xdel(self, *args: Any) -> int:
        self.deleted.append(args)
        return 1


def _config(tmp_path, **overrides: Any) -> WorkerConfig:
    values: dict[str, Any] = {
        "local_storage_path": str(tmp_path / "store"),
        "worker_consumer_name": "test-worker",
        "worker_claim_idle_ms": 1234,
        "worker_poll_block_ms": 100,
        "sandbox_timeout_seconds": 10.0,
    }
    values.update(overrides)
    return WorkerConfig(**values)


def _outcome(
    job_id: str = JOB_ID,
    *,
    verdict: str = "ALLOW",
    risk_score: float = 0.0,
    findings: list[Any] | None = None,
    progress: list[ProgressEvent] | None = None,
) -> PipelineOutcome:
    now = utcnow()
    events = progress
    if events is None:
        events = [
            ProgressEvent(
                job_id=job_id,
                layer=layer,
                label=LAYER_LABELS[layer],
                status="skipped",
                at=now,
                elapsed_ms=0,
            )
            for layer in LAYERS
        ]
    report = Report(
        job_id=job_id,
        generated_at=now,
        filename="invoice.pdf",
        mime_type="application/pdf",
        page_count=2,
        profile="balanced",
        verdict=verdict,
        risk_score=risk_score,
        layers_triggered=["L1"] if findings else [],
        findings=findings or [],
        metrics=JobMetrics(
            processing_ms=0,
            layers_ms={layer: 0 for layer in LAYERS},
            nebius=None,
            tavily_calls=0,
            cost_usd=0.0,
        ),
        nonce=None,
    )
    return PipelineOutcome(report=report, progress=events)


@pytest.fixture(autouse=True)
def _stub_valid_pipeline(monkeypatch):
    original = main_module.run_pipeline_sandboxed

    def fake_pipeline(
        request: PipelineRequest, input_bytes: bytes, limits: Any
    ) -> PipelineOutcome:
        if request.mime_type == "application/pdf" and input_bytes.startswith(
            b"%PDF-"
        ):
            return _outcome(request.job_id)
        return original(request, input_bytes, limits)

    monkeypatch.setattr(main_module, "run_pipeline_sandboxed", fake_pipeline)


def _job(**overrides: Any) -> JobContext:
    values: dict[str, Any] = {
        "id": JOB_ID,
        "filename": "invoice.pdf",
        "mime_type": "application/pdf",
        "profile": "balanced",
        "page_count": 2,
        "status": "queued",
        "raw_object_key": RAW_KEY,
        "deleted_at": None,
        "expires_at": datetime(2099, 1, 1, tzinfo=UTC),
        "worker_claim_id": None,
    }
    values.update(overrides)
    return JobContext(**values)


def _message(delete_raw: bool = False) -> QueueJobMessage:
    return QueueJobMessage(
        job_id=JOB_ID,
        storage_key=RAW_KEY,
        profile="balanced",
        mime_type="application/pdf",
        scan_urls=[],
        delete_raw_immediately=delete_raw,
    )


def _entry(
    message: QueueJobMessage | None = None, entry_id: str = "1-0"
) -> tuple[str, dict[str, Any]]:
    payload = (message or _message()).model_dump_json()
    return entry_id, {"payload": payload}


def _consume(
    tmp_path,
    raw_bytes: bytes = b"%PDF-1.7\nsynthetic",
    *,
    delete_raw: bool = False,
    use_claim: bool = False,
    repo: FakeRepository | None = None,
    config: WorkerConfig | None = None,
) -> tuple[FakeRedis, FakeRepository, LocalStorage, int]:
    store = LocalStorage(str(tmp_path / "store"))
    store.put(RAW_KEY, raw_bytes, "application/pdf")
    repository = repo or FakeRepository(_job())
    entry = _entry(_message(delete_raw))
    if use_claim:
        redis = FakeRedis(claimed=[entry])
    else:
        redis = FakeRedis(entries=[entry])
    consumer = JobConsumer(
        redis, store, repository, config or _config(tmp_path)
    )
    processed = consumer.poll_once()
    return redis, repository, store, processed


def _events(redis: FakeRedis) -> list[dict[str, Any]]:
    return [json.loads(payload) for _channel, payload in redis.published]


def test_consumer_completes_job_publishes_events_and_deletes_raw(tmp_path) -> None:
    redis, repo, store, processed = _consume(tmp_path, delete_raw=True)
    assert processed == 1
    assert repo.completed is not None
    claim_token = repo.completed["claim_token"]
    report_key = f"report/{JOB_ID}/{claim_token}.json"
    assert repo.completed["report_object_key"] == report_key
    assert "delete_raw" not in repo.completed
    assert repo.cleared_raw == [(JOB_ID, RAW_KEY)]
    assert repo.mark_args[0]["reclaim"] is False
    report = Report.model_validate_json(store.get(report_key))
    assert report.job_id == JOB_ID
    assert report.verdict == "ALLOW"
    assert report.metrics.processing_ms >= 0
    with pytest.raises(ObjectNotFound):
        store.get(RAW_KEY)
    assert redis.acked == [(STREAM_NAME, CONSUMER_GROUP, "1-0")]
    assert redis.deleted == [(STREAM_NAME, "1-0")]

    events = _events(redis)
    assert len(events) == 7
    assert all(
        channel == f"docsift:job:{JOB_ID}:events"
        for channel, _payload in redis.published
    )
    assert [event["layer"] for event in events[:6]] == [
        "L1",
        "L2",
        "L3",
        "L4",
        "L5",
        "L6",
    ]
    assert all(event["status"] == "skipped" for event in events[:6])
    done = events[-1]
    assert done["job_id"] == JOB_ID
    assert done["status"] == "completed"
    assert done["verdict"] == "ALLOW"
    assert done["layers_triggered"] == []
    assert done["error_code"] is None


def test_consumer_keeps_raw_when_not_requested(tmp_path) -> None:
    _redis, repo, store, _processed = _consume(tmp_path, delete_raw=False)
    assert repo.completed is not None
    assert repo.cleared_raw == []
    assert store.get(RAW_KEY).startswith(b"%PDF-")


def test_consumer_claims_stale_pending_entry(tmp_path) -> None:
    redis, repo, _store, processed = _consume(tmp_path, use_claim=True)
    assert processed == 1
    assert repo.completed is not None
    assert repo.mark_args[0]["reclaim"] is True
    assert redis.claim_calls[0][0:3] == (STREAM_NAME, CONSUMER_GROUP, "test-worker")
    assert redis.claim_calls[0][3] == 1234
    assert redis.read_calls == 0
    assert redis.acked == [(STREAM_NAME, CONSUMER_GROUP, "1-0")]


def test_consumer_persists_failure_and_clears_requested_raw(tmp_path) -> None:
    redis, repo, store, processed = _consume(
        tmp_path, raw_bytes=b"not a pdf", delete_raw=True
    )
    assert processed == 1
    assert repo.completed is None
    assert repo.failed == {
        "job_id": JOB_ID,
        "error_code": "parse_failed",
        "claim_token": repo.mark_args[0]["claim_token"],
    }
    assert repo.cleared_raw == [(JOB_ID, RAW_KEY)]
    with pytest.raises(ObjectNotFound):
        store.get(RAW_KEY)
    assert redis.acked == [(STREAM_NAME, CONSUMER_GROUP, "1-0")]
    assert redis.deleted == [(STREAM_NAME, "1-0")]
    events = _events(redis)
    assert len(events) == 2
    failed_progress, done = events
    assert failed_progress["layer"] == "L1"
    assert failed_progress["status"] == "failed"
    assert failed_progress["detail"] == "parse_failed"
    assert done["status"] == "failed"
    assert done["verdict"] is None
    assert done["risk_score"] is None
    assert done["layers_triggered"] == []
    assert done["error_code"] == "parse_failed"


def test_consumer_rejects_file_above_input_cap(tmp_path) -> None:
    config = _config(tmp_path, worker_max_input_bytes=4)
    _redis, repo, store, _processed = _consume(tmp_path, config=config)
    assert repo.failed is not None
    assert repo.failed["error_code"] == "file_too_large"
    assert store.get(RAW_KEY)


def test_consumer_maps_missing_raw_object_to_storage_error(tmp_path) -> None:
    store = LocalStorage(str(tmp_path / "store"))
    repo = FakeRepository(_job())
    redis = FakeRedis(entries=[_entry()])
    consumer = JobConsumer(redis, store, repo, _config(tmp_path))
    assert consumer.poll_once() == 1
    assert repo.failed is not None
    assert repo.failed["error_code"] == "storage_error"


def test_consumer_rejects_malformed_or_forged_entries_without_db_lookup(
    tmp_path,
) -> None:
    store = LocalStorage(str(tmp_path / "store"))
    repo = FakeRepository(_job())
    forged = {
        "payload": json.dumps(
            {
                "job_id": JOB_ID,
                "storage_key": RAW_KEY,
                "profile": "balanced",
                "mime_type": "application/pdf",
                "content": "JVBERi0=",
            }
        )
    }
    invalid_json = {"payload": "{not-json"}
    missing = {"other": "value"}
    invalid_uuid = {
        "payload": json.dumps(
            {
                "job_id": "not-a-uuid",
                "storage_key": RAW_KEY,
                "profile": "balanced",
                "mime_type": "application/pdf",
            }
        )
    }
    redis = FakeRedis(
        entries=[
            ("bad-1", forged),
            ("bad-2", invalid_json),
            ("bad-3", missing),
            ("bad-4", invalid_uuid),
        ]
    )
    consumer = JobConsumer(redis, store, repo, _config(tmp_path))
    assert [consumer.poll_once() for _ in range(4)] == [1, 1, 1, 1]
    assert repo.get_calls == 0
    assert redis.acked == [
        (STREAM_NAME, CONSUMER_GROUP, "bad-1"),
        (STREAM_NAME, CONSUMER_GROUP, "bad-2"),
        (STREAM_NAME, CONSUMER_GROUP, "bad-3"),
        (STREAM_NAME, CONSUMER_GROUP, "bad-4"),
    ]
    assert redis.deleted == [
        (STREAM_NAME, "bad-1"),
        (STREAM_NAME, "bad-2"),
        (STREAM_NAME, "bad-3"),
        (STREAM_NAME, "bad-4"),
    ]
    assert redis.published == []


def test_consumer_acks_deleted_or_missing_job_without_processing(tmp_path) -> None:
    plain_redis = FakeRedis(entries=[_entry()])
    missing_repo = FakeRepository(None)
    consumer = JobConsumer(
        plain_redis, LocalStorage(str(tmp_path / "store")), missing_repo, _config(tmp_path)
    )
    assert consumer.poll_once() == 1
    assert missing_repo.mark_calls == 0
    assert plain_redis.acked == [(STREAM_NAME, CONSUMER_GROUP, "1-0")]

    tombstone_repo = FakeRepository(_job(deleted_at=datetime.now(UTC)))
    tombstone_redis = FakeRedis(entries=[_entry()])
    consumer = JobConsumer(
        tombstone_redis,
        LocalStorage(str(tmp_path / "store")),
        tombstone_repo,
        _config(tmp_path),
    )
    assert consumer.poll_once() == 1
    assert tombstone_repo.mark_calls == 0
    assert tombstone_redis.acked == [(STREAM_NAME, CONSUMER_GROUP, "1-0")]


def test_consumer_leaves_message_pending_when_completion_persist_fails(
    tmp_path,
) -> None:
    repo = FakeRepository(_job())
    repo.complete_raises = RuntimeError("database unavailable")
    redis, _repo, store, processed = _consume(
        tmp_path, repo=repo, delete_raw=True
    )
    assert processed == 1
    assert redis.acked == []
    assert redis.deleted == []
    assert store.get(RAW_KEY).startswith(b"%PDF-")
    assert repo.cleared_raw == []
    assert len(redis.published) == 6
    assert all(
        event["layer"] in {"L1", "L2", "L3", "L4", "L5", "L6"}
        for event in _events(redis)
    )


def test_consumer_publishes_findings_between_progress_and_done(
    tmp_path, monkeypatch
) -> None:
    progress = ProgressEvent(
        job_id=JOB_ID,
        layer="L1",
        label="L1 Structure & Diff",
        status="passed",
        at=utcnow(),
        elapsed_ms=3,
        detail=None,
        details={
            "pages_scanned": 1,
            "invisible_spans": 0,
            "ocr_guard_candidates": 0,
        },
    )
    finding = FindingDraft(
        page=1,
        finding_type="invisible_text",
        layer="L1",
        severity="high",
        region_hint="p1:1,2,3,4",
        excerpt="redacted",
        action_taken="stripped",
    ).to_finding(JOB_ID)
    outcome = PipelineOutcome(
        report=Report(
            job_id=JOB_ID,
            generated_at=utcnow(),
            filename="invoice.pdf",
            mime_type="application/pdf",
            page_count=1,
            profile="balanced",
            verdict="SANITIZED",
            risk_score=0.5,
            layers_triggered=["L1"],
            findings=[finding],
            metrics=JobMetrics(
                processing_ms=3,
                layers_ms={"L1": 3},
                nebius=None,
                tavily_calls=0,
                cost_usd=0.0,
            ),
            nonce=None,
        ),
        progress=[progress],
    )

    def fake_pipeline(request, input_bytes, limits):
        assert request.job_id == JOB_ID
        assert input_bytes.startswith(b"%PDF-")
        assert limits.timeout_seconds == 10.0
        return outcome

    monkeypatch.setattr(main_module, "run_pipeline_sandboxed", fake_pipeline)
    redis, repo, _store, processed = _consume(tmp_path)
    assert processed == 1
    assert repo.completed is not None
    assert repo.completed["report"].findings == [finding]
    events = _events(redis)
    assert len(events) == 3
    assert events[0]["layer"] == "L1"
    assert events[1]["finding_type"] == "invisible_text"
    assert events[1]["id"] == finding.id
    assert events[2]["status"] == "completed"
    assert events[2]["verdict"] == "SANITIZED"


def test_consumer_stale_reclaim_cleans_previous_report(tmp_path) -> None:
    old_report_key = f"report/{JOB_ID}/old-claim.json"
    LocalStorage(str(tmp_path / "store")).put(
        old_report_key, b"{}", "application/json"
    )
    repo = FakeRepository(
        _job(status="processing", worker_claim_id="old-claim")
    )
    redis, repo, store, processed = _consume(
        tmp_path, use_claim=True, repo=repo
    )
    assert processed == 1
    assert repo.completed is not None
    claim_token = repo.completed["claim_token"]
    assert claim_token != "old-claim"
    with pytest.raises(ObjectNotFound):
        store.get(old_report_key)
    new_report_key = f"report/{JOB_ID}/{claim_token}.json"
    assert Report.model_validate_json(store.get(new_report_key))
    assert redis.acked == [(STREAM_NAME, CONSUMER_GROUP, "1-0")]


def test_consumer_cleans_raw_for_already_completed_duplicate(tmp_path) -> None:
    repo = FakeRepository(_job(status="completed", worker_claim_id=None))
    redis, repo, store, processed = _consume(
        tmp_path, delete_raw=True, repo=repo
    )
    assert processed == 1
    assert repo.mark_calls == 0
    assert repo.completed is None
    assert repo.cleared_raw == [(JOB_ID, RAW_KEY)]
    with pytest.raises(ObjectNotFound):
        store.get(RAW_KEY)
    assert redis.acked == [(STREAM_NAME, CONSUMER_GROUP, "1-0")]


def test_consumer_deleted_job_cleans_previous_report(tmp_path) -> None:
    old_report_key = f"report/{JOB_ID}/old-claim.json"
    LocalStorage(str(tmp_path / "store")).put(
        old_report_key, b"{}", "application/json"
    )
    repo = FakeRepository(
        _job(
            status="processing",
            worker_claim_id="old-claim",
            deleted_at=datetime.now(UTC),
        )
    )
    redis, repo, store, processed = _consume(tmp_path, repo=repo)
    assert processed == 1
    assert repo.mark_calls == 0
    with pytest.raises(ObjectNotFound):
        store.get(old_report_key)
    assert store.get(RAW_KEY).startswith(b"%PDF-")
    assert redis.acked == [(STREAM_NAME, CONSUMER_GROUP, "1-0")]


def test_consumer_lost_completion_claim_cleans_report_and_stays_pending(
    tmp_path,
) -> None:
    repo = FakeRepository(_job())
    repo.complete_result = False
    repo.lose_claim = True
    redis, repo, store, processed = _consume(
        tmp_path, delete_raw=True, repo=repo
    )
    assert processed == 1
    claim_token = repo.mark_args[0]["claim_token"]
    report_key = f"report/{JOB_ID}/{claim_token}.json"
    with pytest.raises(ObjectNotFound):
        store.get(report_key)
    assert store.get(RAW_KEY).startswith(b"%PDF-")
    assert repo.cleared_raw == []
    assert redis.acked == []
    assert redis.deleted == []


def test_consumer_failure_persist_error_leaves_raw_and_pending(tmp_path) -> None:
    repo = FakeRepository(_job())
    repo.fail_raises = RuntimeError("database unavailable")
    redis, repo, store, processed = _consume(
        tmp_path, raw_bytes=b"not a pdf", delete_raw=True, repo=repo
    )
    assert processed == 1
    assert repo.failed is None
    assert store.get(RAW_KEY) == b"not a pdf"
    assert repo.cleared_raw == []
    assert redis.acked == []
    assert redis.deleted == []
    assert redis.published == []


def test_consumer_lost_failure_claim_does_not_ack_or_delete(tmp_path) -> None:
    repo = FakeRepository(_job())
    repo.fail_result = False
    repo.lose_claim = True
    redis, repo, store, processed = _consume(
        tmp_path, raw_bytes=b"not a pdf", delete_raw=True, repo=repo
    )
    assert processed == 1
    assert repo.failed is not None
    assert store.get(RAW_KEY) == b"not a pdf"
    assert repo.cleared_raw == []
    assert redis.acked == []
    assert redis.deleted == []


def test_recover_consumer_group_recreates_only_for_nogroup() -> None:
    client = FakeRedis()
    assert recover_consumer_group(
        client, redis.ResponseError("ERR unrelated")
    ) is False
    assert client.groups_created == []

    assert recover_consumer_group(
        client, redis.ResponseError("NOGROUP No such key")
    ) is True
    assert client.groups_created == [
        (STREAM_NAME, CONSUMER_GROUP, {"id": "0", "mkstream": True})
    ]


def test_valid_message_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        QueueJobMessage.model_validate(
            {
                "job_id": JOB_ID,
                "storage_key": RAW_KEY,
                "profile": "balanced",
                "mime_type": "application/pdf",
                "unexpected": "x",
            }
        )
