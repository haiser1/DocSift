"""Redis Stream consumer and worker entrypoint."""

from __future__ import annotations

import logging
import signal
import threading
import time
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

import redis
from pydantic import ValidationError

from .config import WorkerConfig, load_config
from .pipeline.orchestrator import PipelineError, run_pipeline_sandboxed
from .repository import JobContext, JobRepository, PostgresJobRepository
from .sandbox import SandboxLimits
from .schemas import (
    LAYER_LABELS,
    DoneEvent,
    Finding,
    PipelineOutcome,
    PipelineRequest,
    ProgressEvent,
    QueueJobMessage,
    utcnow,
)
from .storage import ObjectNotFound, Storage, StorageError, create_storage

STREAM_NAME = "docsift:jobs"
CONSUMER_GROUP = "docsift-workers"
PAYLOAD_FIELD = "payload"

DEFAULT_LOGGER = logging.getLogger("docsift.worker")


class JobFailure(Exception):
    def __init__(self, error_code: str) -> None:
        super().__init__(error_code)
        self.error_code = error_code


def wait_for_redis(client: redis.Redis, attempts: int = 30, delay: float = 2.0) -> bool:
    for attempt in range(1, attempts + 1):
        try:
            client.ping()
            return True
        except redis.RedisError as exc:
            DEFAULT_LOGGER.warning(
                "worker.redis_unavailable attempt=%d error=%s", attempt, exc
            )
            if attempt < attempts:
                time.sleep(delay)
    return False


def job_events_channel(job_id: str) -> str:
    return f"docsift:job:{job_id}:events"


def ensure_consumer_group(
    client: redis.Redis,
    stream: str = STREAM_NAME,
    group: str = CONSUMER_GROUP,
) -> None:
    try:
        client.xgroup_create(stream, group, id="0", mkstream=True)
    except redis.ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def recover_consumer_group(
    client: redis.Redis,
    exc: redis.RedisError,
    log: logging.Logger | None = None,
) -> bool:
    if "NOGROUP" not in str(exc):
        return False
    active_logger = log or DEFAULT_LOGGER
    try:
        ensure_consumer_group(client)
    except redis.RedisError as group_exc:
        active_logger.warning(
            "worker.group_recreate_failed error=%s", group_exc
        )
        return False
    active_logger.info("worker.group_recreated")
    return True


def report_object_key(job_id: str, claim_token: str) -> str:
    return f"report/{job_id}/{claim_token}.json"


def publish_event(
    client: redis.Redis,
    job_id: str,
    event: ProgressEvent | Finding | DoneEvent,
    log: logging.Logger | None = None,
) -> None:
    active_logger = log or DEFAULT_LOGGER
    try:
        client.publish(job_events_channel(job_id), event.model_dump_json())
    except redis.RedisError as exc:
        active_logger.warning(
            "worker.publish_failed job_id=%s error=%s", job_id, exc
        )


class JobConsumer:
    def __init__(
        self,
        client: redis.Redis,
        storage: Storage,
        repository: JobRepository,
        config: WorkerConfig,
        *,
        log: logging.Logger | None = None,
    ) -> None:
        self._client = client
        self._storage = storage
        self._repository = repository
        self._config = config
        self._logger = log or DEFAULT_LOGGER
        self._consumer_name = config.worker_consumer_name

    def poll_once(self, block_ms: int | None = None) -> int:
        claimed = self._claim_stale()
        if claimed:
            entries = [(entry_id, fields, True) for entry_id, fields in claimed]
        else:
            entries = [
                (entry_id, fields, False)
                for entry_id, fields in self._read_new(block_ms)
            ]
        for entry_id, fields, reclaim in entries:
            self._handle_entry(entry_id, fields, reclaim=reclaim)
        return len(entries)

    def _claim_stale(self) -> list[tuple[str, Mapping[str, Any]]]:
        claim = getattr(self._client, "xautoclaim", None)
        if claim is None:
            return []
        try:
            result = claim(
                STREAM_NAME,
                CONSUMER_GROUP,
                self._consumer_name,
                self._config.worker_claim_idle_ms,
                "0-0",
                count=10,
            )
        except redis.RedisError as exc:
            self._logger.warning("worker.claim_failed error=%s", exc)
            return []
        if not isinstance(result, (list, tuple)) or len(result) < 2:
            return []
        entries: list[tuple[str, Mapping[str, Any]]] = []
        for item in result[1] or []:
            if (
                isinstance(item, (list, tuple))
                and len(item) >= 2
                and isinstance(item[1], Mapping)
                and item[1]
            ):
                entries.append((str(item[0]), item[1]))
        return entries

    def _read_new(self, block_ms: int | None) -> list[tuple[str, Mapping[str, Any]]]:
        kwargs: dict[str, Any] = {
            "groupname": CONSUMER_GROUP,
            "consumername": self._consumer_name,
            "streams": {STREAM_NAME: ">"},
            "count": 1,
        }
        if block_ms is not None:
            kwargs["block"] = block_ms
        response = self._client.xreadgroup(**kwargs)
        entries: list[tuple[str, Mapping[str, Any]]] = []
        if not response:
            return entries
        for stream_result in response:
            if not isinstance(stream_result, (list, tuple)) or len(stream_result) < 2:
                continue
            for item in stream_result[1] or []:
                if (
                    isinstance(item, (list, tuple))
                    and len(item) >= 2
                    and isinstance(item[1], Mapping)
                ):
                    entries.append((str(item[0]), item[1]))
        return entries

    def _ack_delete(self, entry_id: str) -> None:
        try:
            self._client.xack(STREAM_NAME, CONSUMER_GROUP, entry_id)
            self._client.xdel(STREAM_NAME, entry_id)
        except redis.RedisError as exc:
            self._logger.warning(
                "worker.ack_failed entry_id=%s error=%s", entry_id, exc
            )

    def _parse_message(self, fields: Mapping[str, Any]) -> QueueJobMessage | None:
        raw = fields.get(PAYLOAD_FIELD)
        if not isinstance(raw, str):
            return None
        try:
            return QueueJobMessage.model_validate_json(raw)
        except ValidationError:
            return None

    def _handle_entry(
        self,
        entry_id: str,
        fields: Mapping[str, Any],
        *,
        reclaim: bool = False,
    ) -> None:
        message = self._parse_message(fields)
        if message is None:
            self._logger.warning("worker.invalid_message entry_id=%s", entry_id)
            self._ack_delete(entry_id)
            return
        try:
            job = self._repository.get_job(message.job_id)
        except Exception as exc:  # noqa: BLE001
            self._logger.error(
                "worker.job_lookup_failed job_id=%s error=%s",
                message.job_id,
                exc,
            )
            return
        if job is None:
            self._logger.info("worker.job_missing job_id=%s", message.job_id)
            self._ack_delete(entry_id)
            return
        if job.deleted_at is not None:
            if job.worker_claim_id:
                self._delete_report(job.id, job.worker_claim_id)
            self._logger.info("worker.job_missing job_id=%s", message.job_id)
            self._ack_delete(entry_id)
            return
        if job.status in ("completed", "failed"):
            if message.delete_raw_immediately and job.raw_object_key:
                self._delete_raw_after_terminal(job, job.raw_object_key)
            self._logger.info(
                "worker.job_skipped job_id=%s reason=already_terminal", job.id
            )
            self._ack_delete(entry_id)
            return

        previous_claim = job.worker_claim_id if reclaim else None
        claim_token = str(uuid4())
        try:
            claimed = self._repository.mark_processing(
                job.id, claim_token, reclaim=reclaim
            )
        except Exception as exc:  # noqa: BLE001
            self._logger.error(
                "worker.job_claim_failed job_id=%s error=%s", job.id, exc
            )
            return
        if not claimed:
            self._logger.info(
                "worker.job_skipped job_id=%s reason=not_claimable", job.id
            )
            self._ack_delete(entry_id)
            return
        if previous_claim and previous_claim != claim_token:
            self._delete_report(job.id, previous_claim)

        started = time.perf_counter()
        try:
            outcome, report_key = self._run_job(job, message, claim_token)
        except JobFailure as exc:
            if self._record_failure(
                job, message, exc.error_code, started, claim_token
            ):
                self._ack_delete(entry_id)
            return
        except Exception as exc:  # noqa: BLE001
            self._logger.error(
                "worker.job_processing_error job_id=%s error=%s",
                job.id,
                type(exc).__name__,
            )
            if self._record_failure(
                job, message, "parse_failed", started, claim_token
            ):
                self._ack_delete(entry_id)
            return

        for event in outcome.progress:
            publish_event(self._client, job.id, event, self._logger)
        try:
            completed = self._repository.complete_job(
                job.id,
                claim_token=claim_token,
                report=outcome.report,
                report_object_key=report_key,
            )
        except Exception as exc:  # noqa: BLE001
            self._logger.error(
                "worker.job_persist_failed job_id=%s error=%s", job.id, exc
            )
            return
        if not completed:
            self._logger.info(
                "worker.job_complete_skipped job_id=%s reason=not_claimable", job.id
            )
            self._delete_report_key(job.id, report_key)
            if not self._claim_lost(job.id, claim_token):
                self._ack_delete(entry_id)
            return
        for finding in outcome.report.findings:
            publish_event(self._client, job.id, finding, self._logger)
        done = DoneEvent(
            job_id=job.id,
            status="completed",
            verdict=outcome.report.verdict,
            risk_score=outcome.report.risk_score,
            layers_triggered=outcome.report.layers_triggered,
            completed_at=utcnow(),
            error_code=None,
        )
        publish_event(self._client, job.id, done, self._logger)
        if message.delete_raw_immediately and job.raw_object_key:
            self._delete_raw_after_terminal(job, job.raw_object_key)
        self._ack_delete(entry_id)

    def _claim_lost(self, job_id: str, claim_token: str) -> bool:
        try:
            current = self._repository.get_job(job_id)
        except Exception as exc:  # noqa: BLE001
            self._logger.error(
                "worker.claim_check_failed job_id=%s error=%s", job_id, exc
            )
            return True
        if current is None or current.deleted_at is not None:
            return False
        return (
            current.status == "processing"
            and current.worker_claim_id != claim_token
        )

    def _delete_report(self, job_id: str, claim_token: str) -> None:
        self._delete_report_key(job_id, report_object_key(job_id, claim_token))

    def _delete_report_key(self, job_id: str, report_key: str) -> None:
        try:
            self._storage.delete(report_key)
        except StorageError as exc:
            self._logger.warning(
                "worker.report_cleanup_failed job_id=%s error=%s", job_id, exc
            )

    def _delete_raw_after_terminal(self, job: JobContext, raw_key: str) -> None:
        try:
            self._storage.delete(raw_key)
        except StorageError as exc:
            self._logger.warning(
                "worker.raw_delete_failed job_id=%s error=%s", job.id, exc
            )
            return
        try:
            self._repository.clear_raw_key(job.id, raw_key)
        except Exception as exc:  # noqa: BLE001
            self._logger.error(
                "worker.raw_key_clear_failed job_id=%s error=%s", job.id, exc
            )

    def _run_job(
        self,
        job: JobContext,
        message: QueueJobMessage,
        claim_token: str,
    ) -> tuple[PipelineOutcome, str]:
        raw_key = job.raw_object_key
        if not raw_key:
            raise JobFailure("storage_error")
        try:
            input_bytes = self._storage.get(raw_key)
        except (ObjectNotFound, StorageError) as exc:
            raise JobFailure("storage_error") from exc
        if len(input_bytes) > self._config.worker_max_input_bytes:
            raise JobFailure("file_too_large")

        try:
            request = PipelineRequest(
                job_id=job.id,
                filename=job.filename,
                profile=job.profile,
                mime_type=job.mime_type,
                scan_urls=message.scan_urls,
                page_count=job.page_count,
                text_model=self._config.nebius_text_model,
                vision_model=self._config.nebius_vision_model,
            )
        except ValidationError as exc:
            raise JobFailure("parse_failed") from exc
        limits = SandboxLimits(
            cpu_seconds=self._config.sandbox_cpu_seconds,
            memory_bytes=self._config.sandbox_memory_bytes,
            file_size_bytes=self._config.sandbox_file_size_bytes,
            open_files=self._config.sandbox_open_files,
            timeout_seconds=self._config.sandbox_timeout_seconds,
        )
        try:
            outcome = run_pipeline_sandboxed(request, input_bytes, limits)
        except PipelineError as exc:
            raise JobFailure(exc.error_code) from exc

        report_key = report_object_key(job.id, claim_token)
        try:
            self._storage.put(
                report_key,
                outcome.report.model_dump_json(indent=2).encode("utf-8"),
                "application/json",
            )
        except StorageError as exc:
            raise JobFailure("storage_error") from exc
        return outcome, report_key

    def _record_failure(
        self,
        job: JobContext,
        message: QueueJobMessage,
        error_code: str,
        started: float,
        claim_token: str,
    ) -> bool:
        elapsed_ms = max(0, round((time.perf_counter() - started) * 1000))
        failed_event = ProgressEvent(
            job_id=job.id,
            layer="L1",
            label=LAYER_LABELS["L1"],
            status="failed",
            at=utcnow(),
            elapsed_ms=elapsed_ms,
            detail=error_code,
            details={
                "pages_scanned": 0,
                "invisible_spans": 0,
                "ocr_guard_candidates": 0,
            },
        )
        try:
            persisted = self._repository.fail_job(
                job.id, error_code, claim_token=claim_token
            )
        except Exception as exc:  # noqa: BLE001
            self._logger.error(
                "worker.job_fail_persist_failed job_id=%s error=%s", job.id, exc
            )
            return False
        if not persisted:
            self._logger.info(
                "worker.job_fail_skipped job_id=%s reason=not_claimable", job.id
            )
            return not self._claim_lost(job.id, claim_token)
        publish_event(self._client, job.id, failed_event, self._logger)
        if message.delete_raw_immediately and job.raw_object_key:
            self._delete_raw_after_terminal(job, job.raw_object_key)
        done = DoneEvent(
            job_id=job.id,
            status="failed",
            verdict=None,
            risk_score=None,
            layers_triggered=[],
            completed_at=utcnow(),
            error_code=error_code,
        )
        publish_event(self._client, job.id, done, self._logger)
        return True


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    config = load_config()
    client = redis.Redis.from_url(
        config.redis_url,
        socket_connect_timeout=5,
        socket_timeout=config.worker_poll_block_ms / 1000 + 5,
        health_check_interval=30,
        decode_responses=True,
    )
    if not wait_for_redis(client):
        DEFAULT_LOGGER.error("worker.redis_connect_failed")
        client.close()
        return 1
    try:
        ensure_consumer_group(client)
    except redis.RedisError as exc:
        DEFAULT_LOGGER.error("worker.group_init_failed error=%s", exc)
        client.close()
        return 1

    storage = create_storage(config, DEFAULT_LOGGER)
    repository = PostgresJobRepository(config.database_url)
    consumer = JobConsumer(client, storage, repository, config, log=DEFAULT_LOGGER)

    stop = threading.Event()

    def handle_signal(signum: int, _frame: object) -> None:
        DEFAULT_LOGGER.info("worker.signal_received signum=%d", signum)
        stop.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    DEFAULT_LOGGER.info(
        "worker.ready storage=%s consumer=%s",
        storage.backend,
        config.worker_consumer_name,
    )
    try:
        while not stop.is_set():
            try:
                consumer.poll_once(block_ms=config.worker_poll_block_ms)
            except redis.RedisError as exc:
                DEFAULT_LOGGER.warning("worker.redis_error error=%s", exc)
                recover_consumer_group(client, exc, DEFAULT_LOGGER)
                stop.wait(timeout=1.0)
            except Exception as exc:  # noqa: BLE001
                DEFAULT_LOGGER.error(
                    "worker.loop_error error=%s", type(exc).__name__
                )
                stop.wait(timeout=1.0)
    finally:
        client.close()
    DEFAULT_LOGGER.info("worker.shutdown")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
