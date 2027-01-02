from __future__ import annotations

import redis

from docsift_worker.config import DEFAULT_REDIS_URL, load_config
from docsift_worker.main import ensure_consumer_group, wait_for_redis


def test_load_config_default(monkeypatch) -> None:
    monkeypatch.delenv("REDIS_URL", raising=False)
    assert load_config().redis_url == DEFAULT_REDIS_URL


def test_load_config_override(monkeypatch) -> None:
    monkeypatch.setenv("REDIS_URL", "redis://redis.internal:6380/1")
    assert load_config().redis_url == "redis://redis.internal:6380/1"


def test_use_r2_requires_every_setting(monkeypatch) -> None:
    for name in (
        "R2_ACCOUNT_ID",
        "R2_ACCESS_KEY_ID",
        "R2_SECRET_ACCESS_KEY",
        "R2_BUCKET_NAME",
    ):
        monkeypatch.delenv(name, raising=False)
    assert load_config().use_r2 is False
    monkeypatch.setenv("R2_ACCOUNT_ID", "account")
    monkeypatch.setenv("R2_ACCESS_KEY_ID", "key")
    monkeypatch.setenv("R2_SECRET_ACCESS_KEY", "secret")
    assert load_config().use_r2 is False
    monkeypatch.setenv("R2_BUCKET_NAME", "bucket")
    assert load_config().use_r2 is True


class FakeRedis:
    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.calls = 0

    def ping(self) -> bool:
        self.calls += 1
        if self.failures > 0:
            self.failures -= 1
            raise redis.RedisError("redis down")
        return True


def test_wait_for_redis_retries_until_ready() -> None:
    client = FakeRedis(failures=2)
    assert wait_for_redis(client, attempts=3, delay=0) is True
    assert client.calls == 3


def test_wait_for_redis_gives_up() -> None:
    client = FakeRedis(failures=5)
    assert wait_for_redis(client, attempts=2, delay=0) is False
    assert client.calls == 2


class FakeGroupRedis:
    def __init__(self, error: redis.ResponseError | None = None) -> None:
        self.error = error
        self.calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def xgroup_create(self, *args: object, **kwargs: object) -> None:
        self.calls.append((args, kwargs))
        if self.error is not None:
            raise self.error


def test_ensure_consumer_group_creates_and_ignores_busygroup() -> None:
    created = FakeGroupRedis()
    ensure_consumer_group(created)  # type: ignore[arg-type]
    assert created.calls[0][1] == {"id": "0", "mkstream": True}

    busy = FakeGroupRedis(redis.ResponseError("BUSYGROUP Consumer Group name already exists"))
    ensure_consumer_group(busy)  # type: ignore[arg-type]
    assert len(busy.calls) == 1
