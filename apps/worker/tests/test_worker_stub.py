from __future__ import annotations

import redis

from app.config import DEFAULT_REDIS_URL, load_config
from app.main import wait_for_redis


def test_load_config_default(monkeypatch) -> None:
    monkeypatch.delenv("REDIS_URL", raising=False)
    assert load_config().redis_url == DEFAULT_REDIS_URL


def test_load_config_override(monkeypatch) -> None:
    monkeypatch.setenv("REDIS_URL", "redis://redis.internal:6380/1")
    assert load_config().redis_url == "redis://redis.internal:6380/1"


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
