"""DocSift sanitizer worker entrypoint.

Phase 1 placeholder: verifies Redis connectivity and waits for shutdown signals.
The isolated sanitizer pipeline and queue consumer land in Phase 2.
"""

from __future__ import annotations

import logging
import signal
import threading
import time

import redis

from app.config import load_config

logger = logging.getLogger("docsift.worker")


def wait_for_redis(client: redis.Redis, attempts: int = 30, delay: float = 2.0) -> bool:
    for attempt in range(1, attempts + 1):
        try:
            client.ping()
            return True
        except redis.RedisError as exc:
            logger.warning("worker.redis_unavailable attempt=%d error=%s", attempt, exc)
            if attempt < attempts:
                time.sleep(delay)
    return False


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    config = load_config()
    client = redis.Redis.from_url(
        config.redis_url,
        socket_connect_timeout=5,
        socket_timeout=5,
        health_check_interval=30,
    )
    if not wait_for_redis(client):
        logger.error("worker.redis_connect_failed")
        return 1

    stop = threading.Event()

    def handle_signal(signum: int, _frame: object) -> None:
        logger.info("worker.signal_received signum=%d", signum)
        stop.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    logger.info("worker.ready mode=phase1_placeholder")
    while not stop.wait(timeout=30.0):
        try:
            client.ping()
        except redis.RedisError as exc:
            logger.warning("worker.redis_ping_failed error=%s", exc)
    logger.info("worker.shutdown")
    client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
