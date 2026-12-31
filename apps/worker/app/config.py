"""Runtime configuration for the DocSift worker."""

from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_REDIS_URL = "redis://localhost:6379/0"


@dataclass(frozen=True)
class WorkerConfig:
    redis_url: str


def load_config() -> WorkerConfig:
    redis_url = os.environ.get("REDIS_URL", "").strip() or DEFAULT_REDIS_URL
    return WorkerConfig(redis_url=redis_url)
