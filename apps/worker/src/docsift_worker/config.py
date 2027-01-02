"""Runtime configuration for the DocSift worker."""

from __future__ import annotations

import os
import socket

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_REDIS_URL = "redis://localhost:6379/0"
DEFAULT_DATABASE_URL = "postgres://docsift:docsift@localhost:5432/docsift?sslmode=disable"
DEFAULT_LOCAL_STORAGE_PATH = "/data/docsift-storage"
DEFAULT_NEBIUS_BASE_URL = "https://api.tokenfactory.nebius.com/v1/"
DEFAULT_TEXT_MODEL = "nvidia/Nemotron-3_5-Lightning"
DEFAULT_VISION_MODEL = "nvidia/Nemotron-3.5-Super-VL"


def _default_consumer_name() -> str:
    return f"worker-{socket.gethostname()}-{os.getpid()}"


class WorkerConfig(BaseSettings):
    model_config = SettingsConfigDict(case_sensitive=False, extra="ignore")

    database_url: str = DEFAULT_DATABASE_URL
    redis_url: str = DEFAULT_REDIS_URL
    local_storage_path: str = DEFAULT_LOCAL_STORAGE_PATH

    r2_account_id: str = ""
    r2_access_key_id: str = ""
    r2_secret_access_key: str = ""
    r2_bucket_name: str = ""

    nebius_api_key: str = ""
    nebius_base_url: str = DEFAULT_NEBIUS_BASE_URL
    nebius_text_model: str = DEFAULT_TEXT_MODEL
    nebius_vision_model: str = DEFAULT_VISION_MODEL
    tavily_api_key: str = ""
    composio_api_key: str = ""

    worker_consumer_name: str = Field(default_factory=_default_consumer_name)
    worker_claim_idle_ms: int = Field(default=300_000, ge=1)
    worker_poll_block_ms: int = Field(default=5_000, ge=0)
    worker_max_input_bytes: int = Field(default=25 * 1024 * 1024, ge=1)

    sandbox_cpu_seconds: int = Field(default=10, ge=1)
    sandbox_memory_bytes: int = Field(default=512 * 1024 * 1024, ge=1)
    sandbox_file_size_bytes: int = Field(default=16 * 1024 * 1024, ge=1)
    sandbox_open_files: int = Field(default=64, ge=1)
    sandbox_timeout_seconds: float = Field(default=15.0, gt=0)

    @property
    def use_r2(self) -> bool:
        values = (
            self.r2_account_id,
            self.r2_access_key_id,
            self.r2_secret_access_key,
            self.r2_bucket_name,
        )
        return all(value.strip() for value in values)


def load_config() -> WorkerConfig:
    return WorkerConfig()
