from __future__ import annotations

import io
import logging
import stat
from typing import Any

import pytest
from botocore.exceptions import ClientError

from docsift_worker import storage as storage_module
from docsift_worker.config import WorkerConfig
from docsift_worker.storage import (
    InvalidObjectKey,
    LocalStorage,
    ObjectNotFound,
    R2Storage,
    StorageError,
    create_storage,
)


def test_local_storage_round_trip_permissions_and_delete(tmp_path) -> None:
    root = tmp_path / "store"
    store = LocalStorage(str(root))
    assert store.backend == "local"
    assert stat.S_IMODE(root.stat().st_mode) == 0o700

    store.put("report/job-1.json", b'{"ok":true}', "application/json")
    target = root / "report" / "job-1.json"
    assert target.read_bytes() == b'{"ok":true}'
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert store.get("report/job-1.json") == b'{"ok":true}'
    assert store.presign_get("report/job-1.json") == ""

    store.delete("report/job-1.json")
    with pytest.raises(ObjectNotFound):
        store.get("report/job-1.json")
    store.delete("report/job-1.json")


@pytest.mark.parametrize(
    "key",
    [
        "",
        "../outside",
        "/etc/passwd",
        "a/../b",
        "a//b",
        "a\\b",
        "a/./b",
    ],
)
def test_local_storage_rejects_path_traversal(tmp_path, key: str) -> None:
    store = LocalStorage(str(tmp_path / "store"))
    with pytest.raises(InvalidObjectKey):
        store.put(key, b"nope")
    with pytest.raises(InvalidObjectKey):
        store.get(key)
    with pytest.raises(InvalidObjectKey):
        store.delete(key)


class FakeBody(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.was_closed = False

    def close(self) -> None:
        self.was_closed = True
        super().close()


class FakeR2Client:
    def __init__(self) -> None:
        self.puts: list[dict[str, Any]] = []
        self.gets: list[dict[str, Any]] = []
        self.deletes: list[dict[str, Any]] = []
        self.presigns: list[dict[str, Any]] = []
        self.body = FakeBody(b"clean-bytes")
        self.get_error: Exception | None = None

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        self.puts.append(kwargs)
        return {}

    def get_object(self, **kwargs: Any) -> dict[str, Any]:
        self.gets.append(kwargs)
        if self.get_error is not None:
            raise self.get_error
        return {"Body": self.body}

    def delete_object(self, **kwargs: Any) -> dict[str, Any]:
        self.deletes.append(kwargs)
        return {}

    def generate_presigned_url(
        self, client_method: str, Params: dict[str, Any], ExpiresIn: int
    ) -> str:
        self.presigns.append(
            {"method": client_method, "params": Params, "expires": ExpiresIn}
        )
        return f"https://r2.example/{Params['Key']}?exp={ExpiresIn}"


def test_r2_storage_uses_mocked_client() -> None:
    client = FakeR2Client()
    store = R2Storage(bucket="docsift", client=client)
    assert store.backend == "r2"

    store.put("clean/job.pdf", b"clean", "application/pdf")
    assert client.puts == [
        {
            "Bucket": "docsift",
            "Key": "clean/job.pdf",
            "Body": b"clean",
            "ContentType": "application/pdf",
        }
    ]
    assert store.get("clean/job.pdf") == b"clean-bytes"
    assert client.body.was_closed is True
    store.delete("clean/job.pdf")
    assert client.deletes == [{"Bucket": "docsift", "Key": "clean/job.pdf"}]
    assert store.presign_get("clean/job.pdf", 42) == "https://r2.example/clean/job.pdf?exp=42"


def test_r2_storage_maps_not_found_and_errors() -> None:
    client = FakeR2Client()
    client.get_error = ClientError(
        {"Error": {"Code": "NoSuchKey"}, "ResponseMetadata": {"HTTPStatusCode": 404}},
        "GetObject",
    )
    store = R2Storage(bucket="docsift", client=client)
    with pytest.raises(ObjectNotFound):
        store.get("missing")

    client.get_error = ClientError(
        {"Error": {"Code": "InternalError"}}, "GetObject"
    )
    with pytest.raises(StorageError):
        store.get("broken")


def test_create_storage_defaults_to_local_with_warning(tmp_path, caplog) -> None:
    caplog.set_level(logging.INFO, logger="test.storage")
    log = logging.getLogger("test.storage")
    config = WorkerConfig(local_storage_path=str(tmp_path / "local"))
    store = create_storage(config, log)
    assert isinstance(store, LocalStorage)
    assert "storage.mode=local_fallback" in caplog.text


def test_create_storage_uses_r2_when_all_settings_present(
    monkeypatch, caplog
) -> None:
    caplog.set_level(logging.INFO, logger="test.storage")
    log = logging.getLogger("test.storage")
    calls: list[dict[str, Any]] = []

    def fake_client(service: str, **kwargs: Any) -> FakeR2Client:
        calls.append({"service": service, **kwargs})
        return FakeR2Client()

    monkeypatch.setattr(storage_module.boto3, "client", fake_client)
    config = WorkerConfig(
        r2_account_id="account-123",
        r2_access_key_id="access-key",
        r2_secret_access_key="secret-value",
        r2_bucket_name="docsift-bucket",
    )
    store = create_storage(config, log)
    assert isinstance(store, R2Storage)
    assert calls[0]["service"] == "s3"
    assert calls[0]["endpoint_url"] == "https://account-123.r2.cloudflarestorage.com"
    assert calls[0]["region_name"] == "auto"
    assert "storage.mode=r2" in caplog.text
    assert "secret-value" not in caplog.text
