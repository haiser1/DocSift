"""Object storage adapters with Cloudflare R2 and local-disk fallback parity."""

from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path
from typing import Any, Protocol

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from .config import WorkerConfig

logger = logging.getLogger("docsift.worker")


class StorageError(Exception):
    pass


class ObjectNotFound(StorageError):
    pass


class InvalidObjectKey(StorageError):
    pass


class Storage(Protocol):
    @property
    def backend(self) -> str: ...

    def put(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None: ...

    def get(self, key: str) -> bytes: ...

    def delete(self, key: str) -> None: ...

    def presign_get(self, key: str, expiry_seconds: int = 300) -> str: ...


def _validate_key(key: str) -> None:
    if not key or "\\" in key or "\x00" in key or key.startswith("/"):
        raise InvalidObjectKey(key)
    for segment in key.split("/"):
        if segment in ("", ".", ".."):
            raise InvalidObjectKey(key)


class LocalStorage:
    def __init__(self, root: str) -> None:
        if not root.strip():
            raise ValueError("local storage path is empty")
        self._root = Path(root).resolve()
        self._root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self._root, 0o700)

    @property
    def backend(self) -> str:
        return "local"

    def _resolve(self, key: str) -> Path:
        _validate_key(key)
        target = (self._root / key).resolve(strict=False)
        if target == self._root or self._root not in target.parents:
            raise InvalidObjectKey(key)
        return target

    def put(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        del content_type
        target = self._resolve(key)
        parent = target.parent
        try:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, tmp_name = tempfile.mkstemp(dir=parent, prefix=".tmp-")
        except OSError as exc:
            raise StorageError("create local object") from exc
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, target)
        except OSError as exc:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise StorageError("write local object") from exc

    def get(self, key: str) -> bytes:
        target = self._resolve(key)
        try:
            return target.read_bytes()
        except FileNotFoundError as exc:
            raise ObjectNotFound(key) from exc
        except OSError as exc:
            raise StorageError("read local object") from exc

    def delete(self, key: str) -> None:
        target = self._resolve(key)
        try:
            target.unlink()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise StorageError("delete local object") from exc

    def presign_get(self, key: str, expiry_seconds: int = 300) -> str:
        if expiry_seconds <= 0:
            raise ValueError("presign expiry must be positive")
        self._resolve(key)
        return ""


class R2Storage:
    def __init__(
        self,
        *,
        bucket: str,
        account_id: str = "",
        access_key_id: str = "",
        secret_access_key: str = "",
        client: Any | None = None,
    ) -> None:
        bucket = bucket.strip()
        if not bucket:
            raise ValueError("R2 bucket is required")
        if client is None:
            if not (
                account_id.strip()
                and access_key_id.strip()
                and secret_access_key.strip()
            ):
                raise ValueError("all R2 settings are required to use Cloudflare R2")
            client = boto3.client(
                "s3",
                endpoint_url=f"https://{account_id.strip()}.r2.cloudflarestorage.com",
                region_name="auto",
                aws_access_key_id=access_key_id.strip(),
                aws_secret_access_key=secret_access_key.strip(),
                config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
            )
        self._client = client
        self._bucket = bucket

    @property
    def backend(self) -> str:
        return "r2"

    @staticmethod
    def _not_found(exc: ClientError) -> bool:
        error = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return error.get("Code") in {"NoSuchKey", "NotFound", "404"} or status == 404

    def put(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        try:
            self._client.put_object(
                Bucket=self._bucket,
                Key=key,
                Body=data,
                ContentType=content_type,
            )
        except (ClientError, BotoCoreError) as exc:
            raise StorageError("put R2 object") from exc

    def get(self, key: str) -> bytes:
        try:
            response = self._client.get_object(Bucket=self._bucket, Key=key)
        except ClientError as exc:
            if self._not_found(exc):
                raise ObjectNotFound(key) from exc
            raise StorageError("get R2 object") from exc
        except BotoCoreError as exc:
            raise StorageError("get R2 object") from exc
        body = response["Body"]
        try:
            return body.read()
        except (OSError, AttributeError) as exc:
            raise StorageError("read R2 object") from exc
        finally:
            close = getattr(body, "close", None)
            if close is not None:
                close()

    def delete(self, key: str) -> None:
        try:
            self._client.delete_object(Bucket=self._bucket, Key=key)
        except ClientError as exc:
            if self._not_found(exc):
                return
            raise StorageError("delete R2 object") from exc
        except BotoCoreError as exc:
            raise StorageError("delete R2 object") from exc

    def presign_get(self, key: str, expiry_seconds: int = 300) -> str:
        if expiry_seconds <= 0:
            raise ValueError("presign expiry must be positive")
        try:
            url = self._client.generate_presigned_url(
                "get_object",
                Params={"Bucket": self._bucket, "Key": key},
                ExpiresIn=expiry_seconds,
            )
        except (ClientError, BotoCoreError) as exc:
            raise StorageError("presign R2 object") from exc
        return str(url)


def create_storage(config: WorkerConfig, log: logging.Logger | None = None) -> Storage:
    active_logger = log or logger
    if config.use_r2:
        store = R2Storage(
            bucket=config.r2_bucket_name,
            account_id=config.r2_account_id,
            access_key_id=config.r2_access_key_id,
            secret_access_key=config.r2_secret_access_key,
        )
        active_logger.info("storage.mode=r2 bucket=%s", config.r2_bucket_name.strip())
        return store
    active_logger.warning(
        "storage.mode=local_fallback reason=missing_R2_env path=%s",
        config.local_storage_path,
    )
    return LocalStorage(config.local_storage_path)
