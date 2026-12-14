import hashlib
import hmac
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import boto3
from botocore.client import Config
from botocore.exceptions import ClientError

from app.config import settings

logger = logging.getLogger("izus-drop.storage")


def sign_local_token(action: str, file_id: str, ttl_seconds: int = 600) -> str:
    exp = int(time.time()) + ttl_seconds
    payload = f"{action}:{file_id}:{exp}"
    sig = hmac.new(settings.SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def verify_local_token(action: str, file_id: str, token: str) -> bool:
    if not token or "." not in token:
        return False
    exp_str, sig = token.split(".", 1)
    try:
        if int(exp_str) < int(time.time()):
            return False
    except ValueError:
        return False
    payload = f"{action}:{file_id}:{exp_str}"
    expected = hmac.new(settings.SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def get_local_path(storage_key: str) -> Path:
    base = Path(settings.LOCAL_UPLOAD_DIR).resolve()
    target = (base / storage_key).resolve()
    if not str(target).startswith(str(base)):
        raise ValueError("Invalid storage path")
    return target


def _get_s3_client():
    return boto3.client(
        "s3",
        endpoint_url=settings.S3_ENDPOINT,
        aws_access_key_id=settings.S3_ACCESS_KEY,
        aws_secret_access_key=settings.S3_SECRET_KEY,
        region_name=settings.S3_REGION,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
    )


def init_storage() -> None:
    if settings.STORAGE_BACKEND == "s3":
        client = _get_s3_client()
        try:
            client.put_bucket_lifecycle_configuration(
                Bucket=settings.S3_BUCKET_NAME,
                LifecycleConfiguration={
                    "Rules": [
                        {
                            "ID": "auto-expire-drops-7d",
                            "Filter": {"Prefix": "drops/"},
                            "Status": "Enabled",
                            "Expiration": {"Days": 7},
                        }
                    ]
                },
            )
            logger.info("S3 Lifecycle policy applied to '%s'", settings.S3_BUCKET_NAME)
        except Exception as exc:
            logger.warning("Could not apply S3 Lifecycle policy: %s", exc)
    else:
        os.makedirs(settings.LOCAL_UPLOAD_DIR, exist_ok=True)
        logger.info("Local storage initialized at '%s'", settings.LOCAL_UPLOAD_DIR)


def generate_upload_url(file_id: str, storage_key: str, content_type: str, expires_in: int = 600) -> str:
    if settings.STORAGE_BACKEND == "s3":
        client = _get_s3_client()
        return client.generate_presigned_url(
            "put_object",
            Params={"Bucket": settings.S3_BUCKET_NAME, "Key": storage_key, "ContentType": content_type},
            ExpiresIn=expires_in,
        )
    token = sign_local_token("upload", file_id, ttl_seconds=expires_in)
    return f"/api/files/{file_id}/upload?token={token}"


def generate_download_url(
    file_id: str, storage_key: str, filename: str, inline: bool = False, expires_in: int = 120
) -> str:
    if settings.STORAGE_BACKEND == "s3":
        client = _get_s3_client()
        encoded_name = quote(filename)
        disp = "inline" if inline else "attachment"
        return client.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": settings.S3_BUCKET_NAME,
                "Key": storage_key,
                "ResponseContentDisposition": f"{disp}; filename*=UTF-8''{encoded_name}",
            },
            ExpiresIn=expires_in,
        )
    token = sign_local_token("download", file_id, ttl_seconds=expires_in)
    inline_flag = "1" if inline else "0"
    return f"/api/files/{file_id}/raw?token={token}&inline={inline_flag}"


def object_exists(storage_key: str) -> bool:
    if settings.STORAGE_BACKEND == "s3":
        client = _get_s3_client()
        try:
            client.head_object(Bucket=settings.S3_BUCKET_NAME, Key=storage_key)
            return True
        except ClientError:
            return False
    return get_local_path(storage_key).is_file()


def delete_stored_object(storage_key: str) -> None:
    if settings.STORAGE_BACKEND == "s3":
        try:
            _get_s3_client().delete_object(Bucket=settings.S3_BUCKET_NAME, Key=storage_key)
        except Exception as exc:
            logger.error("Failed to delete S3 object %s: %s", storage_key, exc)
        return

    try:
        path = get_local_path(storage_key)
        if path.is_file():
            path.unlink()
        parent = path.parent
        base = Path(settings.LOCAL_UPLOAD_DIR).resolve()
        while parent != base and parent.exists():
            try:
                parent.rmdir()
                parent = parent.parent
            except OSError:
                break
    except Exception as exc:
        logger.error("Failed to delete local file %s: %s", storage_key, exc)


def audit_storage() -> dict:
    if settings.STORAGE_BACKEND == "s3":
        client = _get_s3_client()
        objects = []
        total_bytes = 0
        try:
            paginator = client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=settings.S3_BUCKET_NAME):
                for obj in page.get("Contents", []):
                    size = obj.get("Size", 0)
                    total_bytes += size
                    objects.append(
                        {"key": obj["Key"], "size": size, "last_modified": obj["LastModified"].isoformat()}
                    )
            return {"ok": True, "count": len(objects), "total_bytes": total_bytes, "objects": objects}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "count": 0, "total_bytes": 0, "objects": []}

    base = Path(settings.LOCAL_UPLOAD_DIR).resolve()
    objects = []
    total_bytes = 0
    if base.exists():
        for root, _, files in os.walk(base):
            for fname in files:
                fpath = Path(root) / fname
                rel = str(fpath.relative_to(base))
                stat = fpath.stat()
                total_bytes += stat.st_size
                objects.append(
                    {
                        "key": rel,
                        "size": stat.st_size,
                        "last_modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                    }
                )
    return {"ok": True, "count": len(objects), "total_bytes": total_bytes, "objects": objects}
