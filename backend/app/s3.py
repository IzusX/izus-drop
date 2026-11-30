import logging
from urllib.parse import quote
import boto3
from botocore.client import Config
from botocore.exceptions import ClientError
from app.config import settings

logger = logging.getLogger("izus-drop.s3")


def get_s3_client():
    return boto3.client(
        "s3",
        endpoint_url=settings.S3_ENDPOINT,
        aws_access_key_id=settings.S3_ACCESS_KEY,
        aws_secret_access_key=settings.S3_SECRET_KEY,
        region_name=settings.S3_REGION,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
    )


def ensure_lifecycle_policy() -> None:
    """Программная настройка S3 Lifecycle: автоудаление объектов в drops/ через 7 дней."""
    client = get_s3_client()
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
        logger.info("S3 Lifecycle policy successfully applied to bucket '%s'", settings.S3_BUCKET_NAME)
    except Exception as exc:
        logger.warning("Could not apply S3 Lifecycle policy: %s", exc)


def generate_presigned_put(s3_key: str, content_type: str, expires_in: int = 600) -> str:
    client = get_s3_client()
    return client.generate_presigned_url(
        "put_object",
        Params={
            "Bucket": settings.S3_BUCKET_NAME,
            "Key": s3_key,
            "ContentType": content_type,
        },
        ExpiresIn=expires_in,
    )


def generate_presigned_get(s3_key: str, filename: str, expires_in: int = 120) -> str:
    client = get_s3_client()
    encoded_name = quote(filename)
    return client.generate_presigned_url(
        "get_object",
        Params={
            "Bucket": settings.S3_BUCKET_NAME,
            "Key": s3_key,
            "ResponseContentDisposition": f"attachment; filename*=UTF-8''{encoded_name}",
        },
        ExpiresIn=expires_in,
    )


def object_exists(s3_key: str) -> bool:
    client = get_s3_client()
    try:
        client.head_object(Bucket=settings.S3_BUCKET_NAME, Key=s3_key)
        return True
    except ClientError:
        return False


def delete_s3_object(s3_key: str) -> None:
    client = get_s3_client()
    try:
        client.delete_object(Bucket=settings.S3_BUCKET_NAME, Key=s3_key)
    except Exception as exc:
        logger.error("Failed to delete S3 object %s: %s", s3_key, exc)


def list_bucket_objects() -> dict:
    """Возвращает реальное состояние бакета S3 для аудита в админ-панели."""
    client = get_s3_client()
    objects = []
    total_bytes = 0
    try:
        paginator = client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=settings.S3_BUCKET_NAME):
            for obj in page.get("Contents", []):
                size = obj.get("Size", 0)
                total_bytes += size
                objects.append(
                    {
                        "key": obj["Key"],
                        "size": size,
                        "last_modified": obj["LastModified"].isoformat(),
                    }
                )
        return {"ok": True, "count": len(objects), "total_bytes": total_bytes, "objects": objects}
    except Exception as exc:
        logger.error("S3 list_objects_v2 failed: %s", exc)
        return {"ok": False, "error": str(exc), "count": 0, "total_bytes": 0, "objects": []}
