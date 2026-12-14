import asyncio
import fcntl
import hashlib
import hmac
import logging
import re
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Cookie, Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.chaos import chaos_router, health_router
from app.config import settings
from app.database import SessionLocal, get_db
from app.models import FileRecord
from app.storage import (
    audit_storage,
    delete_stored_object,
    generate_download_url,
    generate_upload_url,
    get_local_path,
    object_exists,
    verify_local_token,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("izus-drop")

STATIC_DIR = Path(__file__).parent / "static"
ADMIN_COOKIE_NAME = "izus_admin_session"


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected_hex = stored_hash.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except ValueError:
        return False


def create_admin_token(username: str, ttl_seconds: int = 86400) -> str:
    exp = int(time.time()) + ttl_seconds
    payload = f"{username}:{exp}"
    sig = hmac.new(settings.SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_admin_token(token: str | None) -> str | None:
    if not token:
        return None
    parts = token.split(":")
    if len(parts) != 3:
        return None
    username, exp_str, sig = parts
    try:
        if int(exp_str) < int(time.time()):
            return None
    except ValueError:
        return None
    payload = f"{username}:{exp_str}"
    expected_sig = hmac.new(settings.SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if hmac.compare_digest(sig, expected_sig):
        return username
    return None


def require_admin(izus_admin_session: str | None = Cookie(default=None)):
    user = verify_admin_token(izus_admin_session)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Требуется авторизация администратора")
    return user


def run_cleanup_cycle(db: Session, include_grace: bool = True) -> int:
    now = datetime.now(timezone.utc)
    grace_cutoff = now - timedelta(minutes=3) if include_grace else now

    expired_files = (
        db.query(FileRecord)
        .filter(
            (
                (FileRecord.status.in_(["ready", "pending"]))
                & (FileRecord.expires_at < now)
            )
            | (
                (FileRecord.status == "consumed")
                & (FileRecord.consumed_at < grace_cutoff)
            )
        )
        .all()
    )
    for record in expired_files:
        if record.kind == "file":
            delete_stored_object(record.s3_key)
        else:
            record.note_content = None
        record.status = "deleted"
    if expired_files:
        db.commit()
    return len(expired_files)


async def cleanup_worker():
    lock_file = open("/tmp/izus_cleanup.lock", "w")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock_file.close()
        return

    logger.info("Cleanup worker leader lock acquired")
    while True:
        try:
            await asyncio.sleep(60)
            db = SessionLocal()
            try:
                cleaned = run_cleanup_cycle(db, include_grace=True)
                if cleaned:
                    logger.info("Cleaned up %d expired/consumed records", cleaned)
            finally:
                db.close()
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("Cleanup worker error: %s", exc)
    lock_file.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(cleanup_worker())
    yield
    task.cancel()


app = FastAPI(title="IzusDrop Cloud Storage Service", lifespan=lifespan)
app.include_router(health_router)
if settings.ENABLE_CHAOS:
    app.include_router(chaos_router)


class InitUploadRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=255)
    file_size: int = Field(..., gt=0)
    content_type: str = Field(default="application/octet-stream", max_length=128)
    ttl_hours: int = Field(default=24, ge=1, le=168)
    max_downloads: int = Field(default=1, ge=0, le=100)
    password: str | None = Field(default=None, max_length=128)


class CreateNoteRequest(BaseModel):
    title: str = Field(default="Заметка", min_length=1, max_length=120)
    content: str = Field(..., min_length=1, max_length=1_000_000)
    ttl_hours: int = Field(default=24, ge=1, le=168)
    max_downloads: int = Field(default=1, ge=0, le=100)
    password: str | None = Field(default=None, max_length=128)


class DownloadRequest(BaseModel):
    password: str | None = None
    preview: bool = False


class AdminLoginRequest(BaseModel):
    username: str
    password: str


@app.get("/")
def serve_index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/d/{file_id}")
def serve_download_page(file_id: str):
    return FileResponse(STATIC_DIR / "download.html")


@app.get("/admin")
def serve_admin_page():
    return FileResponse(STATIC_DIR / "admin.html")


@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    active_count = db.query(func.count(FileRecord.id)).filter(FileRecord.status == "ready").scalar() or 0
    total_downloads = db.query(func.sum(FileRecord.download_count)).scalar() or 0
    active_bytes = (
        db.query(func.sum(FileRecord.file_size)).filter(FileRecord.status == "ready").scalar() or 0
    )
    return {
        "active_files": active_count,
        "total_downloads": int(total_downloads),
        "active_bytes": int(active_bytes),
        "max_guest_file_mb": settings.MAX_GUEST_FILE_MB,
        "storage_backend": settings.STORAGE_BACKEND,
    }


@app.post("/api/notes/init")
def create_note(payload: CreateNoteRequest, db: Session = Depends(get_db)):
    expires_at = datetime.now(timezone.utc) + timedelta(hours=payload.ttl_hours)
    pw_hash = hash_password(payload.password) if payload.password and payload.password.strip() else None
    note_bytes = len(payload.content.encode("utf-8"))

    record = FileRecord(
        kind="note",
        original_filename=payload.title.strip() or "Заметка",
        s3_key=f"notes/{uuid.uuid4().hex}",
        file_size=note_bytes,
        content_type="text/plain; charset=utf-8",
        note_content=payload.content,
        password_hash=pw_hash,
        status="ready",
        max_downloads=payload.max_downloads,
        expires_at=expires_at,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "file_id": record.id,
        "share_url": f"https://{settings.DOMAIN}/d/{record.id}",
        "expires_at": record.expires_at.isoformat(),
    }


@app.post("/api/files/init")
def init_upload(payload: InitUploadRequest, db: Session = Depends(get_db)):
    max_bytes = settings.MAX_GUEST_FILE_MB * 1024 * 1024
    if payload.file_size > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Превышен лимит загрузки ({settings.MAX_GUEST_FILE_MB} МБ)",
        )

    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", payload.filename)
    if not safe_name:
        safe_name = "file.bin"

    storage_key = f"drops/{uuid.uuid4().hex}/{safe_name}"
    expires_at = datetime.now(timezone.utc) + timedelta(hours=payload.ttl_hours)
    pw_hash = hash_password(payload.password) if payload.password and payload.password.strip() else None

    record = FileRecord(
        kind="file",
        original_filename=payload.filename,
        s3_key=storage_key,
        file_size=payload.file_size,
        content_type=payload.content_type or "application/octet-stream",
        password_hash=pw_hash,
        status="pending",
        max_downloads=payload.max_downloads,
        expires_at=expires_at,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    upload_url = generate_upload_url(record.id, storage_key, record.content_type)
    return {
        "file_id": record.id,
        "upload_url": upload_url,
        "content_type": record.content_type,
        "expires_at": record.expires_at.isoformat(),
    }


@app.put("/api/files/{file_id}/upload")
async def upload_local_file(file_id: str, request: Request, token: str = Query(...), db: Session = Depends(get_db)):
    if settings.STORAGE_BACKEND != "local":
        raise HTTPException(status_code=400, detail="Local upload is disabled in S3 mode")
    if not verify_local_token("upload", file_id, token):
        raise HTTPException(status_code=403, detail="Недействительный или просроченный токен загрузки")

    record = db.query(FileRecord).filter(FileRecord.id == file_id).first()
    if not record or record.status != "pending":
        raise HTTPException(status_code=404, detail="Запись не найдена")

    max_bytes = settings.MAX_GUEST_FILE_MB * 1024 * 1024
    target_path = get_local_path(record.s3_key)
    target_path.parent.mkdir(parents=True, exist_ok=True)

    written = 0
    try:
        with open(target_path, "wb") as f:
            async for chunk in request.stream():
                written += len(chunk)
                if written > max_bytes:
                    raise HTTPException(status_code=413, detail="Превышен допустимый размер файла")
                await asyncio.to_thread(f.write, chunk)
    except Exception:
        if target_path.exists():
            target_path.unlink()
        raise

    record.file_size = written
    db.commit()
    return {"status": "uploaded", "bytes": written}


@app.post("/api/files/{file_id}/confirm")
def confirm_upload(file_id: str, db: Session = Depends(get_db)):
    record = db.query(FileRecord).filter(FileRecord.id == file_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Record not found")

    if not object_exists(record.s3_key):
        raise HTTPException(status_code=400, detail="Файл не найден в хранилище")

    record.status = "ready"
    db.commit()

    return {
        "file_id": record.id,
        "share_url": f"https://{settings.DOMAIN}/d/{record.id}",
        "expires_at": record.expires_at.isoformat(),
    }


@app.get("/api/files/{file_id}")
def get_file_info(file_id: str, db: Session = Depends(get_db)):
    record = db.query(FileRecord).filter(FileRecord.id == file_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Объект не найден")

    now = datetime.now(timezone.utc)
    if record.status != "ready" or record.expires_at < now:
        raise HTTPException(status_code=410, detail="Срок действия истёк или объект был уничтожен")

    remaining = None
    if record.max_downloads > 0:
        remaining = max(0, record.max_downloads - record.download_count)

    return {
        "file_id": record.id,
        "kind": record.kind,
        "filename": record.original_filename,
        "file_size": record.file_size,
        "content_type": record.content_type,
        "is_protected": bool(record.password_hash),
        "max_downloads": record.max_downloads,
        "download_count": record.download_count,
        "remaining_downloads": remaining,
        "expires_at": record.expires_at.isoformat(),
    }


@app.post("/api/files/{file_id}/download")
def request_download(file_id: str, payload: DownloadRequest | None = None, db: Session = Depends(get_db)):
    record = db.query(FileRecord).filter(FileRecord.id == file_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Объект не найден")

    now = datetime.now(timezone.utc)
    if record.status != "ready" or record.expires_at < now:
        raise HTTPException(status_code=410, detail="Объект уже недоступен или уничтожен")

    if record.password_hash:
        provided_pw = payload.password if payload and payload.password else ""
        if not verify_password(provided_pw, record.password_hash):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный пароль")

    record.download_count += 1
    is_last = record.max_downloads > 0 and record.download_count >= record.max_downloads
    if is_last:
        record.status = "consumed"
        record.consumed_at = now

    if record.kind == "note":
        note_text = record.note_content
        if is_last:
            record.note_content = None
        db.commit()
        return {
            "kind": "note",
            "filename": record.original_filename,
            "note_content": note_text,
            "burned": is_last,
        }

    db.commit()
    inline = bool(payload and payload.preview)
    download_url = generate_download_url(
        record.id, record.s3_key, record.original_filename, inline=inline, expires_in=120
    )
    return {
        "kind": "file",
        "download_url": download_url,
        "burned": is_last,
    }


@app.get("/api/files/{file_id}/raw")
def download_local_file(
    file_id: str, token: str = Query(...), inline: int = Query(default=0), db: Session = Depends(get_db)
):
    if settings.STORAGE_BACKEND != "local":
        raise HTTPException(status_code=400, detail="Local download disabled in S3 mode")
    if not verify_local_token("download", file_id, token):
        raise HTTPException(status_code=403, detail="Ссылка устарела")

    record = db.query(FileRecord).filter(FileRecord.id == file_id).first()
    if not record or record.kind != "file":
        raise HTTPException(status_code=404, detail="Файл не найден")

    path = get_local_path(record.s3_key)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Файл отсутствует на диске")

    disp = "inline" if inline == 1 else "attachment"
    return FileResponse(
        path=path,
        media_type=record.content_type or "application/octet-stream",
        filename=record.original_filename,
        content_disposition_type=disp,
    )


@app.delete("/api/files/{file_id}")
def delete_file(file_id: str, db: Session = Depends(get_db)):
    record = db.query(FileRecord).filter(FileRecord.id == file_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Запись не найдена")

    if record.kind == "file":
        delete_stored_object(record.s3_key)
    else:
        record.note_content = None
    record.status = "deleted"
    db.commit()
    return {"status": "deleted"}


# --- Admin API ---

@app.post("/api/admin/login")
def admin_login(payload: AdminLoginRequest, response: Response):
    user_ok = hmac.compare_digest(payload.username, settings.ADMIN_USERNAME)
    pass_ok = hmac.compare_digest(payload.password, settings.ADMIN_PASSWORD)
    if not (user_ok and pass_ok):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный логин или пароль")

    token = create_admin_token(payload.username)
    response.set_cookie(
        key=ADMIN_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=86400,
    )
    return {"status": "ok", "username": payload.username}


@app.post("/api/admin/logout")
def admin_logout(response: Response):
    response.delete_cookie(ADMIN_COOKIE_NAME)
    return {"status": "ok"}


@app.get("/api/admin/overview")
def admin_overview(admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    records = db.query(FileRecord).order_by(FileRecord.created_at.desc()).limit(100).all()
    storage_audit = audit_storage()

    db_active_keys = {
        r.s3_key for r in records if r.kind == "file" and r.status in ("ready", "pending", "consumed")
    }
    stored_keys = {obj["key"] for obj in storage_audit.get("objects", [])}
    orphaned_keys = sorted(stored_keys - db_active_keys)

    return {
        "admin": admin,
        "config": {
            "storage_backend": settings.STORAGE_BACKEND,
            "bucket": settings.S3_BUCKET_NAME if settings.STORAGE_BACKEND == "s3" else settings.LOCAL_UPLOAD_DIR,
            "max_guest_file_mb": settings.MAX_GUEST_FILE_MB,
            "chaos_enabled": settings.ENABLE_CHAOS,
        },
        "s3_audit": {
            "ok": storage_audit["ok"],
            "object_count": storage_audit["count"],
            "total_bytes": storage_audit["total_bytes"],
            "orphaned_count": len(orphaned_keys),
            "orphaned_keys": orphaned_keys,
        },
        "files": [
            {
                "id": r.id,
                "kind": r.kind,
                "filename": r.original_filename,
                "s3_key": r.s3_key,
                "file_size": r.file_size,
                "status": r.status,
                "is_protected": bool(r.password_hash),
                "download_count": r.download_count,
                "max_downloads": r.max_downloads,
                "expires_at": r.expires_at.isoformat(),
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in records
        ],
    }


@app.post("/api/admin/cleanup")
def admin_trigger_cleanup(admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    cleaned_db = run_cleanup_cycle(db, include_grace=False)
    storage_audit = audit_storage()
    active_keys = {
        r.s3_key
        for r in db.query(FileRecord)
        .filter(FileRecord.kind == "file", FileRecord.status.in_(["ready", "pending", "consumed"]))
        .all()
    }
    orphans_deleted = 0
    for obj in storage_audit.get("objects", []):
        if obj["key"] not in active_keys:
            delete_stored_object(obj["key"])
            orphans_deleted += 1

    return {"cleaned_records": cleaned_db, "orphans_deleted": orphans_deleted}


@app.delete("/api/admin/files/{file_id}")
def admin_delete_file(file_id: str, admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    record = db.query(FileRecord).filter(FileRecord.id == file_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Запись не найдена")
    if record.kind == "file":
        delete_stored_object(record.s3_key)
    else:
        record.note_content = None
    record.status = "deleted"
    db.commit()
    return {"status": "deleted"}
