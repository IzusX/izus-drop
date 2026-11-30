import os
import time
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Session
from app.database import get_db

chaos_router = APIRouter(tags=["System Resilience & Chaos"])


def read_sys_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except (FileNotFoundError, PermissionError, OSError):
        return ""


def parse_oom_kill_count(events_text: str) -> int:
    for line in events_text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "oom_kill":
            try:
                return int(parts[1])
            except ValueError:
                return 0
    return 0


@chaos_router.get("/health")
def system_healthcheck(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database unavailable: {exc}",
        )

    oom_adj_raw = read_sys_file("/proc/self/oom_score_adj")
    mem_curr_raw = read_sys_file("/sys/fs/cgroup/memory.current")
    mem_max_raw = read_sys_file("/sys/fs/cgroup/memory.max")
    mem_events_raw = read_sys_file("/sys/fs/cgroup/memory.events")

    mem_current_mb = round(int(mem_curr_raw) / (1024 * 1024), 2) if mem_curr_raw.isdigit() else None
    if mem_max_raw == "max":
        mem_max_mb = "unlimited"
    elif mem_max_raw.isdigit():
        mem_max_mb = round(int(mem_max_raw) / (1024 * 1024), 2)
    else:
        mem_max_mb = None

    return {
        "status": "healthy",
        "database": "connected",
        "worker_pid": os.getpid(),
        "oom_score_adj": int(oom_adj_raw) if oom_adj_raw.lstrip("-").isdigit() else None,
        "cgroup_memory_current_mb": mem_current_mb,
        "cgroup_memory_max_mb": mem_max_mb,
        "cgroup_oom_kill_count": parse_oom_kill_count(mem_events_raw),
    }


@chaos_router.post("/chaos/deadlock")
async def trigger_worker_deadlock():
    # Синхронный time.sleep блокирует Event Loop воркера намертво.
    # Воркер перестаёт слать heartbeat мастеру, и через 10с Gunicorn убивает его SIGKILL.
    time.sleep(20)
    return {"status": "survived", "worker_pid": os.getpid()}


@chaos_router.post("/chaos/oom")
def trigger_memory_explosion(size_mb: int = 60):
    # Выделяем буфер и записываем по 1 байту в каждую 4KB страницу памяти,
    # чтобы обойти ленивое выделение (Demand Paging) и реально увеличить RSS.
    size_bytes = size_mb * 1024 * 1024
    buf = bytearray(size_bytes)
    for i in range(0, size_bytes, 4096):
        buf[i] = 1
    time.sleep(5)
    return {"status": "survived", "allocated_mb": size_mb, "worker_pid": os.getpid()}
