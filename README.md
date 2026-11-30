# IzusDrop — Cloud-Native File Drop Service

Защищённый сервис временного обмена файлами на базе **Cloud.ru Evolution** (VPC, Compute, Object Storage S3) с автоматическим HTTPS, отказоустойчивостью на уровне ядра Linux (`cgroups v2`) и CI/CD-доставкой.

## Архитектура

```text
Пользователь (Браузер)
   │
   ├── (1) HTTPS (TLS 1.3) ──► Caddy (Reverse Proxy + Let's Encrypt)
   │                                 │  [proxy_net]
   │                                 ▼
   │                           FastAPI (Gunicorn x3, Non-root, cgroups v2)
   │                                 │  [backend_net: internal=true]
   │                                 ▼
   │                           PostgreSQL 16 (Persistent Host Volume)
   │
   └── (2) Direct PUT / GET (Presigned URLs) ──► Cloud.ru S3 (CORS + Lifecycle 7d)
```

## Ключевые инженерные решения

1. **Zero-Load Proxy (Разделение Control Plane и Data Plane):**
   Файлы не проходят через оперативную память или диск сервера. Бэкенд генерирует подписанные S3-ссылки (`s3v4`), после чего браузер загружает и скачивает файлы напрямую в приватный бакет `izus-drop-vault`.
2. **API-first S3 Lifecycle:**
   При инициализации сервиса `init_infra.py` программно настраивает политику бакета через `put_bucket_lifecycle_configuration` (автоудаление объектов в `drops/` через 7 дней).
3. **Self-hosted PostgreSQL vs Managed DBaaS:**
   * В проекте применён Self-hosted PostgreSQL 16 в изолированной внутренней сети (`internal: true` — без доступа в интернет и проброса порта 5432 на хост). Данные вынесены на диск хоста (`./data/postgres`), что гарантирует их сохранность при пересоздании контейнера.
   * При росте нагрузки и необходимости SLA/HA (репликация, автобекапы) переход на **Managed PostgreSQL** выполняется заменой одной переменной `DATABASE_URL`.
4. **Отказоустойчивость на уровне Linux (`cgroups v2` & Watchdog):**
   * **Gunicorn** с 3 воркерами `UvicornWorker`, принудительным убийством зависших процессов через 10 секунд (`-t 10`) и ротацией памяти (`--max-requests 1000 --max-requests-jitter 100`).
   * **Защита от зомби-процессов:** `init: true` (`tini` на PID 1).
   * **Изоляция ресурсов:** `cpus: 1.0`, `pids_limit: 64` (защита от fork-бомб), жёсткий лимит `mem_limit: 226m` с отключённым свопингом (`memswap_limit: 226m`).
   * **Приоритеты OOM Killer:** `oom_score_adj: -500` для PostgreSQL (защита БД) и `+500` для бэкенда.
   * **Интроспекция ядра без `psutil`:** эндпоинт `/health` читает метрики напрямую из `/proc/self/oom_score_adj` и `/sys/fs/cgroup/memory.*`.
5. **Безопасность и управление (Governance):**
   * Защита ссылок паролем (PBKDF2-SHA256), режим «сжечь после скачивания», лимит гостевой загрузки (`MAX_GUEST_FILE_MB=50`).
   * Панель администратора (`/admin`) с HMAC-сессией и живым аудитом расхождений **PostgreSQL $\leftrightarrow$ S3** (`list_objects_v2`).
