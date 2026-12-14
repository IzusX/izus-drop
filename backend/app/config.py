from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DOMAIN: str
    DATABASE_URL: str
    STORAGE_BACKEND: str = "local"
    LOCAL_UPLOAD_DIR: str = "/app/uploads"

    S3_ENDPOINT: str = ""
    S3_ACCESS_KEY: str = ""
    S3_SECRET_KEY: str = ""
    S3_BUCKET_NAME: str = ""
    S3_REGION: str = "ru-central-1"

    ADMIN_USERNAME: str = "admin"
    ADMIN_PASSWORD: str
    SECRET_KEY: str

    MAX_GUEST_FILE_MB: int = 20
    MAX_GUEST_TOTAL_MB: int = 50
    MAX_USER_FILE_MB: int = 100
    MAX_USER_QUOTA_MB: int = 500
    ENABLE_CHAOS: bool = False


settings = Settings()
