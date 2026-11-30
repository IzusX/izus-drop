from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DOMAIN: str
    DATABASE_URL: str
    S3_ENDPOINT: str
    S3_ACCESS_KEY: str
    S3_SECRET_KEY: str
    S3_BUCKET_NAME: str
    S3_REGION: str = "ru-central-1"
    ADMIN_USERNAME: str = "admin"
    ADMIN_PASSWORD: str
    SECRET_KEY: str
    MAX_GUEST_FILE_MB: int = 50


settings = Settings()
