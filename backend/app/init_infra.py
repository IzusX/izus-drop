import logging
from sqlalchemy import text
from app.database import Base, engine
from app.s3 import ensure_lifecycle_policy
import app.models  # noqa: F401

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("izus-drop.init")


def main():
    logger.info("Initializing PostgreSQL schema...")
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE file_records ADD COLUMN IF NOT EXISTS password_hash VARCHAR(256)"))
    logger.info("Configuring S3 Lifecycle policy...")
    ensure_lifecycle_policy()


if __name__ == "__main__":
    main()
