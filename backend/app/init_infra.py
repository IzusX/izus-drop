import logging
from sqlalchemy import text
from app.database import Base, engine
from app.storage import init_storage
import app.models  # noqa: F401

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("izus-drop.init")


def main():
    logger.info("Initializing PostgreSQL schema...")
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE file_records ADD COLUMN IF NOT EXISTS password_hash VARCHAR(256)"))
        conn.execute(text("ALTER TABLE file_records ADD COLUMN IF NOT EXISTS kind VARCHAR(16) NOT NULL DEFAULT 'file'"))
        conn.execute(text("ALTER TABLE file_records ADD COLUMN IF NOT EXISTS note_content TEXT"))
    logger.info("Initializing storage backend...")
    init_storage()


if __name__ == "__main__":
    main()
