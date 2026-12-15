"""
Database session management module.

Provides SQLAlchemy engine and session factory for database operations.
Uses SQLite as the database backend.
"""

from typing import Generator

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.logging import ids_logger

# Create SQLAlchemy engine
# SQLite-specific: check_same_thread=False allows multi-threaded access
engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False},  # Required for SQLite
    echo=settings.DEBUG,  # Log SQL queries in debug mode
    pool_pre_ping=True,  # Verify connections before use
)


def configure_sqlite(sqlite_engine: Engine) -> None:
    """
    Set up a SQLite engine for concurrent use and real transactions.

    - WAL mode, so readers don't block the writer.
    - Transactions begin when SQLAlchemy begins them. Python's sqlite3 driver
      otherwise starts them itself, only before a write, which breaks
      savepoints: one opened outside a transaction is committed on release
      and can't be rolled back with its batch. This is SQLAlchemy's
      documented fix for the pysqlite driver.
    """

    @event.listens_for(sqlite_engine, "connect")
    def on_connect(dbapi_connection, connection_record):
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()

    @event.listens_for(sqlite_engine, "begin")
    def on_begin(connection):
        connection.exec_driver_sql("BEGIN")


configure_sqlite(engine)


# Create session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    """
    Dependency that provides database session.

    Yields a database session and ensures proper cleanup after use.
    Use this as a FastAPI dependency injection.

    Yields:
        Session: SQLAlchemy database session

    Example:
        @app.get("/items")
        def get_items(db: Session = Depends(get_db)):
            return db.query(Item).all()
    """
    db = SessionLocal()
    try:
        yield db
    except Exception as e:
        ids_logger.error(f"Database session error: {e}")
        db.rollback()
        raise
    finally:
        db.close()


def get_session() -> Session:
    """
    Get a new database session directly (non-generator version).

    Use this when you need a session outside of FastAPI dependency injection,
    such as in background workers or scripts.

    Returns:
        Session: New SQLAlchemy database session

    Note:
        Remember to close the session when done!
    """
    return SessionLocal()
