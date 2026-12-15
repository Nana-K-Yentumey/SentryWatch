"""Tests for the SQLite engine set-up the app uses."""

from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.database.session import configure_sqlite


def engine_on(path: Path):
    engine = create_engine(f"sqlite:///{path}")
    configure_sqlite(engine)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE notes (body TEXT)"))
    return engine


def rows(engine) -> list[str]:
    with engine.connect() as connection:
        return [r[0] for r in connection.execute(text("SELECT body FROM notes"))]


class TestConfigureSqlite:
    def test_a_released_savepoint_is_undone_with_its_transaction(self, tmp_path):
        engine = engine_on(tmp_path / "t.db")
        with Session(engine) as db:
            savepoint = db.begin_nested()
            db.execute(text("INSERT INTO notes VALUES ('kept only if committed')"))
            savepoint.commit()
            db.rollback()

        assert rows(engine) == []

    def test_a_rolled_back_savepoint_keeps_the_rest_of_the_transaction(self, tmp_path):
        engine = engine_on(tmp_path / "t.db")
        with Session(engine) as db:
            db.execute(text("INSERT INTO notes VALUES ('first')"))
            savepoint = db.begin_nested()
            db.execute(text("INSERT INTO notes VALUES ('second')"))
            savepoint.rollback()
            db.commit()

        assert rows(engine) == ["first"]

    def test_uses_write_ahead_logging(self, tmp_path):
        engine = engine_on(tmp_path / "t.db")
        with engine.connect() as connection:
            assert connection.execute(text("PRAGMA journal_mode")).scalar() == "wal"
