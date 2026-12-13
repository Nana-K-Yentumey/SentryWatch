"""
Bringing the database schema up to date with Alembic migrations.

Run at every start-up. A database created before migrations ran at
start-up (by SQLAlchemy's create_all) has every table but no record of
its revision; its schema matches the first migration exactly, so it is
marked as being at that revision and then upgraded like any other.
"""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect
from sqlalchemy.engine import Engine

from app.core.logging import ids_logger

ALEMBIC_INI = Path(__file__).resolve().parents[2] / "alembic.ini"
FIRST_REVISION = "d4f241f6214c"


def upgrade_database(engine: Engine) -> None:
    """
    Apply every pending migration to the database behind an engine.

    Args:
        engine: Engine for the database to upgrade
    """
    config = Config(str(ALEMBIC_INI))
    config.attributes["configure_logger"] = False
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        tables = set(inspect(connection).get_table_names())
        if "alembic_version" not in tables and "signatures" in tables:
            ids_logger.info(
                f"Database predates migrations; marking it as revision {FIRST_REVISION}"
            )
            command.stamp(config, FIRST_REVISION)
        command.upgrade(config, "head")
