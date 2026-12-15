"""
Database initialization module.

Handles database creation, table setup, and initial data seeding.
"""

import sys
from pathlib import Path
from typing import TYPE_CHECKING

from sqlalchemy import inspect
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import ids_logger
from app.database.base import Base
from app.database.migrations import upgrade_database
from app.database.session import SessionLocal, engine

if TYPE_CHECKING:
    from app.detection.behaviour import BehaviourRule
    from app.models.signature import Signature


def create_tables() -> None:
    """
    Create all database tables defined in models.

    Uses SQLAlchemy's create_all which is safe to call multiple times -
    it only creates tables that don't exist.
    """
    # Import all models to register them with Base
    from app.models import alert, blocked_ip, packet, signature, user  # noqa: F401

    ids_logger.info("Creating database tables...")
    Base.metadata.create_all(bind=engine)
    ids_logger.info("Database tables created successfully")


def check_database_exists() -> bool:
    """
    Check if the database file exists.

    Returns:
        bool: True if database file exists
    """
    # Extract database path from URL (sqlite:///./data/ids.db)
    db_url = settings.DATABASE_URL
    if db_url.startswith("sqlite:///"):
        db_path = db_url.replace("sqlite:///", "")
        # Handle relative paths
        if db_path.startswith("./"):
            db_path = db_path[2:]
        return Path(db_path).exists()
    return True  # Assume exists for non-SQLite


def get_table_names() -> list:
    """
    Get list of all tables in the database.

    Returns:
        list: Names of all tables in the database
    """
    inspector = inspect(engine)
    return inspector.get_table_names()


def init_database() -> None:
    """
    Initialize the database.

    Creates the database directory if needed, brings the schema up to date
    with the Alembic migrations, and seeds the default user, the default
    content rules and the behaviour detectors.
    """
    # Ensure data directory exists
    data_dir = Path("data")
    data_dir.mkdir(parents=True, exist_ok=True)

    ids_logger.info("Initializing database...")

    upgrade_database(engine)

    # Log existing tables
    tables = get_table_names()
    ids_logger.info(f"Database initialized with tables: {tables}")

    # Seed default admin user if no users exist
    seed_default_user()

    # Seed default signatures from JSON files if none exist
    seed_default_signatures()

    # Behaviour detectors are always present, in new and existing databases
    seed_behaviour_detectors()


def seed_default_user() -> None:
    """
    Make sure the admin account exists and doesn't have the old default password.

    A new database gets an admin account with ADMIN_PASSWORD, or with a
    random password printed once to the console (never to the log file).

    Raises:
        InsecureSettingsError: If the admin account still has the password
            once seeded by default and DEBUG is off
    """
    from app.core.startup_checks import InsecureSettingsError
    from app.services.admin_account import (
        ADMIN_USERNAME,
        create_first_admin,
        has_old_default_password,
    )

    db = SessionLocal()
    try:
        generated = create_first_admin(db, settings.ADMIN_PASSWORD or None)
        db.commit()
        if generated is not None:
            _show_generated_password(ADMIN_USERNAME, generated)
            ids_logger.info("Admin account created; its password was printed to the console")
        elif has_old_default_password(db):
            message = (
                "The admin account still has the old default password admin123. "
                "Set a new one with: python -m app.cli set-password admin"
            )
            if not settings.DEBUG:
                raise InsecureSettingsError(f"Refusing to start: {message}")
            ids_logger.warning(f"Allowed because DEBUG is on: {message}")
    finally:
        db.close()


def _show_generated_password(username: str, password: str) -> None:
    # Printed rather than logged, so the password never reaches the log file.
    banner = "=" * 64
    print(
        f"\n{banner}\n"
        f"  Created the {username!r} account. Its password, shown only now:\n\n"
        f"      {password}\n\n"
        f"  Change it any time with: python -m app.cli set-password {username}\n"
        f"{banner}\n",
        file=sys.stderr,
        flush=True,
    )


def seed_default_signatures() -> int:
    """
    Load default signatures from JSON files if no signatures exist.

    Returns:
        int: Number of signatures loaded
    """
    import json

    from app.models.signature import Signature
    from app.services.signature_files import (
        SIGNATURE_FILE_NAMES,
        create_signature_from_dict,
    )

    db = SessionLocal()
    try:
        existing = db.query(Signature).first()
        if existing:
            ids_logger.info("Signatures already exist in database, skipping seed")
            return 0

        # Load default and custom signature files
        sig_files = [settings.SIGNATURES_DIR / name for name in SIGNATURE_FILE_NAMES]

        total_loaded = 0
        for filepath in sig_files:
            if not filepath.exists():
                continue

            with open(filepath) as f:
                data = json.load(f)

            for sig_data in data.get("signatures", []):
                db.add(create_signature_from_dict(sig_data))
                total_loaded += 1

        db.commit()
        ids_logger.info(f"Seeded {total_loaded} default signatures")
        return total_loaded
    except Exception as e:
        db.rollback()
        ids_logger.warning(f"Could not seed default signatures: {e}")
        return 0
    finally:
        db.close()


def seed_behaviour_detectors() -> int:
    """
    Make sure every behaviour detector has an up-to-date rule row (see
    sync_behaviour_detectors).

    Returns:
        int: Number of rows added
    """
    db = SessionLocal()
    try:
        added = sync_behaviour_detectors(db)
        db.commit()
        if added:
            ids_logger.info(f"Seeded {added} behaviour detectors")
        return added
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def sync_behaviour_detectors(db: Session) -> int:
    """
    Give each behaviour detector a rule row that describes it as it is now.

    Rows let the API and dashboard list the detectors and switch them on
    or off; their logic and thresholds live in app/detection/behaviour.py.
    Missing rows are added. Existing rows get the current description,
    thresholds and other details, since only the code can change those,
    but keep whether they are switched on.

    Args:
        db: Session to add rows to; the caller commits

    Returns:
        int: Number of rows added
    """
    from app.detection.behaviour import behaviour_rules
    from app.models.signature import KIND_BEHAVIOUR, Signature

    added = 0
    for rule in behaviour_rules():
        existing = db.query(Signature).filter(Signature.name == rule.name).first()
        if existing is not None:
            if existing.kind != KIND_BEHAVIOUR:
                ids_logger.warning(
                    f"A content rule is named '{rule.name}'; the behaviour "
                    "detector of that name can't be listed until it is renamed"
                )
            else:
                _describe(existing, rule)
            continue
        row = Signature(name=rule.name, enabled=True, kind=KIND_BEHAVIOUR)
        _describe(row, rule)
        db.add(row)
        added += 1
    db.flush()
    return added


def _describe(row: "Signature", rule: "BehaviourRule") -> None:
    """Copy a behaviour detector's details from the code onto its rule row."""
    from app.core.enums import ProtocolType, SeverityLevel

    row.description = rule.description
    row.protocol = ProtocolType(rule.protocol)
    row.severity = SeverityLevel(rule.severity)
    row.category = rule.category
    row.reference = "docs/DETECTIONS.md; MITRE ATT&CK " + ", ".join(rule.attck_ids)
    row.params = rule.params


def reset_database() -> None:
    """
    Reset the database by dropping and recreating all tables.

    WARNING: This will delete all data! Use with caution.
    """
    from app.models import alert, blocked_ip, packet, signature, user  # noqa: F401

    ids_logger.warning("Resetting database - all data will be deleted!")
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    ids_logger.info("Database reset complete")


if __name__ == "__main__":
    # Allow running directly for database setup
    init_database()
