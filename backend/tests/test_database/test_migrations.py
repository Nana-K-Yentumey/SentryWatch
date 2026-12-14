"""Tests for bringing databases up to date with the Alembic migrations."""

import json
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine

from alembic import command
from app.database.base import Base
from app.database.migrations import ALEMBIC_INI, FIRST_REVISION, upgrade_database


def sqlite_engine(path: Path) -> Engine:
    return create_engine(f"sqlite:///{path.as_posix()}")


def schema(engine: Engine) -> dict:
    inspector = inspect(engine)
    tables = sorted(set(inspector.get_table_names()) - {"alembic_version"})
    return {
        table: (
            sorted(
                (c["name"], str(c["type"]), c["nullable"]) for c in inspector.get_columns(table)
            ),
            sorted(i["name"] for i in inspector.get_indexes(table)),
        )
        for table in tables
    }


def revision(engine: Engine) -> str:
    with engine.connect() as connection:
        return connection.execute(text("select version_num from alembic_version")).scalar()


def make_old_style_database(engine: Engine) -> None:
    """A database as create_all made it before migrations ran at start-up."""
    config = Config(str(ALEMBIC_INI))
    config.attributes["configure_logger"] = False
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, FIRST_REVISION)
        connection.execute(text("drop table alembic_version"))
        connection.execute(
            text(
                "insert into signatures "
                "(id, name, protocol, severity, enabled, created_at, updated_at) "
                "values ('s1', 'ICMP Ping Sweep', 'ICMP', 'LOW', 1, '2026-01-01', '2026-01-01'), "
                "('s2', 'XSS Attempt Detection', 'TCP', 'HIGH', 1, '2026-01-01', '2026-01-01')"
            )
        )
        connection.execute(
            text(
                "insert into alerts (id, signature_id, source_ip, dest_ip, protocol, severity, "
                "status, timestamp, packet_count, created_at, updated_at) values ('a1', 's2', "
                "'10.0.0.1', '10.0.0.2', 'TCP', 'HIGH', 'NEW', '2026-01-01', 3, "
                "'2026-01-01', '2026-01-01')"
            )
        )


@pytest.fixture
def models_schema(tmp_path: Path) -> dict:
    engine = sqlite_engine(tmp_path / "models.db")
    Base.metadata.create_all(engine)
    return schema(engine)


class TestFreshDatabase:
    def test_migrations_build_the_same_schema_as_the_models(self, tmp_path, models_schema):
        engine = sqlite_engine(tmp_path / "fresh.db")

        upgrade_database(engine)

        assert schema(engine) == models_schema

    def test_upgrading_twice_changes_nothing(self, tmp_path):
        engine = sqlite_engine(tmp_path / "fresh.db")
        upgrade_database(engine)
        first = schema(engine)

        upgrade_database(engine)

        assert schema(engine) == first


class TestOldStyleDatabase:
    def test_is_upgraded_to_the_latest_schema(self, tmp_path, models_schema):
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)

        upgrade_database(engine)

        assert schema(engine) == models_schema
        assert revision(engine) != FIRST_REVISION

    def test_keeps_existing_alerts_as_content_alerts(self, tmp_path):
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)

        upgrade_database(engine)

        with engine.connect() as connection:
            row = connection.execute(
                text("select packet_count, detector_kind, evidence from alerts where id='a1'")
            ).one()
        assert tuple(row) == (3, "content", None)

    def test_existing_rules_become_content_rules(self, tmp_path):
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)

        upgrade_database(engine)

        with engine.connect() as connection:
            kinds = {kind for (kind,) in connection.execute(text("select kind from signatures"))}
        assert kinds == {"content"}


class TestReplacedRules:
    def test_are_switched_off_in_existing_databases(self, tmp_path):
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)

        upgrade_database(engine)

        with engine.connect() as connection:
            enabled = dict(connection.execute(text("select name, enabled from signatures")).all())
        assert enabled == {"ICMP Ping Sweep": 0, "XSS Attempt Detection": 1}

    def test_are_switched_off_in_the_rule_files(self):
        import json

        from app.core.config import settings

        rules = json.loads((settings.SIGNATURES_DIR / "default.json").read_text())["signatures"]
        replaced = {r["name"]: r["enabled"] for r in rules if r.get("replaced_by")}

        assert replaced == {
            "ICMP Ping Sweep": False,
            "TCP SYN Scan Detection": False,
            "SSH Brute Force Attempt": False,
        }


class TestBuiltInTechniques:
    def test_are_filled_in_for_existing_rules(self, tmp_path):
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)

        upgrade_database(engine)

        with engine.connect() as connection:
            ids = connection.execute(
                text("select attck_ids from signatures where name='XSS Attempt Detection'")
            ).scalar()
        assert json.loads(ids) == ["T1190"]


def load_migration(name: str):
    import importlib.util

    path = Path(ALEMBIC_INI).parent / "alembic" / "versions" / name
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestBuiltInWebRules:
    def test_unedited_rules_get_the_new_patterns(self, tmp_path):
        patterns = load_migration("a8e4c2f5b713_update_builtin_web_rules.py").PATTERNS
        original, updated = patterns["SQL Injection Attempt"]
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)
        with engine.begin() as connection:
            connection.execute(
                text(
                    "insert into signatures (id, name, protocol, severity, enabled, pattern, "
                    "created_at, updated_at) values ('s3', 'SQL Injection Attempt', 'TCP', "
                    "'CRITICAL', 1, :p, '2026-01-01', '2026-01-01')"
                ),
                {"p": original},
            )

        upgrade_database(engine)

        with engine.connect() as connection:
            row = connection.execute(
                text("select pattern, applies_to from signatures where id='s3'")
            ).one()
        # Later migrations move the rule on again; it ends at the latest revision.
        latest = load_migration("c7f2a4e8d091_sql_injection_second_revision.py").SECOND_REVISION
        assert (
            updated
            == load_migration("c7f2a4e8d091_sql_injection_second_revision.py").FIRST_REVISION
        )
        assert tuple(row) == (latest, "http_request")

    def test_edited_rules_are_left_alone(self, tmp_path):
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)
        with engine.begin() as connection:
            connection.execute(
                text(
                    "insert into signatures (id, name, protocol, severity, enabled, pattern, "
                    "created_at, updated_at) values ('s3', 'SQL Injection Attempt', 'TCP', "
                    "'CRITICAL', 1, 'my own pattern', '2026-01-01', '2026-01-01')"
                )
            )

        upgrade_database(engine)

        with engine.connect() as connection:
            row = connection.execute(
                text("select pattern, applies_to from signatures where id='s3'")
            ).one()
        assert tuple(row) == ("my own pattern", None)


class TestPolicyRules:
    def test_are_switched_off_in_existing_databases(self, tmp_path):
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)
        with engine.begin() as connection:
            connection.execute(
                text(
                    "insert into signatures (id, name, protocol, severity, enabled, "
                    "created_at, updated_at) values ('s4', 'FTP Login Attempt', 'TCP', "
                    "'MEDIUM', 1, '2026-01-01', '2026-01-01')"
                )
            )

        upgrade_database(engine)

        with engine.connect() as connection:
            enabled = connection.execute(
                text("select enabled from signatures where id='s4'")
            ).scalar()
        assert enabled == 0


class TestSqlInjectionSecondRevision:
    def test_first_revision_rule_is_moved_on(self, tmp_path):
        migration = load_migration("c7f2a4e8d091_sql_injection_second_revision.py")
        first_web = load_migration("a8e4c2f5b713_update_builtin_web_rules.py").PATTERNS
        original = first_web["SQL Injection Attempt"][0]
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)
        with engine.begin() as connection:
            connection.execute(
                text(
                    "insert into signatures (id, name, protocol, severity, enabled, pattern, "
                    "created_at, updated_at) values ('s5', 'SQL Injection Attempt', 'TCP', "
                    "'CRITICAL', 1, :p, '2026-01-01', '2026-01-01')"
                ),
                {"p": original},
            )

        upgrade_database(engine)

        with engine.connect() as connection:
            pattern = connection.execute(
                text("select pattern from signatures where id='s5'")
            ).scalar()
        assert migration.FIRST_REVISION == first_web["SQL Injection Attempt"][1]
        assert pattern == migration.SECOND_REVISION


class TestXssSlashChange:
    def test_unedited_xss_rule_is_updated(self, tmp_path):
        migration = load_migration("d2b6f8c1a473_xss_rule_slash_before_handler.py")
        first_web = load_migration("a8e4c2f5b713_update_builtin_web_rules.py").PATTERNS
        original = first_web["XSS Attempt Detection"][0]
        engine = sqlite_engine(tmp_path / "old.db")
        make_old_style_database(engine)
        with engine.begin() as connection:
            connection.execute(text("delete from signatures where name='XSS Attempt Detection'"))
            connection.execute(
                text(
                    "insert into signatures (id, name, protocol, severity, enabled, pattern, "
                    "created_at, updated_at) values ('s6', 'XSS Attempt Detection', 'TCP', "
                    "'HIGH', 1, :p, '2026-01-01', '2026-01-01')"
                ),
                {"p": original},
            )

        upgrade_database(engine)

        with engine.connect() as connection:
            pattern = connection.execute(
                text("select pattern from signatures where id='s6'")
            ).scalar()
        assert migration.PREVIOUS == first_web["XSS Attempt Detection"][1]
        assert pattern == migration.UPDATED
