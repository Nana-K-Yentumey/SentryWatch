"""Tests for the first admin account and setting passwords."""

import io

import pytest
from sqlalchemy.orm import Session

from app.cli import EXIT_INPUT_ERROR, EXIT_OK, main
from app.core.auth import hash_password, verify_password
from app.core.startup_checks import InsecureSettingsError
from app.database import init_db
from app.models.user import User
from app.services.admin_account import (
    create_first_admin,
    has_old_default_password,
    set_password,
)

GOOD = "a-long-enough-password"


def add_admin(db: Session, password: str) -> None:
    db.add(User(username="admin", hashed_password=hash_password(password), is_active=True))
    db.flush()


def admin(db: Session) -> User:
    return db.query(User).filter(User.username == "admin").one()


class TestCreateFirstAdmin:
    def test_random_password_is_returned_once(self, db_session):
        generated = create_first_admin(db_session)

        assert generated and len(generated) >= 20
        assert verify_password(generated, str(admin(db_session).hashed_password))

    def test_given_password_is_used(self, db_session):
        assert create_first_admin(db_session, GOOD) is None
        assert verify_password(GOOD, str(admin(db_session).hashed_password))

    def test_short_given_password_is_refused(self, db_session):
        with pytest.raises(ValueError, match="12 characters"):
            create_first_admin(db_session, "short")

    def test_nothing_happens_once_a_user_exists(self, db_session, test_user):
        assert create_first_admin(db_session) is None
        assert db_session.query(User).count() == 1

    def test_never_uses_the_old_default(self, db_session):
        create_first_admin(db_session)

        assert not has_old_default_password(db_session)


class TestOldDefaultPassword:
    def test_detected(self, db_session):
        add_admin(db_session, "admin123")

        assert has_old_default_password(db_session)

    def test_changed_password_is_fine(self, db_session):
        add_admin(db_session, GOOD)

        assert not has_old_default_password(db_session)


class TestSetPassword:
    def test_changes_the_password(self, db_session):
        create_first_admin(db_session)

        set_password(db_session, "admin", GOOD)

        assert verify_password(GOOD, str(admin(db_session).hashed_password))

    def test_records_when_the_password_changed(self, db_session):
        # Tokens issued before then are refused, so other sessions end.
        create_first_admin(db_session)

        set_password(db_session, "admin", GOOD)

        assert admin(db_session).password_changed_at is not None

    def test_unknown_user(self, db_session):
        with pytest.raises(LookupError):
            set_password(db_session, "nobody", GOOD)

    def test_short_password(self, db_session):
        create_first_admin(db_session)

        with pytest.raises(ValueError):
            set_password(db_session, "admin", "short")


@pytest.fixture
def startup_session(db_session, monkeypatch):
    """Point start-up seeding at the test database, without closing it."""
    monkeypatch.setattr(db_session, "close", lambda: None)
    monkeypatch.setattr("app.database.init_db.SessionLocal", lambda: db_session)
    monkeypatch.setattr("app.database.session.SessionLocal", lambda: db_session)
    return db_session


class TestStartup:
    def test_new_database_prints_the_password_but_never_logs_it(
        self, startup_session, monkeypatch, capsys
    ):
        logged = []
        monkeypatch.setattr(init_db.ids_logger, "info", lambda m: logged.append(m))
        monkeypatch.setattr("app.database.init_db.settings.ADMIN_PASSWORD", "")

        init_db.seed_default_user()

        printed = capsys.readouterr().err
        password = printed.split("shown only now:")[1].split()[0]
        assert verify_password(password, str(admin(startup_session).hashed_password))
        assert not any(password in message for message in logged)

    def test_old_default_password_is_refused(self, startup_session, monkeypatch):
        add_admin(startup_session, "admin123")
        monkeypatch.setattr("app.database.init_db.settings.DEBUG", False)

        with pytest.raises(InsecureSettingsError, match="set-password admin"):
            init_db.seed_default_user()

    def test_debug_allows_the_old_default_password(self, startup_session, monkeypatch):
        add_admin(startup_session, "admin123")
        monkeypatch.setattr("app.database.init_db.settings.DEBUG", True)

        init_db.seed_default_user()


class TestSetPasswordCommand:
    def test_sets_the_password_from_stdin(self, startup_session, monkeypatch):
        create_first_admin(startup_session)
        monkeypatch.setattr("sys.stdin", io.StringIO(GOOD + "\n"))

        assert main(["set-password", "admin", "--password-stdin"]) == EXIT_OK
        assert verify_password(GOOD, str(admin(startup_session).hashed_password))

    def test_prompts_twice_and_refuses_a_mismatch(self, startup_session, monkeypatch, capsys):
        create_first_admin(startup_session)
        answers = iter([GOOD, GOOD + "x"])
        monkeypatch.setattr("getpass.getpass", lambda prompt: next(answers))

        assert main(["set-password", "admin"]) == EXIT_INPUT_ERROR
        assert "don't match" in capsys.readouterr().err

    def test_unknown_user_is_an_error(self, startup_session, monkeypatch, capsys):
        monkeypatch.setattr("sys.stdin", io.StringIO(GOOD + "\n"))

        assert main(["set-password", "nobody", "--password-stdin"]) == EXIT_INPUT_ERROR
        assert "no user named 'nobody'" in capsys.readouterr().err
