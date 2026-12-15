from collections.abc import Generator
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import get_database, get_detector
from app.core.auth import create_access_token, hash_password
from app.core.enums import ProtocolType, SeverityLevel
from app.database.base import Base
from app.main import app
from app.models.signature import Signature
from app.models.user import User

TEST_DATABASE_URL = "sqlite:///:memory:"
# Long enough to pass the API's start-up check (app/core/startup_checks.py).
TEST_SECRET_KEY = "test-secret-key-that-is-long-enough-for-hs256"


@pytest.fixture(autouse=True)
def _test_secret_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sign and check tokens with a test key, so the API starts in tests."""
    monkeypatch.setattr("app.core.config.settings.SECRET_KEY", TEST_SECRET_KEY)


@pytest.fixture(autouse=True)
def _no_real_database(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Stop the detection engine touching the real database or alert log.

    The engine writes alerts and block records through its own sessions. A
    test that needs that gives the engine a session factory for the test
    database instead.
    """

    def refuse() -> Session:
        raise RuntimeError(
            "a test opened a session on the real database; "
            "set the engine's _session_factory to a test session"
        )

    monkeypatch.setattr("app.services.detector.get_session", refuse)
    # Nor append to the real JSON Lines alert log; its own tests give a path.
    monkeypatch.setattr("app.core.config.settings.ALERT_LOG_FILE", "")


def sessions_on_test_database(db_session: Session):
    """
    Sessions on the test database's connection, for code that commits.

    A commit releases a savepoint inside the test's transaction, so the work
    is visible to db_session and still rolled back after the test.
    """
    return lambda: Session(bind=db_session.connection(), join_transaction_mode="create_savepoint")


@pytest.fixture(scope="session")
def db_engine():
    engine = create_engine(TEST_DATABASE_URL, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def db_session(db_engine) -> Generator[Session, None, None]:
    connection = db_engine.connect()
    transaction = connection.begin()
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=connection)
    session = SessionLocal()

    yield session

    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture
def sample_signature(db_session: Session) -> Signature:
    sig = Signature(
        name="Test SQL Injection",
        description="Detects SQL injection attempts",
        protocol=ProtocolType.TCP,
        source_ip=None,
        source_port=None,
        dest_ip=None,
        dest_port="80,443",
        pattern=r"(?i)(select|union|insert|drop|delete).*from",
        severity=SeverityLevel.CRITICAL,
        enabled=True,
        category="web-attack",
    )
    db_session.add(sig)
    db_session.commit()
    return sig


@pytest.fixture
def sample_signatures(db_session: Session) -> list[Signature]:
    sigs = [
        Signature(
            name="SSH Brute Force",
            description="Detects SSH brute force attempts",
            protocol=ProtocolType.TCP,
            dest_port="22",
            pattern=r"(?i)ssh.*(failed|invalid|error)",
            severity=SeverityLevel.HIGH,
            enabled=True,
            category="brute-force",
        ),
        Signature(
            name="Ping Sweep",
            description="Detects ICMP ping sweeps",
            protocol=ProtocolType.ICMP,
            severity=SeverityLevel.LOW,
            enabled=True,
            category="reconnaissance",
        ),
        Signature(
            name="Disabled Test",
            description="Inactive signature",
            protocol=ProtocolType.ANY,
            severity=SeverityLevel.MEDIUM,
            enabled=False,
            category="test",
        ),
    ]
    for s in sigs:
        db_session.add(s)
    db_session.commit()
    return sigs


class MockDetectionEngine:
    def __init__(self):
        self.is_running = False
        self._status = {
            "running": False,
            "signatures_loaded": 0,
            "packets_processed": 0,
            "alerts_generated": 0,
            "packets_from_blocked_sources": 0,
            "packets_dropped_queue_full": 0,
            "connections_tracked": 0,
            "connection_evictions": 0,
            "alert_log_failures": 0,
            "response_decisions": {},
            "auto_block_failures": 0,
            "capture_error": None,
            "blocked_ips": 0,
            "start_time": None,
            "uptime_seconds": 0.0,
            "interface": "lo",
            "capture_filter": "ip",
            "queue_size": 0,
        }

    def start_detection(self) -> bool:
        if self.is_running:
            return False
        self.is_running = True
        self._status["running"] = True
        self._status["start_time"] = datetime.now(timezone.utc).isoformat()
        return True

    def stop_detection(self):
        self.is_running = False
        self._status["running"] = False

    def reload_signatures(self) -> int:
        return 0

    def reload_blocked_ips(self) -> int:
        return 0

    def get_status(self) -> dict:
        return self._status


@pytest.fixture
def mock_detector() -> MockDetectionEngine:
    return MockDetectionEngine()


@pytest.fixture(autouse=True)
def _isolate_alert_log(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Keep engines built in tests from appending to the real alert log."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "ALERT_LOG_FILE", str(tmp_path / "alerts.jsonl"))


@pytest.fixture(autouse=True)
def _patch_permissions(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "app.core.permissions.verify_capture_permissions",
        lambda: (True, "Mock: permissions OK"),
    )
    monkeypatch.setattr(
        "app.core.permissions.check_root_privileges",
        lambda: True,
    )
    # On Linux, capture permission comes from the process's capabilities,
    # which a test runner normally doesn't hold.
    monkeypatch.setattr(
        "app.core.permissions.has_effective_capability",
        lambda capability: True,
    )


@pytest.fixture
def test_user(db_session: Session) -> User:
    user = User(
        username="testuser",
        hashed_password=hash_password("testpass123"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def auth_headers(test_user: User) -> dict:
    token = create_access_token(data={"sub": test_user.username})
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def client(
    db_session: Session,
    mock_detector: MockDetectionEngine,
    auth_headers: dict,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[TestClient, None, None]:
    # The app's start-up would otherwise migrate and seed the real database
    # file; tests use the in-memory session below instead.
    monkeypatch.setattr("app.main.init_database", lambda: None)

    def override_get_database():
        yield db_session

    def override_get_detector():
        return mock_detector

    app.dependency_overrides[get_database] = override_get_database
    app.dependency_overrides[get_detector] = override_get_detector

    with TestClient(app) as c:
        c.headers.update(auth_headers)
        yield c

    app.dependency_overrides.clear()
