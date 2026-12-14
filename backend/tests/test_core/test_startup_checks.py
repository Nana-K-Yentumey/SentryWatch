"""Tests for refusing to start the API with insecure settings."""

import pytest
from fastapi.testclient import TestClient

from app.core.config import DEFAULT_SECRET_KEY, Settings
from app.core.startup_checks import (
    InsecureSettingsError,
    check_settings,
    cors_origins,
    insecure_settings,
)
from app.main import app

GOOD_KEY = "x" * 32


def settings(**values) -> Settings:
    return Settings(_env_file=None, **{"SECRET_KEY": GOOD_KEY, **values})


class TestSecretKey:
    def test_default_key_is_refused(self):
        with pytest.raises(InsecureSettingsError, match="SECRET_KEY is the published default"):
            check_settings(settings(SECRET_KEY=DEFAULT_SECRET_KEY))

    def test_short_key_is_refused(self):
        with pytest.raises(InsecureSettingsError, match="shorter than 32"):
            check_settings(settings(SECRET_KEY="x" * 31))

    def test_long_random_key_passes(self):
        assert check_settings(settings()) == []

    def test_debug_allows_it_and_reports_it(self):
        problems = check_settings(settings(SECRET_KEY=DEFAULT_SECRET_KEY, DEBUG=True))

        assert len(problems) == 1

    def test_message_says_how_to_fix_it(self):
        (problem,) = insecure_settings(settings(SECRET_KEY=DEFAULT_SECRET_KEY))

        assert "secrets.token_urlsafe" in problem


class TestCorsOrigins:
    def test_defaults_to_the_dashboard_dev_server(self):
        assert cors_origins(settings()) == ["http://localhost:5173", "http://127.0.0.1:5173"]

    def test_wildcard_is_refused(self):
        with pytest.raises(InsecureSettingsError, match="CORS origins include"):
            check_settings(settings(CORS_ORIGINS=["*"]))

    def test_old_setting_name_is_still_used(self):
        old = settings(ALLOWED_HOSTS=["https://ids.example.com"])

        assert cors_origins(old) == ["https://ids.example.com"]

    def test_old_setting_with_wildcard_is_refused(self):
        with pytest.raises(InsecureSettingsError):
            check_settings(settings(ALLOWED_HOSTS=["*"]))


class TestApiCors:
    def test_dashboard_origin_is_allowed(self, client):
        response = client.get("/api/v1/system/health", headers={"Origin": "http://localhost:5173"})

        assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"

    def test_other_sites_are_not(self, client):
        response = client.get("/api/v1/system/health", headers={"Origin": "https://evil.example"})

        assert "access-control-allow-origin" not in response.headers


class TestApiStartup:
    def test_api_refuses_to_start_with_the_default_key(self, monkeypatch):
        monkeypatch.setattr("app.main.init_database", lambda: None)
        monkeypatch.setattr("app.core.config.settings.SECRET_KEY", DEFAULT_SECRET_KEY)
        monkeypatch.setattr("app.core.config.settings.DEBUG", False)

        with pytest.raises(InsecureSettingsError):
            with TestClient(app):
                pass
