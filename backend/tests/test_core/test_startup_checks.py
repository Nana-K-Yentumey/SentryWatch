"""Tests for refusing to start the API with insecure settings."""

import pytest
from fastapi.testclient import TestClient

from app.core.config import DEFAULT_SECRET_KEY, Settings
from app.core.startup_checks import InsecureSettingsError, check_settings, insecure_settings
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


class TestApiStartup:
    def test_api_refuses_to_start_with_the_default_key(self, monkeypatch):
        monkeypatch.setattr("app.main.init_database", lambda: None)
        monkeypatch.setattr("app.core.config.settings.SECRET_KEY", DEFAULT_SECRET_KEY)
        monkeypatch.setattr("app.core.config.settings.DEBUG", False)

        with pytest.raises(InsecureSettingsError):
            with TestClient(app):
                pass
