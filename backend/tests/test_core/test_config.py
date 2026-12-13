"""Tests for configuration defaults that affect safety."""

import pytest

from app.core.config import Settings


def test_automatic_blocking_is_off_by_default(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("AUTO_BLOCK_CRITICAL", raising=False)

    settings = Settings(_env_file=None)

    assert settings.AUTO_BLOCK_CRITICAL is False


def test_automatic_blocking_can_be_switched_on(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTO_BLOCK_CRITICAL", "true")

    assert Settings(_env_file=None).AUTO_BLOCK_CRITICAL is True
