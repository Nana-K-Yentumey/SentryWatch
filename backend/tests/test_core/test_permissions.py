"""Tests for deciding whether packet capture is allowed."""

import pytest

from app.core import permissions
from app.core.permissions import CAP_NET_RAW, has_effective_capability

# Bound at import, before conftest's autouse fixture replaces it with a mock.
from app.core.permissions import verify_capture_permissions as real_verify_capture_permissions

# Real CapEff values: a default container (includes CAP_NET_RAW), and one
# with every capability dropped.
DEFAULT_CONTAINER = "00000000a80425fb"
NONE = "0000000000000000"


def status_file(tmp_path, cap_eff: str):
    path = tmp_path / "status"
    path.write_text(f"Name:\tpython\nCapInh:\t{NONE}\nCapEff:\t{cap_eff}\n", encoding="ascii")
    return path


class TestHasEffectiveCapability:
    def test_present(self, tmp_path):
        assert has_effective_capability(CAP_NET_RAW, status_file(tmp_path, DEFAULT_CONTAINER))

    def test_only_net_raw(self, tmp_path):
        assert has_effective_capability(CAP_NET_RAW, status_file(tmp_path, f"{1 << 13:016x}"))

    def test_absent(self, tmp_path):
        assert not has_effective_capability(CAP_NET_RAW, status_file(tmp_path, NONE))

    def test_unreadable_status_means_no(self, tmp_path):
        assert not has_effective_capability(CAP_NET_RAW, tmp_path / "missing")


class TestVerifyCapturePermissions:
    @pytest.fixture
    def linux(self, monkeypatch):
        monkeypatch.setattr(permissions.sys, "platform", "linux")

    def test_capability_allows_capture(self, linux, monkeypatch):
        monkeypatch.setattr(permissions, "has_effective_capability", lambda cap: True)

        assert real_verify_capture_permissions()[0]

    def test_root_without_the_capability_cannot_capture(self, linux, monkeypatch):
        monkeypatch.setattr(permissions, "check_root_privileges", lambda: True)
        monkeypatch.setattr(permissions, "has_effective_capability", lambda cap: False)

        ok, message = real_verify_capture_permissions()

        assert not ok
        assert "CAP_NET_RAW" in message
