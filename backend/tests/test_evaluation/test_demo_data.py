"""Tests for the browser demo's data."""

import json
from pathlib import Path

import pytest

from app.cli import EXIT_OK, main
from app.core.config import settings
from app.evaluation.demo_data import build_demo_data
from app.evaluation.summary import RESULTS_PATH
from tests.test_detection.test_cli import make_recording

CAPTURES_DIR = Path(__file__).resolve().parents[3] / "lab" / "captures"
# The quickest recordings to replay that together cover scans, password
# guessing, web attacks and the two known false positives.
QUICK_RECORDINGS = ("holdout-ssh", "holdout-web", "spoofing")


@pytest.fixture
def tiny(tmp_path: Path) -> Path:
    return make_recording(tmp_path / "tiny")


def build(*recordings: Path) -> dict:
    return build_demo_data(recordings, settings.SIGNATURES_DIR, {"totals": {}})


class TestBuildDemoData:
    def test_alerts_come_from_the_recording(self, tiny):
        data = build(tiny)

        assert {(a["signature_name"], a["source_ip"]) for a in data["alerts"]} == {
            ("Port scan", "172.28.0.10"),
            ("Directory Traversal Attempt", "172.28.0.30"),
        }
        assert data["status"]["packets_processed"] == 21

    def test_every_alert_names_a_listed_signature(self, tiny):
        data = build(tiny)

        listed = {s["id"]: s["name"] for s in data["signatures"]}
        assert all(listed[a["signature_id"]] == a["signature_name"] for a in data["alerts"])

    def test_newest_alerts_come_first(self, tiny):
        times = [a["timestamp"] for a in build(tiny)["alerts"]]

        assert times == sorted(times, reverse=True)

    def test_the_same_recording_gives_the_same_data(self, tiny):
        assert build(tiny) == build(tiny)

    def test_this_machines_settings_are_not_published(self, tiny, monkeypatch):
        monkeypatch.setattr(settings, "NETWORK_INTERFACE", "private-interface")

        assert "private-interface" not in json.dumps(build(tiny))

    @pytest.mark.parametrize("name", QUICK_RECORDINGS)
    def test_alert_counts_match_the_published_evaluation(self, name):
        published = {
            r["recording"]: r for r in json.loads(RESULTS_PATH.read_text())["by_recording"]
        }

        assert len(build(CAPTURES_DIR / name)["alerts"]) == published[name]["current"]["alerts"]


class TestExportDemoCommand:
    def test_writes_the_data_with_the_evaluation(self, tiny, tmp_path, monkeypatch):
        monkeypatch.setattr("app.cli._committed_recordings", lambda: [tiny])
        output = tmp_path / "site" / "demo-data.json"

        assert main(["export-demo", str(output)]) == EXIT_OK

        data = json.loads(output.read_text(encoding="utf-8"))
        assert len(data["alerts"]) == 2
        assert data["evaluation"] == json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
