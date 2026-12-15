"""Tests for the evaluation page's summary."""

from datetime import datetime, timezone
from pathlib import Path

from app.evaluation.alerts import Alert
from app.evaluation.recording import Episode, Recording, load_recording
from app.evaluation.scoring import score
from app.evaluation.summary import (
    RECORDING_LABELS,
    TECHNIQUE_NAMES,
    ScoredRecording,
    read_summary,
    same_results,
    summarise,
    write_summary,
)

ATTACKER, BENIGN, VICTIM = "10.0.0.10", "10.0.0.30", "10.0.0.20"
ROLES = {ATTACKER: "attacker", BENIGN: "benign", VICTIM: "victim"}
SCAN = Episode(1, "scan", ("T1046",), ATTACKER, 100, 110)
INJECTION = Episode(2, "cmd", ("T1190", "T1059.004"), ATTACKER, 200, 210)
RECORDING = Recording(Path("captures/baseline"), (SCAN, INJECTION), ROLES)


def alert(t, rule, attck=(), src=ATTACKER):
    return Alert(rule, "medium", src, VICTIM, [t], tuple(attck))


def scored(original_alerts, current_alerts):
    episodes = list(RECORDING.episodes)
    return ScoredRecording(
        RECORDING,
        {
            "original": score(original_alerts, episodes, ROLES),
            "current": score(current_alerts, episodes, ROLES),
        },
    )


def make_summary(original_alerts, current_alerts):
    return summarise(
        [scored(original_alerts, current_alerts)], datetime(2026, 12, 14, tzinfo=timezone.utc)
    )


class TestSummarise:
    def test_totals_and_recordings(self):
        summary = make_summary(
            [alert(105, "Ping", ["T1046"]), alert(500, "Ping", src=BENIGN)],
            [alert(105, "Port scan", ["T1046"]), alert(205, "Injection", ["T1190"])],
        )

        assert summary["totals"]["original"] == {
            "detected": 1,
            "alerts": 2,
            "false_positives": 1,
            "attacks": 2,
        }
        assert summary["totals"]["current"]["detected"] == 2
        assert summary["by_recording"][0]["label"] == "Development"

    def test_attacks_count_under_their_first_technique(self):
        summary = make_summary([], [alert(205, "Injection", ["T1190"])])

        rows = {row["id"]: row for row in summary["by_technique"]}
        assert set(rows) == {"T1046", "T1190"}
        assert rows["T1190"] == {
            "id": "T1190",
            "name": "Exploit Public-Facing Application",
            "attacks": 1,
            "original": 0,
            "current": 1,
        }

    def test_false_positives_by_rule_busiest_first(self):
        summary = make_summary(
            [
                alert(500, "Ping", src=BENIGN),
                alert(600, "Ping", src=BENIGN),
                alert(700, "SMB", src=BENIGN),
            ],
            [alert(800, "Port scan", src=BENIGN)],
        )

        assert summary["false_positives_by_rule"] == [
            {"rule": "Ping", "original": 2, "current": 0},
            {"rule": "Port scan", "original": 0, "current": 1},
            {"rule": "SMB", "original": 1, "current": 0},
        ]

    def test_engine_labels(self):
        assert make_summary([], [])["engines"] == {
            "current": "Current engine",
            "original": "Original rules",
        }


COMMITTED_RECORDINGS = sorted(
    p.parent
    for p in (Path(__file__).resolve().parents[3] / "lab" / "captures").glob("*/labels.csv")
)


class TestCommittedRecordings:
    def test_every_committed_recording_has_a_label(self):
        assert {p.name for p in COMMITTED_RECORDINGS} <= set(RECORDING_LABELS)

    def test_every_technique_in_the_recordings_has_a_name(self):
        techniques = {
            technique
            for directory in COMMITTED_RECORDINGS
            for episode in load_recording(directory).episodes
            for technique in episode.attck_ids
        }

        assert techniques <= set(TECHNIQUE_NAMES)


class TestFile:
    def test_round_trip(self, tmp_path):
        summary = make_summary([], [])

        write_summary(summary, tmp_path / "results.json")

        assert read_summary(tmp_path / "results.json") == summary

    def test_missing_file_is_none(self, tmp_path):
        assert read_summary(tmp_path / "none.json") is None

    def test_same_results_ignores_when_they_were_made(self):
        first = make_summary([], [])
        later = first | {"generated": "2027-01-01T00:00:00+00:00"}
        changed = first | {"totals": {}}

        assert same_results(first, later)
        assert not same_results(first, changed)
