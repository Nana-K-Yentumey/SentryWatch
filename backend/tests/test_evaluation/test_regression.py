"""Tests for the detection regression check."""

import pytest

from app.evaluation.regression import (
    BaselineError,
    RecordingResult,
    compare,
    load_baseline,
    save_baseline,
)


def result(*detected: str, false_positives: int = 0, episodes: int = 3) -> RecordingResult:
    return RecordingResult(episodes, tuple(sorted(detected)), false_positives)


class TestCompare:
    def test_same_results_pass(self):
        outcome = compare({"rec": result("scan")}, {"rec": result("scan")})

        assert (outcome.regressions, outcome.improvements) == ([], [])

    def test_lost_detection_is_a_regression(self):
        outcome = compare({"rec": result("scan", "sweep")}, {"rec": result("scan")})

        assert outcome.regressions == ["rec: `sweep` is no longer detected"]

    def test_a_new_detection_does_not_hide_a_lost_one(self):
        outcome = compare({"rec": result("scan")}, {"rec": result("sweep")})

        assert outcome.regressions == ["rec: `scan` is no longer detected"]
        assert outcome.improvements == ["rec: `sweep` is now detected"]

    def test_more_false_positives_is_a_regression(self):
        outcome = compare({"rec": result(false_positives=1)}, {"rec": result(false_positives=2)})

        assert outcome.regressions == ["rec: false positives rose from 1 to 2"]

    def test_fewer_false_positives_is_an_improvement(self):
        outcome = compare({"rec": result(false_positives=2)}, {"rec": result()})

        assert outcome.regressions == []
        assert outcome.improvements == ["rec: false positives fell from 2 to 0"]

    def test_missing_recording_is_a_regression(self):
        assert compare({"rec": result()}, {}).regressions == ["rec: recording not checked"]

    def test_new_recording_is_noted(self):
        assert compare({}, {"new": result()}).improvements == ["new: not in the baseline yet"]


class TestBaselineFile:
    def test_round_trip(self, tmp_path):
        path = tmp_path / "baseline.json"
        results = {"b": result("x", false_positives=1), "a": result()}

        save_baseline(path, results)

        assert load_baseline(path) == results

    def test_unreadable_file(self, tmp_path):
        with pytest.raises(BaselineError):
            load_baseline(tmp_path / "missing.json")

    def test_wrong_shape(self, tmp_path):
        path = tmp_path / "baseline.json"
        path.write_text('{"recordings": {"a": {"episodes": 1}}}', encoding="utf-8")

        with pytest.raises(BaselineError):
            load_baseline(path)
