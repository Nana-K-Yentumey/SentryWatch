"""Tests for reading Suricata eve.json alerts."""

import json

import pytest

from app.evaluation.eve import EveError, read_eve_alerts


def event(timestamp="2026-12-12T20:49:58.500000+0000", **alert):
    return {
        "timestamp": timestamp,
        "event_type": "alert",
        "proto": "TCP",
        "src_ip": "172.28.0.10",
        "src_port": 40000,
        "dest_ip": "172.28.0.20",
        "dest_port": 8080,
        "alert": {
            "signature_id": 2006446,
            "signature": "ET WEB_SERVER UNION SELECT",
            "category": "Web Application Attack",
            "severity": 1,
            **alert,
        },
    }


def write(tmp_path, *events, extra=""):
    path = tmp_path / "eve.json"
    path.write_text("".join(json.dumps(e) + "\n" for e in events) + extra, encoding="utf-8")
    return path


class TestReadEveAlerts:
    def test_alert_becomes_a_detection(self, tmp_path):
        path = write(tmp_path, event(metadata={"mitre_technique_id": ["T1190"]}))

        (detection,) = read_eve_alerts(path)

        assert detection.timestamp == pytest.approx(1797108598.5)
        assert (detection.detector, detection.rule) == ("suricata", "ET WEB_SERVER UNION SELECT")
        assert (detection.src_ip, detection.dest_port) == ("172.28.0.10", 8080)
        assert detection.attck_ids == ("T1190",)
        assert detection.severity == "high"
        assert detection.evidence == {"sid": 2006446, "suricata_severity": 1}

    def test_rule_without_attck_metadata_declares_nothing(self, tmp_path):
        (detection,) = read_eve_alerts(write(tmp_path, event(severity=3)))

        assert detection.attck_ids == ()
        assert detection.severity == "low"

    def test_other_events_are_skipped(self, tmp_path):
        path = write(tmp_path, {"event_type": "flow", "timestamp": "x"}, event())

        assert len(read_eve_alerts(path)) == 1

    def test_alerts_come_back_in_capture_order(self, tmp_path):
        late = event("2026-12-12T20:50:00.000000+0000", signature="late")
        early = event("2026-12-12T20:49:00.000000+0000", signature="early")

        assert [d.rule for d in read_eve_alerts(write(tmp_path, late, early))] == ["early", "late"]

    def test_bad_line_names_its_number(self, tmp_path):
        with pytest.raises(EveError, match="line 2"):
            read_eve_alerts(write(tmp_path, event(), extra="{not json\n"))

    def test_missing_file(self, tmp_path):
        with pytest.raises(EveError):
            read_eve_alerts(tmp_path / "missing.json")
