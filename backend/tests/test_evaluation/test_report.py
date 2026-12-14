"""Tests for the Markdown evaluation report."""

from datetime import datetime, timezone

from app.detection.replay import ReplaySummary
from app.evaluation.alerts import Alert
from app.evaluation.recording import Episode
from app.evaluation.report import RunInfo, render_report
from app.evaluation.scoring import score

ATTACKER, VICTIM, BENIGN = "10.0.0.10", "10.0.0.20", "10.0.0.30"


def make_report() -> str:
    episodes = [
        Episode(1, "port_scan_fast", ("T1046",), ATTACKER, 100, 110),
        Episode(2, "port_scan_slow", ("T1046",), ATTACKER, 200, 260, "low and slow"),
    ]
    alerts = [
        Alert("Scan", "medium", ATTACKER, VICTIM, [104], ("T1046",)),
        Alert("Ping", "low", BENIGN, VICTIM, [150], ("T1018",)),
    ]
    result = score(
        alerts,
        episodes,
        {ATTACKER: "attacker", BENIGN: "benign"},
    )
    info = RunInfo(
        recording_name="baseline",
        engine="content rules",
        rule_count=15,
        replay=ReplaySummary(packets_read=2000, packets_inspected=1900, detections=300),
        replay_seconds=2.0,
    )
    return render_report(result, info, datetime(2026, 12, 12, 9, 30, tzinfo=timezone.utc))


class TestRenderReport:
    def test_header_names_recording_engine_and_time(self):
        report = make_report()

        assert report.startswith("# Detection evaluation: baseline\n")
        assert (
            "Generated 2026-12-12 09:30 UTC. Engine: content rules, 15 enabled content rules."
            in report
        )

    def test_summary_shows_recall_precision_and_throughput(self):
        report = make_report()

        assert "| Attack episodes detected (recall) | 1 of 2 (50%) |" in report
        assert "| Alerts that point at a real attack (precision) | 1 of 2 (50%) |" in report
        assert "| Replay throughput | 1,000 packets/s |" in report

    def test_episode_rows_show_detection_and_evasion(self):
        report = make_report()

        assert "| 1 | `port_scan_fast` | T1046 | — | yes | 4.0 s | — | Scan |" in report
        assert "| 2 | `port_scan_slow` | T1046 | low and slow | **no** | — | — | — |" in report

    def test_alerts_by_rule_and_false_positive_reasons(self):
        report = make_report()

        assert "| Ping | T1018 | 1 | 0 | 1 |" in report
        assert "| source is the benign host | 1 |" in report

    def test_report_ends_with_method_section(self):
        report = make_report()

        assert "## Method" in report
        assert report.endswith("not live capture speed.\n")


class TestRequestsCaught:
    def test_web_episode_shows_requests_caught(self):
        from app.evaluation.requests import RequestRecord

        episodes = [Episode(1, "sqli", ("T1190",), ATTACKER, 100, 110)]
        requests = [
            RequestRecord(101, ATTACKER, ("T1190",)),
            RequestRecord(102, ATTACKER, ()),
            RequestRecord(103, ATTACKER, ()),
            RequestRecord(104, ATTACKER, ("T1190",)),
        ]
        result = score([], episodes, {ATTACKER: "attacker"}, requests)
        info = RunInfo(
            recording_name="web",
            engine="content rules",
            rule_count=6,
            replay=ReplaySummary(packets_read=10, packets_inspected=10, detections=2),
            replay_seconds=1.0,
        )

        report = render_report(result, info, datetime(2026, 12, 14, tzinfo=timezone.utc))

        assert "| 2 of 4 (50%) |" in report
        assert "| Web attack requests caught | 2 of 4 (50%) |" in report


class TestResponseSection:
    def info(self, response):
        return RunInfo(
            recording_name="r",
            engine="v2",
            rule_count=6,
            replay=ReplaySummary(packets_read=1, packets_inspected=1, detections=1),
            replay_seconds=1.0,
            response=response,
        )

    def test_lists_blocks_and_counts_innocent_hosts(self):
        from app.evaluation.report import ResponseSummary
        from app.evaluation.response_sim import SimulatedBlock

        response = ResponseSummary(
            blocks=[
                SimulatedBlock(ATTACKER, 3600.0, "Brute force"),
                SimulatedBlock(BENIGN, 3700.0, "SQL Injection Attempt"),
            ],
            decisions={"BLOCK": 2, "NOT_ESTABLISHED": 5},
            host_roles={ATTACKER: "attacker", BENIGN: "benign"},
        )

        report = render_report(
            score([], [], {}), self.info(response), datetime(2026, 12, 14, tzinfo=timezone.utc)
        )

        assert "**Hosts other than the attacker that would be blocked: 1**" in report
        assert f"| {ATTACKER} | attacker | 01:00:00 | Brute force |" in report
        assert "| skipped: evidence could come from a spoofed address | 5 |" in report

    def test_states_the_minimum_severity_used(self):
        from app.evaluation.report import ResponseSummary

        response = ResponseSummary(blocks=[], decisions={}, host_roles={}, min_severity="low")

        report = render_report(
            score([], [], {}), self.info(response), datetime(2026, 12, 14, tzinfo=timezone.utc)
        )

        assert "with minimum severity low and established connections only" in report
        assert "No address would be blocked." in report

    def test_section_is_left_out_without_a_simulation(self):
        report = render_report(
            score([], [], {}), self.info(None), datetime(2026, 12, 14, tzinfo=timezone.utc)
        )

        assert "## Response simulation" not in report
