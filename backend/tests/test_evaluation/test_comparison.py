"""Tests for the side-by-side comparison report."""

from datetime import datetime, timezone

from app.evaluation.alerts import Alert
from app.evaluation.comparison import ComparisonInput, ToolRun, render_comparison
from app.evaluation.recording import Episode

ATTACKER, VICTIM, BENIGN = "10.0.0.10", "10.0.0.20", "10.0.0.30"
ROLES = {ATTACKER: "attacker", VICTIM: "victim", BENIGN: "benign"}
EPISODES = [
    Episode(1, "scan", ("T1046",), ATTACKER, 100, 110),
    Episode(2, "brute", ("T1110.001",), ATTACKER, 200, 210),
]


def alert(t, rule, src=ATTACKER, dest=VICTIM, attck=(), severity="medium"):
    return Alert(
        rule=rule, severity=severity, src_ip=src, dest_ip=dest, detection_times=[t], attck_ids=attck
    )


def render(sentrywatch, suricata):
    data = ComparisonInput(
        recording_name="rec",
        episodes=EPISODES,
        host_roles=ROLES,
        packets=1000,
        tools=[
            ToolRun("SentryWatch", sentrywatch, 2.0, None, "engine v2"),
            ToolRun("Suricata", suricata, 0.5, 90.0, "version 8"),
        ],
    )
    return render_comparison(data, datetime(2026, 12, 14, tzinfo=timezone.utc))


class TestComparisonReport:
    def test_summary_has_both_scores_for_both_tools(self):
        report = render(
            [alert(101, "Port scan", attck=("T1046",))],
            [alert(101, "ET SCAN x"), alert(205, "ET reply", src=VICTIM, dest=ATTACKER)],
        )

        assert (
            "| Measure | SentryWatch, strict | SentryWatch, any alert "
            "| Suricata, strict | Suricata, any alert |"
        ) in report
        assert "| Attacks detected | 1 of 2 | 1 of 2 | 0 of 2 | 2 of 2 |" in report

    def test_misses_are_bold(self):
        report = render([alert(101, "Port scan", attck=("T1046",))], [])

        assert "| 2 | `brute` | T1110.001 | **no** | **no** | **no** | **no** |" in report

    def test_lists_rules_that_fired_during_each_attack(self):
        report = render([], [alert(101, f"ET SCAN {n}") for n in "abcdef"])

        assert "ET SCAN a, ET SCAN b, ET SCAN c, ET SCAN d, and 2 more" in report

    def test_false_positives_by_severity_and_rule(self):
        report = render(
            [],
            [
                alert(500, "ET INFO curl", src=BENIGN, severity="low"),
                alert(600, "ET INFO curl", src=BENIGN, severity="low"),
            ],
        )

        assert "**SentryWatch:** none." in report
        assert "**Suricata:** 2 (2 low severity)." in report
        assert f"| ET INFO curl | {BENIGN} | 2 |" in report

    def test_speed_uses_each_tools_processing_time(self):
        report = render([], [])

        assert "| SentryWatch | 2.0 s | 500 packets/s | — |" in report
        assert "| Suricata | 0.5 s | 2,000 packets/s | 90.0 s |" in report
