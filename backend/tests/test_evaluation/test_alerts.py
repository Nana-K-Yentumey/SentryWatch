"""Tests for folding detections into alerts the way the live engine does."""

from app.detection.models import Detection
from app.evaluation.alerts import group_into_alerts


def detection(t: float, rule: str = "R", src: str = "10.0.0.1", dst: str = "10.0.0.2"):
    return Detection(
        timestamp=t,
        detector="content_rule",
        rule=rule,
        category=None,
        severity="high",
        protocol="TCP",
        src_ip=src,
        src_port=1,
        dest_ip=dst,
        dest_port=2,
    )


class TestGroupIntoAlerts:
    def test_same_rule_and_hosts_within_window_is_one_alert(self):
        alerts = group_into_alerts([detection(0), detection(30), detection(85)])

        assert len(alerts) == 1
        assert alerts[0].detection_times == [0, 30, 85]

    def test_gap_longer_than_window_opens_a_new_alert(self):
        alerts = group_into_alerts([detection(0), detection(61)])

        assert [a.detection_times for a in alerts] == [[0], [61]]

    def test_gap_equal_to_window_stays_in_the_alert(self):
        assert len(group_into_alerts([detection(0), detection(60)])) == 1

    def test_different_rule_source_or_destination_are_separate_alerts(self):
        alerts = group_into_alerts(
            [
                detection(0),
                detection(1, rule="Other"),
                detection(2, src="10.0.0.9"),
                detection(3, dst="10.0.0.9"),
            ]
        )

        assert len(alerts) == 4

    def test_alert_reports_first_and_last_seen(self):
        alert = group_into_alerts([detection(5), detection(9)])[0]

        assert (alert.first_seen, alert.last_seen) == (5, 9)


class TestDeclaredTechniques:
    def test_alert_keeps_the_detections_attck_ids(self):
        declared = Detection(
            timestamp=0,
            detector="behaviour",
            rule="Port scan",
            category=None,
            severity="medium",
            protocol="TCP",
            src_ip="10.0.0.1",
            src_port=None,
            dest_ip="10.0.0.2",
            dest_port=None,
            attck_ids=("T1046",),
        )

        assert group_into_alerts([declared])[0].attck_ids == ("T1046",)
