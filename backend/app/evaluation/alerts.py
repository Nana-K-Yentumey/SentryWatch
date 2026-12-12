"""Grouping per-packet detections into alerts, as the live engine does."""

from collections.abc import Iterable
from dataclasses import dataclass, field

from app.detection.models import Detection
from app.services.alert_manager import AlertManager

# The live engine folds a packet into an existing alert when the rule,
# source and destination match and the alert's last packet was at most
# this many seconds earlier.
GROUPING_WINDOW_SECONDS = AlertManager.AGGREGATION_WINDOW_SECONDS


@dataclass
class Alert:
    """
    What an analyst sees: one or more detections folded together.

    Attributes:
        rule: Rule that fired
        severity: Rule severity
        src_ip: Source of the triggering packets
        dest_ip: Destination of the triggering packets
        detection_times: Capture time of each folded detection, in order
        attck_ids: ATT&CK IDs the detector declared, if any
    """

    rule: str
    severity: str
    src_ip: str
    dest_ip: str
    detection_times: list[float] = field(default_factory=list)
    attck_ids: tuple[str, ...] = ()

    @property
    def first_seen(self) -> float:
        return self.detection_times[0]

    @property
    def last_seen(self) -> float:
        return self.detection_times[-1]


def group_into_alerts(
    detections: Iterable[Detection],
    window_seconds: float = GROUPING_WINDOW_SECONDS,
) -> list[Alert]:
    """
    Fold detections into alerts the way AlertManager does live.

    Detections with the same rule, source and destination join the open
    alert if they arrive within window_seconds of its last detection;
    otherwise they start a new alert. Time is the packets' capture time.

    Args:
        detections: Detections in capture order
        window_seconds: Grouping window

    Returns:
        list: Alerts in the order they were opened
    """
    alerts: list[Alert] = []
    open_alerts: dict[tuple[str, str, str], Alert] = {}
    for detection in detections:
        key = (detection.rule, detection.src_ip, detection.dest_ip)
        alert = open_alerts.get(key)
        if alert is None or detection.timestamp - alert.last_seen > window_seconds:
            alert = Alert(
                rule=detection.rule,
                severity=detection.severity,
                src_ip=detection.src_ip,
                dest_ip=detection.dest_ip,
                attck_ids=detection.attck_ids,
            )
            alerts.append(alert)
            open_alerts[key] = alert
        alert.detection_times.append(detection.timestamp)
    return alerts
