"""Tests for recording HTTP requests during replay."""

from app.detection.models import Detection
from app.evaluation.requests import RequestTally
from app.services.parser import ParsedPacket


def packet(text: str, t: float = 1.0) -> ParsedPacket:
    return ParsedPacket(
        timestamp=t,
        protocol="TCP",
        source_ip="10.0.0.1",
        source_port=40000,
        dest_ip="10.0.0.2",
        dest_port=8080,
        payload_text=text,
        payload_hex="",
        payload_size=0,
        flags="PA",
        icmp_type=None,
        icmp_code=None,
        raw_hex="",
    )


class FixedDetector:
    def __init__(self, detections):
        self.detections = detections

    def inspect(self, packet):
        return self.detections


def detection(*attck: str) -> Detection:
    return Detection(
        timestamp=1.0,
        detector="content_rule",
        rule="R",
        category=None,
        severity="high",
        protocol="TCP",
        src_ip="10.0.0.1",
        src_port=40000,
        dest_ip="10.0.0.2",
        dest_port=8080,
        attck_ids=attck,
    )


class TestRequestTally:
    def test_records_requests_with_their_detections_techniques(self):
        tally = RequestTally(FixedDetector([detection("T1190"), detection("T1190", "T1059.004")]))

        returned = tally.inspect(packet("GET /x HTTP/1.1", t=5.0))

        assert len(returned) == 2
        (record,) = tally.records
        assert (record.timestamp, record.src_ip) == (5.0, "10.0.0.1")
        assert record.techniques == ("T1059.004", "T1190")

    def test_records_undetected_requests_too(self):
        tally = RequestTally(FixedDetector([]))

        tally.inspect(packet("POST /login HTTP/1.1"))

        assert tally.records[0].techniques == ()

    def test_ignores_packets_that_are_not_requests(self):
        tally = RequestTally(FixedDetector([detection("T1190")]))

        tally.inspect(packet("HTTP/1.1 200 OK"))

        assert tally.records == []
