"""Tests for the automatic response policy (docs/RESPONSE.md)."""

import pytest

from app.detection.models import Detection
from app.response.policy import (
    Decision,
    ResponsePolicy,
    ResponseSettings,
    evidence_is_established,
)

ATTACKER = "203.0.113.7"
ON = ResponseSettings(enabled=True)


def detection(severity: str = "high", src: str = ATTACKER, **evidence) -> Detection:
    return Detection(
        timestamp=0.0,
        detector="behaviour",
        rule="Brute force",
        category=None,
        severity=severity,
        protocol="TCP",
        src_ip=src,
        src_port=None,
        dest_ip="10.0.0.2",
        dest_port=22,
        evidence=evidence,
    )


def decide(policy, det=None, established=True, already_blocked=False, now=0.0):
    return policy.decide(det or detection(), established, already_blocked, now)


class TestEachRule:
    def test_blocks_when_every_rule_holds(self):
        assert decide(ResponsePolicy(ON)) is Decision.BLOCK

    def test_off_by_default(self):
        assert decide(ResponsePolicy(ResponseSettings())) is Decision.DISABLED

    @pytest.mark.parametrize("severity", ["low", "medium"])
    def test_below_minimum_severity(self, severity):
        assert decide(ResponsePolicy(ON), detection(severity)) is Decision.BELOW_SEVERITY

    def test_minimum_severity_is_configurable(self):
        policy = ResponsePolicy(ResponseSettings(enabled=True, min_severity="critical"))

        assert decide(policy, detection("high")) is Decision.BELOW_SEVERITY
        assert decide(policy, detection("critical")) is Decision.BLOCK

    def test_never_on_evidence_a_spoofed_address_could_produce(self):
        assert decide(ResponsePolicy(ON), established=False) is Decision.NOT_ESTABLISHED

    def test_protected_addresses(self):
        policy = ResponsePolicy(ON, protected_addresses=frozenset({ATTACKER}))

        assert decide(policy) is Decision.PROTECTED

    @pytest.mark.parametrize("src", ["127.0.0.1", "::1", "10.20.30.40"])
    def test_allowlisted_networks(self, src):
        policy = ResponsePolicy(
            ResponseSettings(enabled=True, allowlist=("127.0.0.0/8", "::1/128", "10.20.0.0/16"))
        )

        assert decide(policy, detection(src=src)) is Decision.PROTECTED

    def test_private_addresses_are_not_exempt_by_default(self):
        assert decide(ResponsePolicy(ON), detection(src="192.168.1.50")) is Decision.BLOCK

    def test_networks_are_never_blocked(self):
        assert decide(ResponsePolicy(ON), detection(src="10.0.0.0/24")) is Decision.PROTECTED

    def test_already_blocked(self):
        assert decide(ResponsePolicy(ON), already_blocked=True) is Decision.ALREADY_BLOCKED


class TestBlockLimit:
    def test_stops_at_the_limit_within_a_minute(self):
        policy = ResponsePolicy(ResponseSettings(enabled=True, max_per_minute=2))
        policy.record_block(0.0)
        policy.record_block(10.0)

        assert decide(policy, now=30.0) is Decision.RATE_LIMITED

    def test_allows_again_once_a_minute_has_passed(self):
        policy = ResponsePolicy(ResponseSettings(enabled=True, max_per_minute=2))
        policy.record_block(0.0)
        policy.record_block(10.0)

        assert decide(policy, now=61.0) is Decision.BLOCK

    def test_zero_means_never(self):
        policy = ResponsePolicy(ResponseSettings(enabled=True, max_per_minute=0))

        assert decide(policy) is Decision.RATE_LIMITED


class TestOrderOfChecks:
    def test_spoofable_evidence_is_reported_before_protection(self):
        policy = ResponsePolicy(ON, protected_addresses=frozenset({ATTACKER}))

        assert decide(policy, established=False) is Decision.NOT_ESTABLISHED

    def test_low_severity_is_reported_before_spoofability(self):
        assert (
            decide(ResponsePolicy(ON), detection("low"), established=False)
            is Decision.BELOW_SEVERITY
        )


class TestSettings:
    def test_unknown_severity_is_rejected(self):
        with pytest.raises(ValueError):
            ResponseSettings(min_severity="severe")

    def test_malformed_allowlist_is_rejected(self):
        with pytest.raises(ValueError):
            ResponseSettings(allowlist=("not-a-network",))

    def test_negative_limit_is_rejected(self):
        with pytest.raises(ValueError):
            ResponseSettings(max_per_minute=-1)


class TestEvidence:
    def test_brute_force_evidence_is_established(self):
        assert evidence_is_established(detection(established=True))

    def test_scan_evidence_is_not(self):
        assert not evidence_is_established(detection(distinct_ports=40))
