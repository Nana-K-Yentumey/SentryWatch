"""Tests for scoring alerts against labelled attack episodes."""

import pytest

from app.evaluation.alerts import Alert
from app.evaluation.recording import Episode
from app.evaluation.scoring import TRUE_POSITIVE, MatchRule, score

ATTACKER, VICTIM, BENIGN = "10.0.0.10", "10.0.0.20", "10.0.0.30"
ROLES = {ATTACKER: "attacker", VICTIM: "victim", BENIGN: "benign"}
TECHNIQUES = {"Scan": ("T1046",), "Brute": ("T1110",), "Policy": ()}


def episode(start: float = 100, end: float = 110, attck=("T1046",), episode_id=1):
    return Episode(episode_id, "scan", tuple(attck), ATTACKER, start, end)


def alert(*times: float, rule: str = "Scan", src: str = ATTACKER):
    return Alert(
        rule=rule,
        severity="medium",
        src_ip=src,
        dest_ip=VICTIM,
        detection_times=list(times),
        attck_ids=TECHNIQUES[rule],
    )


def run(alerts, episodes):
    return score(alerts, episodes, ROLES)


class TestTruePositives:
    def test_matching_source_time_and_technique(self):
        result = run([alert(102)], [episode()])

        assert result.alerts[0].verdict == TRUE_POSITIVE
        assert result.episodes[0].detected
        assert result.episodes[0].time_to_detect == pytest.approx(2)

    def test_sub_technique_episode_matches_parent_rule(self):
        result = run([alert(102, rule="Brute")], [episode(attck=("T1110.001",))])

        assert result.alerts[0].is_true_positive

    def test_any_of_several_episode_techniques_matches(self):
        result = run([alert(102, rule="Brute")], [episode(attck=("T1190", "T1110"))])

        assert result.alerts[0].is_true_positive

    @pytest.mark.parametrize("t", [99.0, 115.0])
    def test_grace_period_around_the_episode(self, t: float):
        assert run([alert(t)], [episode()]).alerts[0].is_true_positive

    def test_detection_before_start_counts_as_zero_time_to_detect(self):
        result = run([alert(99.5)], [episode()])

        assert result.episodes[0].time_to_detect == 0.0

    def test_alert_opened_before_episode_counts_if_it_continues_into_it(self):
        assert run([alert(20, 105)], [episode()]).alerts[0].is_true_positive

    def test_earliest_matching_detection_sets_time_to_detect(self):
        result = run([alert(108), alert(103, rule="Scan", src=ATTACKER)], [episode()])

        assert result.episodes[0].time_to_detect == pytest.approx(3)


class TestFalsePositives:
    def test_benign_source(self):
        verdict = run([alert(102, src=BENIGN)], [episode()]).alerts[0].verdict

        assert verdict == "source is the benign host"

    def test_victim_source(self):
        verdict = run([alert(102, src=VICTIM)], [episode()]).alerts[0].verdict

        assert verdict == "source is the victim host"

    def test_unknown_source(self):
        verdict = run([alert(102, src="192.0.2.1")], [episode()]).alerts[0].verdict

        assert verdict == "source is the unknown host"

    def test_attacker_with_wrong_technique(self):
        verdict = run([alert(102, rule="Brute")], [episode()]).alerts[0].verdict

        assert verdict == "attacker traffic, rule doesn't match the attack"

    def test_rule_without_a_technique_never_matches(self):
        verdict = run([alert(102, rule="Policy")], [episode()]).alerts[0].verdict

        assert verdict == "attacker traffic, rule doesn't match the attack"

    def test_attacker_outside_any_episode(self):
        verdict = run([alert(500)], [episode()]).alerts[0].verdict

        assert verdict == "attacker traffic outside any attack"


class TestTotals:
    def test_recall_and_precision(self):
        episodes = [episode(100, 110, episode_id=1), episode(200, 210, episode_id=2)]
        alerts = [alert(105), alert(105, src=BENIGN), alert(105, src=VICTIM)]

        result = run(alerts, episodes)

        assert result.recall == pytest.approx(0.5)
        assert result.precision == pytest.approx(1 / 3)
        assert result.median_time_to_detect == pytest.approx(5)

    def test_one_alert_can_detect_several_episodes(self):
        episodes = [episode(100, 110, episode_id=1), episode(120, 130, episode_id=2)]

        result = run([alert(105, 125)], episodes)

        assert result.detected_episodes == 2
        assert result.true_positive_alerts == 1

    def test_nothing_to_score(self):
        result = run([], [])

        assert (result.recall, result.precision, result.median_time_to_detect) == (0, 0, None)


class TestDeclaredTechniques:
    def test_techniques_come_from_the_alert(self):
        declared = Alert(
            rule="Anything",
            severity="high",
            src_ip=ATTACKER,
            dest_ip=VICTIM,
            detection_times=[102],
            attck_ids=("T1046",),
        )

        assert run([declared], [episode()]).alerts[0].is_true_positive


class TestTechniquesOverlap:
    def test_parent_matches_sub_technique(self):
        from app.evaluation.scoring import techniques_overlap

        assert techniques_overlap(("T1110",), ("T1110.001",))
        assert techniques_overlap(("T1110.001",), ("T1110",))
        assert not techniques_overlap(("T1046",), ("T1018",))
        assert not techniques_overlap((), ("T1046",))


class TestRequestCounts:
    def test_counts_the_attackers_requests_during_the_episode(self):
        from app.evaluation.requests import RequestRecord

        requests = [
            RequestRecord(101, ATTACKER, ("T1046",)),
            RequestRecord(102, ATTACKER, ()),
            RequestRecord(103, BENIGN, ("T1046",)),  # someone else
            RequestRecord(300, ATTACKER, ("T1046",)),  # after the episode
            RequestRecord(104, ATTACKER, ("T1110",)),  # wrong technique
        ]

        result = score([], [episode()], ROLES, requests).episodes[0]

        assert (result.requests, result.requests_caught) == (3, 1)

    def test_no_requests_means_zero_counts(self):
        result = score([], [episode()], ROLES).episodes[0]

        assert (result.requests, result.requests_caught) == (0, 0)


class TestAnyAlertMatching:
    def run_any(self, alerts, episodes):
        return score(alerts, episodes, ROLES, match=MatchRule.ANY_ALERT)

    def test_rule_without_a_technique_counts(self):
        result = self.run_any([alert(102, rule="Policy")], [episode()])

        assert result.alerts[0].is_true_positive

    def test_reply_to_the_attacker_counts(self):
        reply = Alert(
            rule="Policy", severity="low", src_ip=VICTIM, dest_ip=ATTACKER, detection_times=[102]
        )

        assert self.run_any([reply], [episode()]).episodes[0].detected

    def test_alert_outside_the_attack_is_still_false(self):
        assert not self.run_any([alert(200, rule="Policy")], [episode()]).alerts[0].is_true_positive

    def test_alert_between_other_hosts_is_still_false(self):
        other = Alert(
            rule="Policy", severity="low", src_ip=BENIGN, dest_ip=VICTIM, detection_times=[102]
        )

        assert self.run_any([other], [episode()]).alerts[0].verdict == "source is the benign host"

    def test_strict_matching_is_the_default(self):
        assert not run([alert(102, rule="Policy")], [episode()]).alerts[0].is_true_positive


class TestDetectionAlone:
    def test_attack_detected_alone_keeps_its_credit(self):
        result = score([alert(103)], [episode()], ROLES, alone={1: [alert(105)]})

        assert result.episodes[0].detected
        assert result.episodes[0].time_to_detect == 5

    def test_attack_not_detected_alone_loses_its_credit(self):
        # The full replay's detection rested on an earlier attack's traffic.
        result = score([alert(103)], [episode()], ROLES, alone={1: []})

        assert not result.episodes[0].detected
        assert result.episodes[0].detecting_rules == set()

    def test_alert_stays_a_true_positive_without_credit(self):
        result = score([alert(103)], [episode()], ROLES, alone={1: []})

        assert result.alerts[0].verdict == TRUE_POSITIVE

    def test_alone_detection_must_come_from_the_same_rule(self):
        brute = episode(attck=("T1046", "T1110"))

        result = score([alert(103)], [brute], ROLES, alone={1: [alert(104, rule="Brute")]})

        assert not result.episodes[0].detected

    def test_detection_alone_without_one_in_the_full_replay_is_not_enough(self):
        result = score([], [episode()], ROLES, alone={1: [alert(104)]})

        assert not result.episodes[0].detected
