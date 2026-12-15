"""Scoring alerts against labelled attack episodes."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from statistics import median
from typing import Optional

from app.evaluation.alerts import Alert
from app.evaluation.recording import Episode
from app.evaluation.requests import RequestRecord

# Packets can be captured slightly before the attack's recorded start (the
# clock is read just before the tool launches) and replies can trail its end.
GRACE_BEFORE_SECONDS = 1.0
GRACE_AFTER_SECONDS = 5.0

TRUE_POSITIVE = "true positive"


class MatchRule(Enum):
    """
    When an alert counts as detecting an attack.

    TECHNIQUE: the alert's source is the attacker, and its rule declares
    one of the attack's ATT&CK techniques. ANY_ALERT: the attacker is the
    alert's source or destination, whatever the rule; used to compare with
    tools whose rules mostly declare no technique.
    """

    TECHNIQUE = "technique declared"
    ANY_ALERT = "any alert"


@dataclass
class EpisodeResult:
    """
    How well one attack episode was detected.

    Attributes:
        episode: The attack
        detecting_rules: Rules with a true-positive alert for this episode
        first_detection: Capture time of the earliest matching detection
        requests: HTTP requests the attack's source sent during the attack
        requests_caught: Those that raised a detection for the attack's
            technique
    """

    episode: Episode
    detecting_rules: set[str] = field(default_factory=set)
    first_detection: Optional[float] = None
    requests: int = 0
    requests_caught: int = 0

    @property
    def detected(self) -> bool:
        return self.first_detection is not None

    @property
    def time_to_detect(self) -> Optional[float]:
        """Seconds from the attack's start to its first detection."""
        if self.first_detection is None:
            return None
        return max(0.0, self.first_detection - self.episode.start)


@dataclass
class ScoredAlert:
    """An alert and its verdict: TRUE_POSITIVE or why it is a false positive."""

    alert: Alert
    verdict: str

    @property
    def is_true_positive(self) -> bool:
        return self.verdict == TRUE_POSITIVE


@dataclass
class Score:
    """Results of scoring one recording."""

    episodes: list[EpisodeResult]
    alerts: list[ScoredAlert]

    @property
    def detected_episodes(self) -> int:
        return sum(result.detected for result in self.episodes)

    @property
    def recall(self) -> float:
        """Share of attack episodes with at least one true-positive alert."""
        return self.detected_episodes / len(self.episodes) if self.episodes else 0.0

    @property
    def true_positive_alerts(self) -> int:
        return sum(scored.is_true_positive for scored in self.alerts)

    @property
    def precision(self) -> float:
        """Share of alerts that point at a real attack."""
        return self.true_positive_alerts / len(self.alerts) if self.alerts else 0.0

    @property
    def median_time_to_detect(self) -> Optional[float]:
        times = [r.time_to_detect for r in self.episodes if r.time_to_detect is not None]
        return median(times) if times else None


def score(
    alerts: list[Alert],
    episodes: list[Episode],
    host_roles: dict[str, str],
    requests: Sequence[RequestRecord] = (),
    match: MatchRule = MatchRule.TECHNIQUE,
    alone: Optional[Mapping[int, Sequence[Alert]]] = None,
) -> Score:
    """
    Decide which alerts are true positives and which episodes were detected.

    An alert is a true positive when one of its detections comes from an
    episode's source, inside the episode's time window (with a small grace
    period), and its rule declares one of the episode's ATT&CK techniques.
    Rules that declare none never match an episode. Every
    other alert is a false positive, labelled with the role of its source.

    With `alone`, an episode also has to be detected, by the same rule, when
    replayed alone (see app.evaluation.isolation), so a detection resting on
    an earlier attack's traffic isn't credited to it. Its time to detect then
    comes from that replay. Alert verdicts don't change.

    Args:
        alerts: Alerts to score, from group_into_alerts
        episodes: Ground truth
        host_roles: Role of each lab address, for labelling false positives
        requests: HTTP requests seen during replay, for per-request rates
        match: When an alert counts as detecting an attack (see MatchRule)
        alone: Alerts from replaying each episode alone, by episode ID

    Returns:
        Score: Per-episode and per-alert results
    """
    results = [EpisodeResult(episode) for episode in episodes]
    scored: list[ScoredAlert] = []
    for alert in alerts:
        techniques = alert.attck_ids
        matched = False
        for result in results:
            first = _first_match(alert, result.episode, techniques, match)
            if first is None:
                continue
            matched = True
            result.detecting_rules.add(alert.rule)
            if result.first_detection is None or first < result.first_detection:
                result.first_detection = first
        verdict = TRUE_POSITIVE if matched else _false_positive_reason(alert, episodes, host_roles)
        scored.append(ScoredAlert(alert, verdict))
    if alone is not None:
        for result in results:
            _require_detection_alone(result, alone.get(result.episode.episode_id, ()), match)
    for result in results:
        _count_requests(result, requests)
    return Score(episodes=results, alerts=scored)


def _require_detection_alone(
    result: EpisodeResult, alerts: Sequence[Alert], match: MatchRule
) -> None:
    """Keep only the detecting rules that also detect the episode on its own."""
    first_by_rule: dict[str, float] = {}
    for alert in alerts:
        if alert.rule not in result.detecting_rules:
            continue
        first = _first_match(alert, result.episode, alert.attck_ids, match)
        if first is not None and first < first_by_rule.get(alert.rule, float("inf")):
            first_by_rule[alert.rule] = first
    result.detecting_rules = set(first_by_rule)
    result.first_detection = min(first_by_rule.values(), default=None)


def _count_requests(result: EpisodeResult, requests: Sequence[RequestRecord]) -> None:
    episode = result.episode
    during = [r for r in requests if r.src_ip == episode.src_ip and in_window(r.timestamp, episode)]
    result.requests = len(during)
    result.requests_caught = sum(
        techniques_overlap(r.techniques, episode.attck_ids) for r in during
    )


def techniques_overlap(rule_ids: tuple[str, ...], episode_ids: tuple[str, ...]) -> bool:
    """
    Whether a detector's techniques cover an episode's.

    Two IDs match when they share a parent technique, so a detector for
    T1110 (Brute Force) matches an episode of T1110.001 (Password Guessing).
    """
    rule_parents = {technique.split(".")[0] for technique in rule_ids}
    return any(technique.split(".")[0] in rule_parents for technique in episode_ids)


def in_window(timestamp: float, episode: Episode) -> bool:
    """Whether a capture time falls in an episode's window, with the grace periods."""
    return episode.start - GRACE_BEFORE_SECONDS <= timestamp <= episode.end + GRACE_AFTER_SECONDS


def _first_match(
    alert: Alert, episode: Episode, techniques: tuple[str, ...], match: MatchRule
) -> Optional[float]:
    if match is MatchRule.ANY_ALERT:
        if episode.src_ip not in (alert.src_ip, alert.dest_ip):
            return None
    elif alert.src_ip != episode.src_ip or not techniques_overlap(techniques, episode.attck_ids):
        return None
    return next((t for t in alert.detection_times if in_window(t, episode)), None)


def _false_positive_reason(
    alert: Alert, episodes: list[Episode], host_roles: dict[str, str]
) -> str:
    role = host_roles.get(alert.src_ip, "unknown")
    if role != "attacker":
        return f"source is the {role} host"
    during_attack = any(
        alert.src_ip == episode.src_ip and any(in_window(t, episode) for t in alert.detection_times)
        for episode in episodes
    )
    if during_attack:
        return "attacker traffic, rule doesn't match the attack"
    return "attacker traffic outside any attack"
