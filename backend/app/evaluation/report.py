"""Writing evaluation results as a Markdown report."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from app.detection.replay import ReplaySummary
from app.evaluation.scoring import (
    GRACE_AFTER_SECONDS,
    GRACE_BEFORE_SECONDS,
    Score,
    alert_techniques,
)
from app.evaluation.alerts import GROUPING_WINDOW_SECONDS


@dataclass(frozen=True)
class RunInfo:
    """
    Context for a report.

    Attributes:
        recording_name: Name of the recording directory
        engine: Short description of what was evaluated
        rule_count: Number of enabled content rules
        replay: Packet counts from the replay
        replay_seconds: Wall-clock time the replay took
        rule_techniques: ATT&CK IDs for rules whose detections declare none
    """

    recording_name: str
    engine: str
    rule_count: int
    replay: ReplaySummary
    replay_seconds: float
    rule_techniques: dict[str, tuple[str, ...]]


def render_report(score: Score, info: RunInfo, generated: Optional[datetime] = None) -> str:
    """
    Render a scored recording as Markdown.

    Args:
        score: Scoring results
        info: What was evaluated and how the replay went
        generated: Report time (default: now, UTC)

    Returns:
        str: The report
    """
    generated = generated or datetime.now(timezone.utc)
    sections = [
        f"# Detection evaluation: {info.recording_name}",
        f"Generated {generated:%Y-%m-%d %H:%M} UTC. Engine: {info.engine}, "
        f"{info.rule_count} enabled content rules.",
        _summary(score, info),
        _episodes(score),
        _alerts_by_rule(score, info),
        _false_positives_by_reason(score),
        _method(info),
    ]
    return "\n\n".join(sections) + "\n"


def _percent(value: float) -> str:
    return f"{value:.0%}"


def _seconds(value: Optional[float]) -> str:
    return "—" if value is None else f"{value:.1f} s"


def _table(header: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(header) + " |",
        "|" + "|".join("---" for _ in header) + "|",
    ]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


def _summary(score: Score, info: RunInfo) -> str:
    rate = info.replay.packets_read / info.replay_seconds if info.replay_seconds else 0.0
    rows = [
        ["Attack episodes detected (recall)",
         f"{score.detected_episodes} of {len(score.episodes)} ({_percent(score.recall)})"],
        ["Alerts raised", str(len(score.alerts))],
        ["Alerts that point at a real attack (precision)",
         f"{score.true_positive_alerts} of {len(score.alerts)} ({_percent(score.precision)})"],
        ["False-positive alerts", str(len(score.alerts) - score.true_positive_alerts)],
        ["Median time to detect", _seconds(score.median_time_to_detect)],
        ["Packets replayed", f"{info.replay.packets_read:,} ({info.replay.packets_inspected:,} IP or ARP)"],
        ["Per-packet detections", f"{info.replay.detections:,}"],
        ["Replay throughput", f"{rate:,.0f} packets/s"],
    ]
    return "## Summary\n\n" + _table(["Measure", "Result"], rows)


def _episodes(score: Score) -> str:
    rows = []
    for result in score.episodes:
        episode = result.episode
        rows.append([
            str(episode.episode_id),
            f"`{episode.name}`",
            ", ".join(episode.attck_ids),
            episode.evasion or "—",
            "yes" if result.detected else "**no**",
            _seconds(result.time_to_detect),
            ", ".join(sorted(result.detecting_rules)) or "—",
        ])
    header = ["#", "Attack", "ATT&CK", "Evasion", "Detected", "Time to detect", "Detected by"]
    return "## Attack episodes\n\n" + _table(header, rows)


def _alerts_by_rule(score: Score, info: RunInfo) -> str:
    totals: Counter[str] = Counter()
    true_positives: Counter[str] = Counter()
    techniques: dict[str, tuple[str, ...]] = {}
    for scored in score.alerts:
        totals[scored.alert.rule] += 1
        true_positives[scored.alert.rule] += scored.is_true_positive
        techniques[scored.alert.rule] = alert_techniques(scored.alert, info.rule_techniques)
    rows = [
        [
            rule,
            ", ".join(techniques[rule]) or "none",
            str(total),
            str(true_positives[rule]),
            str(total - true_positives[rule]),
        ]
        for rule, total in totals.most_common()
    ]
    header = ["Rule", "Scored as", "Alerts", "True positive", "False positive"]
    return "## Alerts by rule\n\n" + _table(header, rows)


def _false_positives_by_reason(score: Score) -> str:
    reasons = Counter(s.verdict for s in score.alerts if not s.is_true_positive)
    rows = [[reason, str(count)] for reason, count in reasons.most_common()]
    if not rows:
        return "## False positives by reason\n\nNone."
    return "## False positives by reason\n\n" + _table(["Reason", "Alerts"], rows)


def _method(info: RunInfo) -> str:
    return "\n".join([
        "## Method",
        "",
        "- **Replay:** every packet in the recording goes through the rules, in "
        "capture order, timed by its capture time.",
        "- **Alerts:** detections are folded into alerts as the live engine does: "
        "same rule, source and destination, within "
        f"{GROUPING_WINDOW_SECONDS} s of the alert's previous packet.",
        "- **True positive:** an alert with a detection from the attack's source, "
        f"between {GRACE_BEFORE_SECONDS:g} s before the attack started and "
        f"{GRACE_AFTER_SECONDS:g} s after it ended, from a rule mapped to the "
        "attack's ATT&CK technique (sub-techniques match their parent). "
        "Behaviour detectors declare their technique; content rules are scored "
        "with the table in `app/evaluation/rule_techniques.py`.",
        "- **False positive:** every other alert, including alerts on attack "
        "traffic from a rule meant for a different technique.",
        "- **Recall** is the share of attack episodes with at least one "
        "true-positive alert; **precision** is the share of alerts that are "
        "true positives.",
        "- **Throughput** is replay speed on the evaluation machine, not live "
        "capture speed.",
    ])
