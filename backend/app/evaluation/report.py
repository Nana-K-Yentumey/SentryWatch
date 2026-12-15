"""Writing evaluation results as a Markdown report."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from app.detection.replay import ReplaySummary
from app.evaluation.alerts import GROUPING_WINDOW_SECONDS
from app.evaluation.response_sim import SimulatedBlock
from app.evaluation.scoring import GRACE_AFTER_SECONDS, GRACE_BEFORE_SECONDS, Score
from app.response.policy import Decision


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
        response: What automatic blocking would have done, if simulated
    """

    recording_name: str
    engine: str
    rule_count: int
    replay: ReplaySummary
    replay_seconds: float
    response: Optional["ResponseSummary"] = None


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
        *([_response(info.response)] if info.response else []),
        _method(info),
    ]
    return "\n\n".join(sections) + "\n"


def percent(value: float) -> str:
    """A share as a whole percentage, e.g. "42%"."""
    return f"{value:.0%}"


def seconds(value: Optional[float]) -> str:
    """Seconds to one decimal place, or a dash when unknown."""
    return "—" if value is None else f"{value:.1f} s"


def table(header: list[str], rows: list[list[str]]) -> str:
    """A Markdown table."""
    lines = [
        "| " + " | ".join(header) + " |",
        "|" + "|".join("---" for _ in header) + "|",
    ]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


def _summary(score: Score, info: RunInfo) -> str:
    rate = info.replay.packets_read / info.replay_seconds if info.replay_seconds else 0.0
    rows = [
        [
            "Attack episodes detected (recall)",
            f"{score.detected_episodes} of {len(score.episodes)} ({percent(score.recall)})",
        ],
        ["Alerts raised", str(len(score.alerts))],
        [
            "Alerts that point at a real attack (precision)",
            f"{score.true_positive_alerts} of {len(score.alerts)} ({percent(score.precision)})",
        ],
        ["False-positive alerts", str(len(score.alerts) - score.true_positive_alerts)],
        ["Median time to detect", seconds(score.median_time_to_detect)],
        [
            "Web attack requests caught",
            _requests_caught(
                sum(r.requests_caught for r in score.episodes),
                sum(r.requests for r in score.episodes),
            ),
        ],
        [
            "Packets replayed",
            f"{info.replay.packets_read:,} ({info.replay.packets_inspected:,} IP or ARP)",
        ],
        ["Per-packet detections", f"{info.replay.detections:,}"],
        ["Replay throughput", f"{rate:,.0f} packets/s"],
    ]
    return "## Summary\n\n" + table(["Measure", "Result"], rows)


def _episodes(score: Score) -> str:
    rows = []
    for result in score.episodes:
        episode = result.episode
        rows.append(
            [
                str(episode.episode_id),
                f"`{episode.name}`",
                ", ".join(episode.attck_ids),
                episode.evasion or "—",
                "yes" if result.detected else "**no**",
                seconds(result.time_to_detect),
                _requests_caught(result.requests_caught, result.requests),
                ", ".join(sorted(result.detecting_rules)) or "—",
            ]
        )
    header = [
        "#",
        "Attack",
        "ATT&CK",
        "Evasion",
        "Detected",
        "Time to detect",
        "Requests caught",
        "Detected by",
    ]
    return "## Attack episodes\n\n" + table(header, rows)


def _requests_caught(caught: int, total: int) -> str:
    return "—" if total == 0 else f"{caught} of {total} ({caught / total:.0%})"


def _alerts_by_rule(score: Score, info: RunInfo) -> str:
    totals: Counter[str] = Counter()
    true_positives: Counter[str] = Counter()
    techniques: dict[str, tuple[str, ...]] = {}
    for scored in score.alerts:
        totals[scored.alert.rule] += 1
        true_positives[scored.alert.rule] += scored.is_true_positive
        techniques[scored.alert.rule] = scored.alert.attck_ids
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
    return "## Alerts by rule\n\n" + table(header, rows)


def _false_positives_by_reason(score: Score) -> str:
    reasons = Counter(s.verdict for s in score.alerts if not s.is_true_positive)
    rows = [[reason, str(count)] for reason, count in reasons.most_common()]
    if not rows:
        return "## False positives by reason\n\nNone."
    return "## False positives by reason\n\n" + table(["Reason", "Alerts"], rows)


@dataclass(frozen=True)
class ResponseSummary:
    """
    Attributes:
        blocks: Blocks the response policy would have made
        decisions: How many detections ended in each decision
        host_roles: Role of each lab address
        min_severity: Minimum severity the simulation used
    """

    blocks: list[SimulatedBlock]
    decisions: dict[str, int]
    host_roles: dict[str, str]
    min_severity: str = "high"


def _response(summary: ResponseSummary) -> str:
    innocent = [b for b in summary.blocks if summary.host_roles.get(b.address) != "attacker"]
    lines = [
        "## Response simulation",
        "",
        "What automatic blocking would have done if switched on, with minimum "
        f"severity {summary.min_severity} and established connections only (see "
        "`docs/RESPONSE.md`). Only gateway hosts are protected, as the lab sensor "
        "sits on the bridge.",
        "",
        f"**Hosts other than the attacker that would be blocked: {len(innocent)}**",
        "",
    ]
    if summary.blocks:
        rows = [
            [
                b.address,
                summary.host_roles.get(b.address, "unknown"),
                datetime.fromtimestamp(b.at, timezone.utc).strftime("%H:%M:%S"),
                b.rule,
            ]
            for b in sorted(summary.blocks, key=lambda b: b.at)
        ]
        lines.append(table(["Address", "Role", "Blocked at (UTC)", "Because of"], rows))
    else:
        lines.append("No address would be blocked.")
    decision_rows = [
        [Decision[name].value, str(count)]
        for name, count in sorted(summary.decisions.items(), key=lambda kv: -kv[1])
    ]
    if decision_rows:
        lines += ["", table(["Decision per detection", "Count"], decision_rows)]
    return "\n".join(lines)


def _method(info: RunInfo) -> str:
    return "\n".join(
        [
            "## Method",
            "",
            "- **Replay:** every packet in the recording goes through the rules, in "
            "capture order, timed by its capture time.",
            "- **Alerts:** detections are folded into alerts as the live engine does: "
            "same rule, source and destination, within "
            f"{GROUPING_WINDOW_SECONDS} s of the alert's previous packet.",
            "- **True positive:** an alert with a detection from the attack's source, "
            f"between {GRACE_BEFORE_SECONDS:g} s before the attack started and "
            f"{GRACE_AFTER_SECONDS:g} s after it ended, from a rule or detector that "
            "declares one of the attack's ATT&CK techniques (sub-techniques match "
            "their parent). Rules that declare none never count as detecting an attack.",
            "- **False positive:** every other alert, including alerts on attack "
            "traffic from a rule meant for a different technique.",
            "- **Detected:** an attack with a true-positive alert that the same rule "
            "also raises when the attack's time window is replayed alone, through a "
            "fresh engine with no history. A detection resting on an earlier attack's "
            "traffic doesn't count. Time to detect comes from that replay.",
            "- **Requests caught:** for attacks that send HTTP requests, how many of the "
            "requests the attack's source sent during the attack raised a detection for "
            "the attack's technique. An attack can count as detected while most of its "
            "requests go unrecognised.",
            "- **Recall** is the share of attack episodes with at least one "
            "true-positive alert; **precision** is the share of alerts that are "
            "true positives.",
            "- **Throughput** is replay speed on the evaluation machine, not live capture speed.",
        ]
    )
