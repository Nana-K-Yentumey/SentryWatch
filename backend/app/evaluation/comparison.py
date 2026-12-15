"""Side-by-side scoring of SentryWatch and Suricata on one recording."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from app.evaluation.alerts import Alert
from app.evaluation.recording import Episode
from app.evaluation.report import percent, seconds, table
from app.evaluation.scoring import EpisodeResult, MatchRule, Score, score

_MOST_RULES_LISTED = 4
_MOST_FALSE_POSITIVE_RULES = 8


@dataclass(frozen=True)
class ToolRun:
    """
    One tool's alerts on a recording and how long it took.

    Attributes:
        name: Tool name for the report
        alerts: The tool's alerts, grouped as the live engine groups them
        alone: The tool's alerts from replaying each attack alone, by episode
            ID, if it was run that way (see app.evaluation.isolation)
        processing_seconds: Time spent on the packets, if known
        wall_seconds: Total run time, start-up included, if known
        setup: One line describing version, rules and settings
    """

    name: str
    alerts: list[Alert]
    processing_seconds: Optional[float]
    wall_seconds: Optional[float]
    setup: str
    alone: Optional[dict[int, list[Alert]]] = None


@dataclass(frozen=True)
class ComparisonInput:
    """
    Attributes:
        recording_name: Name of the recording
        episodes: Ground truth
        host_roles: Role of each lab address
        packets: Packets in the recording
        tools: The runs to compare, in report order
    """

    recording_name: str
    episodes: list[Episode]
    host_roles: dict[str, str]
    packets: int
    tools: list[ToolRun]


def render_comparison(data: ComparisonInput, generated: Optional[datetime] = None) -> str:
    """
    Score every tool both ways (see docs/COMPARISON.md) and render Markdown.

    Args:
        data: What to compare
        generated: Report time (default: now, UTC)

    Returns:
        str: The report
    """
    generated = generated or datetime.now(timezone.utc)
    scores = {
        (tool.name, rule): score(
            tool.alerts, data.episodes, data.host_roles, match=rule, alone=tool.alone
        )
        for tool in data.tools
        for rule in MatchRule
    }
    columns = [(tool.name, rule) for tool in data.tools for rule in MatchRule]
    sections = [
        f"# SentryWatch and Suricata: {data.recording_name}",
        f"Generated {generated:%Y-%m-%d %H:%M} UTC. Method: `docs/COMPARISON.md`.",
        "\n".join(f"- **{tool.name}:** {tool.setup}" for tool in data.tools),
        _summary(scores, columns),
        _episodes(scores, columns, data.episodes),
        _detecting_rules(scores, data.tools, data.episodes),
        _false_positives(scores, data.tools),
        _speed(data),
        "**Scores:** *strict* counts an alert only if its rule declares the attack's "
        "ATT&CK technique; *any alert* counts any alert raised during the attack with "
        "the attacker as its source or destination.",
    ]
    return "\n\n".join(sections) + "\n"


def _column_title(column: tuple[str, MatchRule]) -> str:
    name, rule = column
    return f"{name}, {'strict' if rule is MatchRule.TECHNIQUE else 'any alert'}"


def _summary(scores: dict[tuple[str, MatchRule], Score], columns: list) -> str:
    rows = [
        ["Attacks detected"]
        + [f"{scores[c].detected_episodes} of {len(scores[c].episodes)}" for c in columns],
        ["Alerts"] + [str(len(scores[c].alerts)) for c in columns],
        ["Alerts that point at a real attack"]
        + [
            f"{scores[c].true_positive_alerts} ({percent(scores[c].precision)})"
            if scores[c].alerts
            else "—"
            for c in columns
        ],
        ["False-positive alerts"]
        + [str(len(scores[c].alerts) - scores[c].true_positive_alerts) for c in columns],
        ["Median time to detect"] + [seconds(scores[c].median_time_to_detect) for c in columns],
    ]
    return "## Summary\n\n" + table(["Measure"] + [_column_title(c) for c in columns], rows)


def _detected(result: EpisodeResult) -> str:
    return f"yes, {seconds(result.time_to_detect)}" if result.detected else "**no**"


def _episodes(scores: dict, columns: list, episodes: list[Episode]) -> str:
    rows = []
    for index, episode in enumerate(episodes):
        rows.append(
            [str(episode.episode_id), f"`{episode.name}`", ", ".join(episode.attck_ids)]
            + [_detected(scores[c].episodes[index]) for c in columns]
        )
    header = ["#", "Attack", "ATT&CK"] + [_column_title(c) for c in columns]
    return "## Attack episodes\n\n" + table(header, rows)


def _rule_list(rules: set[str]) -> str:
    if not rules:
        return "—"
    names = sorted(rules)
    shown = ", ".join(names[:_MOST_RULES_LISTED])
    extra = len(names) - _MOST_RULES_LISTED
    return shown + (f", and {extra} more" if extra > 0 else "")


def _detecting_rules(scores: dict, tools: list[ToolRun], episodes: list[Episode]) -> str:
    rows = []
    for index, episode in enumerate(episodes):
        rows.append(
            [f"`{episode.name}`"]
            + [
                _rule_list(scores[(tool.name, MatchRule.ANY_ALERT)].episodes[index].detecting_rules)
                for tool in tools
            ]
        )
    return "## Rules that fired during each attack (any-alert score)\n\n" + table(
        ["Attack"] + [tool.name for tool in tools], rows
    )


def _false_positives(scores: dict, tools: list[ToolRun]) -> str:
    parts = [
        "## False positives (any-alert score)\n\n"
        "Suricata's severities 1, 2 and 3–4 are shown as high, medium and low."
    ]
    for tool in tools:
        false = [
            s.alert
            for s in scores[(tool.name, MatchRule.ANY_ALERT)].alerts
            if not s.is_true_positive
        ]
        if not false:
            parts.append(f"**{tool.name}:** none.")
            continue
        by_severity = Counter(alert.severity for alert in false)
        severity_text = ", ".join(
            f"{by_severity[level]} {level}"
            for level in ("critical", "high", "medium", "low")
            if by_severity[level]
        )
        by_rule = Counter((alert.rule, alert.src_ip) for alert in false)
        rows = [
            [rule, source, str(count)]
            for (rule, source), count in by_rule.most_common(_MOST_FALSE_POSITIVE_RULES)
        ]
        more = len(by_rule) - _MOST_FALSE_POSITIVE_RULES
        parts.append(
            f"**{tool.name}:** {len(false)} ({severity_text} severity).\n\n"
            + table(["Rule", "Source", "Alerts"], rows)
            + (f"\n\nAnd {more} more rule and source pairs." if more > 0 else "")
        )
    return "\n\n".join(parts)


def _rate(packets: int, seconds: Optional[float]) -> str:
    if not seconds:
        return "—"
    return f"{packets / seconds:,.0f} packets/s"


def _speed(data: ComparisonInput) -> str:
    rows = [
        [
            tool.name,
            seconds(tool.processing_seconds),
            _rate(data.packets, tool.processing_seconds),
            seconds(tool.wall_seconds),
        ]
        for tool in data.tools
    ]
    return (
        f"## Speed ({data.packets:,} packets)\n\n"
        + table(["Tool", "Processing time", "Throughput", "Total run time"], rows)
        + "\n\nSuricata's processing time is its own figure, from engine start to stop; "
        "its total run time includes loading and compiling its rules in Docker. "
        "SentryWatch's is the replay alone. With recordings this small, "
        "fixed costs weigh heavily, so treat the throughput as rough."
    )
