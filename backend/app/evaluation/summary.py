"""
A machine-readable summary of how each engine scores on the lab
recordings, for the dashboard's evaluation page.
"""

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.evaluation.recording import Recording
from app.evaluation.scoring import Score

# Written by 'python -m app.cli evaluation-summary'; inside the package so
# it ships with the API, including in the Docker image.
RESULTS_PATH = Path(__file__).resolve().parent / "results.json"

RECORDING_LABELS = {
    "baseline": "Development",
    "holdout": "Held-out",
    "holdout-web": "Held-out web",
    "holdout-sqli": "Held-out SQL injection",
    "holdout-ssh": "Held-out SSH",
    "spoofing": "Spoofing",
}

# What the evaluation page compares: the rules SentryWatch started from,
# run as they were (engine v1, docs/evaluation/original-rules), and today's
# engine (v2, with the current rules).
ENGINE_LABELS = {
    "original": "Original rules",
    "current": "Current engine",
}

# Names of the techniques the lab's attacks use (attack.mitre.org).
TECHNIQUE_NAMES = {
    "T1018": "Remote System Discovery",
    "T1046": "Network Service Discovery",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1190": "Exploit Public-Facing Application",
}


@dataclass(frozen=True)
class ScoredRecording:
    """
    One recording, scored by every engine.

    Attributes:
        recording: The recording
        scores: Its score for each engine, by engine name
    """

    recording: Recording
    scores: dict[str, Score]


def summarise(scored: list[ScoredRecording], generated: datetime | None = None) -> dict[str, Any]:
    """
    Build the summary the evaluation page shows.

    Each attack counts under its first ATT&CK technique, the one it was
    recorded to demonstrate.

    Args:
        scored: Every recording, scored by the same engines
        generated: When the summary was made (default: now, UTC)

    Returns:
        dict: JSON-ready summary: totals, by recording, by technique and
        false positives by rule, for each engine
    """
    engines = sorted({engine for item in scored for engine in item.scores})
    generated = generated or datetime.now(timezone.utc)
    by_recording = []
    technique_attacks: Counter[str] = Counter()
    technique_detected: dict[str, Counter[str]] = {engine: Counter() for engine in engines}
    false_by_rule: dict[str, Counter[str]] = {engine: Counter() for engine in engines}

    for item in scored:
        name = item.recording.directory.resolve().name
        row: dict[str, Any] = {
            "recording": name,
            "label": RECORDING_LABELS.get(name, name),
            "attacks": len(item.recording.episodes),
        }
        for episode in item.recording.episodes:
            technique_attacks[episode.attck_ids[0]] += 1
        for engine in engines:
            score = item.scores[engine]
            row[engine] = _counts(score)
            for result in score.episodes:
                if result.detected:
                    technique_detected[engine][result.episode.attck_ids[0]] += 1
            for scored_alert in score.alerts:
                if not scored_alert.is_true_positive:
                    false_by_rule[engine][scored_alert.alert.rule] += 1
        by_recording.append(row)

    totals = {
        engine: {
            key: sum(row[engine][key] for row in by_recording)
            for key in ("detected", "alerts", "false_positives")
        }
        | {"attacks": sum(row["attacks"] for row in by_recording)}
        for engine in engines
    }
    rules = sorted(
        {rule for counts in false_by_rule.values() for rule in counts},
        key=lambda rule: (-sum(false_by_rule[e][rule] for e in engines), rule),
    )
    return {
        "about": "How each engine scores on the committed lab recordings. Regenerate with "
        "'python -m app.cli evaluation-summary'; method: docs/evaluation/README.md.",
        "generated": generated.isoformat(timespec="seconds"),
        "engines": {engine: ENGINE_LABELS.get(engine, engine) for engine in engines},
        "totals": totals,
        "by_recording": by_recording,
        "by_technique": [
            {
                "id": technique,
                "name": TECHNIQUE_NAMES.get(technique, technique),
                "attacks": attacks,
                **{engine: technique_detected[engine][technique] for engine in engines},
            }
            for technique, attacks in sorted(technique_attacks.items())
        ],
        "false_positives_by_rule": [
            {"rule": rule, **{engine: false_by_rule[engine][rule] for engine in engines}}
            for rule in rules
        ],
    }


def _counts(score: Score) -> dict[str, int]:
    return {
        "detected": score.detected_episodes,
        "alerts": len(score.alerts),
        "false_positives": len(score.alerts) - score.true_positive_alerts,
    }


def same_results(first: dict[str, Any], second: dict[str, Any]) -> bool:
    """Whether two summaries hold the same results, whenever they were made."""

    def without_time(summary: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in summary.items() if key != "generated"}

    return without_time(first) == without_time(second)


def write_summary(summary: dict[str, Any], path: Path = RESULTS_PATH) -> None:
    """Write the summary as JSON."""
    path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")


def read_summary(path: Path = RESULTS_PATH) -> dict[str, Any] | None:
    """
    Read the summary, if one has been written.

    Raises:
        ValueError: If the file exists but isn't valid JSON
    """
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))
