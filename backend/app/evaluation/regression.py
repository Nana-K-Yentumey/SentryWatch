"""
Detection regression check: compare a run on the lab recordings with a
committed baseline, so a change can't quietly lose detections or add
false alarms.
"""

import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class RecordingResult:
    """
    What the engine did on one recording.

    Attributes:
        episodes: Number of attack episodes in the recording
        detected: Names of the episodes it detected, sorted
        false_positives: Alerts that don't point at a real attack
    """

    episodes: int
    detected: tuple[str, ...]
    false_positives: int


@dataclass(frozen=True)
class Comparison:
    """
    Attributes:
        regressions: Ways the run is worse than the baseline; any fails the check
        improvements: Ways it is better, which the baseline should take up
    """

    regressions: list[str]
    improvements: list[str]


class BaselineError(ValueError):
    """The baseline file can't be read."""


def compare(
    baseline: dict[str, RecordingResult], current: dict[str, RecordingResult]
) -> Comparison:
    """
    Compare a run with the baseline, recording by recording.

    A regression is a recording missing from the run, an episode the
    baseline detects that the run doesn't, or more false positives.

    Args:
        baseline: Committed results, by recording name
        current: This run's results, by recording name

    Returns:
        Comparison: Regressions and improvements, each one sentence
    """
    regressions: list[str] = []
    improvements: list[str] = []
    for name, expected in sorted(baseline.items()):
        actual = current.get(name)
        if actual is None:
            regressions.append(f"{name}: recording not checked")
            continue
        for episode in sorted(set(expected.detected) - set(actual.detected)):
            regressions.append(f"{name}: `{episode}` is no longer detected")
        for episode in sorted(set(actual.detected) - set(expected.detected)):
            improvements.append(f"{name}: `{episode}` is now detected")
        if actual.false_positives > expected.false_positives:
            regressions.append(
                f"{name}: false positives rose from {expected.false_positives} "
                f"to {actual.false_positives}"
            )
        elif actual.false_positives < expected.false_positives:
            improvements.append(
                f"{name}: false positives fell from {expected.false_positives} "
                f"to {actual.false_positives}"
            )
    for name in sorted(set(current) - set(baseline)):
        improvements.append(f"{name}: not in the baseline yet")
    return Comparison(regressions, improvements)


def load_baseline(path: Path) -> dict[str, RecordingResult]:
    """
    Read a baseline written by save_baseline.

    Raises:
        BaselineError: If the file can't be read or isn't a baseline
    """
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return {
            name: RecordingResult(
                episodes=int(entry["episodes"]),
                detected=tuple(sorted(entry["detected"])),
                false_positives=int(entry["false_positives"]),
            )
            for name, entry in raw["recordings"].items()
        }
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise BaselineError(f"{path}: {e}") from e


def save_baseline(path: Path, results: dict[str, RecordingResult]) -> None:
    """Write results as the new baseline, sorted so diffs stay readable."""
    data = {
        "about": "Detection regression baseline; see docs/evaluation/README.md. "
        "Update with: python -m app.cli check-detections --write",
        "recordings": {name: asdict(results[name]) for name in sorted(results)},
    }
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
