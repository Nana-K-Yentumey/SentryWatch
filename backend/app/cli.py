"""
Command-line tools for SentryWatch.

Usage:
    python -m app.cli replay CAPTURE.pcap [--engine v1|v2] [--rules-dir DIR]
                                          [--output FILE]
    python -m app.cli evaluate RECORDING_DIR [--engine v1|v2] [--rules-dir DIR]
                                             [--output FILE]

replay runs a recorded capture through the detection rules and writes one
JSON object per detection, one per line (JSON Lines), to FILE or stdout.
A summary goes to stderr.

evaluate replays a labelled recording from lab/run_lab.py, scores the
alerts against its attack episodes and writes a Markdown report to FILE
or stdout.

--engine picks what runs: v2 (the default) is what the live engine runs,
the behaviour detectors (port scan, host sweep, brute force) plus the
content rules they don't replace; v1 is the content rules alone.

Exit codes:
    0  replay finished
    1  the capture, recording or rules could not be read, or the output
       not written
    2  invalid command-line arguments
"""

import argparse
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Optional, TextIO

from loguru import logger
from scapy.error import Scapy_Exception

from app.core.config import settings
from app.detection import (
    BehaviourDetector,
    ContentRuleDetector,
    Detection,
    Detector,
    DetectorSet,
    load_enabled_signatures,
)
from app.detection.replay import replay_pcap
from app.evaluation.alerts import group_into_alerts
from app.evaluation.recording import RecordingError, load_recording
from app.evaluation.requests import RequestTally
from app.evaluation.response_sim import ResponseSimulation
from app.detection.connections import ConnectionTable
from app.response.policy import SEVERITY_ORDER, ResponsePolicy, ResponseSettings
from app.evaluation.report import ResponseSummary, RunInfo, render_report
from app.evaluation.scoring import score

EXIT_OK = 0
EXIT_INPUT_ERROR = 1

ENGINES = {
    "v1": "content rules (per-packet signature matching)",
    "v2": "behaviour detectors and the content rules they don't replace",
}
DEFAULT_ENGINE = "v2"  # what the live engine runs


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli", description="Command-line tools for SentryWatch."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    replay = commands.add_parser(
        "replay", help="Run a recorded capture through the detection rules."
    )
    replay.add_argument("capture", type=Path, help="pcap or pcapng file to replay")
    _add_engine_argument(replay)
    replay.add_argument(
        "--rules-dir",
        type=Path,
        default=settings.SIGNATURES_DIR,
        help="directory holding default.json and custom.json (default: %(default)s)",
    )
    replay.add_argument(
        "--output",
        type=Path,
        help="write detections to this JSON Lines file instead of stdout",
    )

    evaluate = commands.add_parser(
        "evaluate", help="Score detection against a labelled lab recording."
    )
    evaluate.add_argument(
        "recording", type=Path, help="directory written by lab/run_lab.py"
    )
    _add_engine_argument(evaluate)
    evaluate.add_argument(
        "--rules-dir",
        type=Path,
        default=settings.SIGNATURES_DIR,
        help="directory holding default.json and custom.json (default: %(default)s)",
    )
    evaluate.add_argument(
        "--output", type=Path, help="write the Markdown report to this file"
    )
    evaluate.add_argument(
        "--block-min-severity",
        choices=list(SEVERITY_ORDER),
        default=ResponseSettings().min_severity,
        help="minimum severity for the automatic-blocking simulation; lower it to "
        "check that the other rules alone stop unsafe blocks (default: %(default)s)",
    )
    return parser


def _add_engine_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--engine",
        choices=sorted(ENGINES),
        default=DEFAULT_ENGINE,
        help="v2: behaviour detectors plus the content rules they don't "
        "replace, as the live engine runs; v1: content rules only "
        "(default: %(default)s)",
    )


def _build_engine(
    engine: str, rules_dir: Path
) -> tuple[Optional[Detector], int, Optional[ConnectionTable]]:
    """
    Build the detector for an engine.

    Returns:
        tuple: (detector, number of content rules, connection table if the
        engine tracks connections), or (None, 0, None) if the rules
        directory holds no enabled rules
    """
    signatures = load_enabled_signatures(rules_dir, skip_replaced=engine == "v2")
    if not signatures:
        return None, 0, None
    content = ContentRuleDetector(signatures)
    if engine == "v1":
        return content, len(signatures), None
    behaviour = BehaviourDetector()
    return DetectorSet([content, behaviour]), len(signatures), behaviour.connections


def _show_only_warning_logs() -> None:
    """Log warnings and errors to stderr, and skip the server's log file."""
    logger.remove()
    logger.add(sys.stderr, level="WARNING")


def _write_detection(stream: TextIO, detection: Detection) -> None:
    stream.write(json.dumps(detection.to_dict()) + "\n")


def _run_replay(
    capture: Path, rules_dir: Path, output: Optional[Path], engine: str = DEFAULT_ENGINE
) -> int:
    if not capture.is_file():
        print(f"error: capture file not found: {capture}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    detector, rule_count, _ = _build_engine(engine, rules_dir)
    if detector is None:
        print(f"error: no enabled rules found in {rules_dir}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    started = time.perf_counter()
    try:
        if output is None:
            summary = replay_pcap(
                capture, detector, lambda d: _write_detection(sys.stdout, d)
            )
        else:
            with open(output, "w", encoding="utf-8", newline="\n") as stream:
                summary = replay_pcap(
                    capture, detector, lambda d: _write_detection(stream, d)
                )
    except Scapy_Exception as e:
        print(f"error: {capture} is not a readable capture file: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    elapsed = time.perf_counter() - started

    rate = summary.packets_read / elapsed if elapsed > 0 else 0.0
    print(
        f"Replayed {summary.packets_read} packets "
        f"({summary.packets_inspected} IP or ARP) from {capture} in {elapsed:.2f}s "
        f"({rate:,.0f} packets/s), engine {engine}, {rule_count} content rules: "
        f"{summary.detections} detections",
        file=sys.stderr,
    )
    return EXIT_OK


def _run_evaluate(
    recording_dir: Path,
    rules_dir: Path,
    output: Optional[Path],
    engine: str = DEFAULT_ENGINE,
    block_min_severity: str = ResponseSettings().min_severity,
) -> int:
    try:
        recording = load_recording(recording_dir)
    except RecordingError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    detector, rule_count, connections = _build_engine(engine, rules_dir)
    if detector is None:
        print(f"error: no enabled rules found in {rules_dir}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    # Simulate automatic blocking with the default settings switched on.
    # The lab sensor sits on the bridge, so only gateway hosts are protected.
    simulation = ResponseSimulation(
        detector,
        ResponsePolicy(
            ResponseSettings(enabled=True, min_severity=block_min_severity),
            protected_addresses=frozenset(
                address for address, role in recording.host_roles.items() if role == "gateway"
            ),
        ),
        connections,
    )
    detections: list[Detection] = []
    tally = RequestTally(simulation)
    started = time.perf_counter()
    try:
        summary = replay_pcap(
            recording.capture_path, tally, detections.append
        )
    except Scapy_Exception as e:
        print(f"error: {recording.capture_path} is not readable: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    elapsed = time.perf_counter() - started

    result = score(
        group_into_alerts(detections),
        list(recording.episodes),
        recording.host_roles,
        tally.records,
    )
    report = render_report(
        result,
        RunInfo(
            recording_name=recording_dir.resolve().name,
            engine=f"{engine}, {ENGINES[engine]}",
            rule_count=rule_count,
            replay=summary,
            replay_seconds=elapsed,
            response=ResponseSummary(
                blocks=list(simulation.blocks.values()),
                decisions=dict(simulation.decisions),
                host_roles=recording.host_roles,
                min_severity=block_min_severity,
            ),
        ),
    )
    if not _write_report(report, output):
        return EXIT_INPUT_ERROR
    print(
        f"Recall {result.recall:.0%}, precision {result.precision:.0%} "
        f"({len(result.alerts)} alerts, {len(recording.episodes)} episodes)",
        file=sys.stderr,
    )
    return EXIT_OK


def _write_report(report: str, output: Optional[Path]) -> bool:
    """
    Write a report to a file, or to standard output if none is given.

    Returns:
        bool: Whether it was written; the error has been printed if not
    """
    try:
        if output is None:
            # The report uses non-ASCII characters; Windows consoles default
            # to a legacy code page.
            sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
            sys.stdout.write(report)
        else:
            output.write_text(report, encoding="utf-8", newline="\n")
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return False
    return True


def main(argv: Optional[Sequence[str]] = None) -> int:
    """
    Run the command line.

    Args:
        argv: Arguments without the program name (default: sys.argv[1:])

    Returns:
        int: Process exit code
    """
    args = _build_parser().parse_args(argv)
    _show_only_warning_logs()
    if args.command == "replay":
        return _run_replay(args.capture, args.rules_dir, args.output, args.engine)
    if args.command == "evaluate":
        return _run_evaluate(
            args.recording, args.rules_dir, args.output, args.engine, args.block_min_severity
        )
    return EXIT_INPUT_ERROR  # unreachable: argparse requires a known command


if __name__ == "__main__":
    sys.exit(main())
