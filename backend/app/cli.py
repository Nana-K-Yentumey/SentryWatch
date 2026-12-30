"""
Command-line tools for SentryWatch.

Usage:
    python -m app.cli replay CAPTURE.pcap [--engine v1|v2] [--rules-dir DIR]
                                          [--output FILE]
    python -m app.cli evaluate RECORDING_DIR [--engine v1|v2] [--rules-dir DIR]
                                             [--output FILE]
    python -m app.cli compare RECORDING_DIR --eve EVE.json [--output FILE]
    python -m app.cli load-capture CAPTURE.pcap
    python -m app.cli export-demo OUTPUT.json
    python -m app.cli check-detections [RECORDING_DIR ...] [--write]
    python -m app.cli evaluation-summary [--output FILE] [--check]
    python -m app.cli set-password USERNAME [--password-stdin]

replay runs a recorded capture through the detection rules and writes one
JSON object per detection, one per line (JSON Lines), to FILE or stdout.
A summary goes to stderr.

evaluate replays a labelled recording from lab/run_lab.py, scores the
alerts against its attack episodes and writes a Markdown report to FILE
or stdout.

load-capture feeds a capture to the live detection engine, so its alerts
appear in the dashboard's database (DATABASE_URL) with their original
capture times. It never blocks anything.

export-demo replays every committed recording and writes the data behind
the browser demo, using an in-memory database.

check-detections replays the lab recordings and fails (exit code 3) if
any attack the committed baseline detects is missed, or false positives
rise; --write records the run as the new baseline.

evaluation-summary scores every committed recording with the original rules
and with the current engine, and writes the JSON the dashboard's evaluation
page shows.

compare scores SentryWatch and Suricata side by side on a recording (see
docs/COMPARISON.md). set-password sets a dashboard user's password in the
database named by DATABASE_URL, prompting for it twice.

--engine picks what runs: v2 (the default) is what the live engine runs,
the behaviour detectors (port scan, host sweep, brute force) plus the
content rules they don't replace; v1 is the content rules alone.

Exit codes:
    0  the command finished
    1  the capture, recording or rules could not be read, the output not
       written, or the password not set
    2  invalid command-line arguments
    3  check-detections found detection worse than the baseline, or
       evaluation-summary --check found the committed summary out of date
"""

import argparse
import getpass
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Optional, TextIO

from loguru import logger
from scapy.error import Scapy_Exception
from scapy.utils import PcapReader

from app.core.config import settings
from app.detection import (
    BehaviourDetector,
    ContentRuleDetector,
    Detection,
    Detector,
    DetectorSet,
    load_enabled_signatures,
)
from app.detection.connections import ConnectionTable
from app.detection.replay import replay_pcap
from app.evaluation.alerts import Alert, group_into_alerts
from app.evaluation.comparison import ComparisonInput, ToolRun, render_comparison
from app.evaluation.eve import EveError, read_eve_alerts
from app.evaluation.isolation import EpisodeIsolation
from app.evaluation.recording import Recording, RecordingError, load_recording
from app.evaluation.regression import (
    BaselineError,
    RecordingResult,
    compare,
    load_baseline,
    save_baseline,
)
from app.evaluation.report import ResponseSummary, RunInfo, render_report
from app.evaluation.requests import RequestTally
from app.evaluation.response_sim import ResponseSimulation
from app.evaluation.scoring import Score, score
from app.evaluation.summary import (
    RESULTS_PATH,
    ScoredRecording,
    read_summary,
    same_results,
    summarise,
    write_summary,
)
from app.response.policy import SEVERITY_ORDER, ResponsePolicy, ResponseSettings

EXIT_OK = 0
EXIT_INPUT_ERROR = 1
EXIT_REGRESSION = 3
# Commit loaded alerts in batches, so a large capture isn't one transaction.
_LOAD_COMMIT_EVERY = 1000

_REPOSITORY = Path(__file__).resolve().parents[2]
DEFAULT_CAPTURES_DIR = _REPOSITORY / "lab" / "captures"
DEFAULT_BASELINE = _REPOSITORY / "docs" / "evaluation" / "regression-baseline.json"
DEFAULT_ORIGINAL_RULES = _REPOSITORY / "docs" / "evaluation" / "original-rules"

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

    load = commands.add_parser(
        "load-capture",
        help="Replay a capture through the live engine into the dashboard's database.",
    )
    load.add_argument("capture", type=Path, help="pcap or pcapng file to load")

    export = commands.add_parser(
        "export-demo",
        help="Replay the committed recordings and write the browser demo's data.",
    )
    export.add_argument("output", type=Path, help="JSON file to write")

    evaluate = commands.add_parser(
        "evaluate", help="Score detection against a labelled lab recording."
    )
    evaluate.add_argument("recording", type=Path, help="directory written by lab/run_lab.py")
    _add_engine_argument(evaluate)
    evaluate.add_argument(
        "--rules-dir",
        type=Path,
        default=settings.SIGNATURES_DIR,
        help="directory holding default.json and custom.json (default: %(default)s)",
    )
    evaluate.add_argument("--output", type=Path, help="write the Markdown report to this file")
    evaluate.add_argument(
        "--block-min-severity",
        choices=list(SEVERITY_ORDER),
        default=ResponseSettings().min_severity,
        help="minimum severity for the automatic-blocking simulation; lower it to "
        "check that the other rules alone stop unsafe blocks (default: %(default)s)",
    )
    compare = commands.add_parser(
        "compare",
        help="Score SentryWatch and Suricata side by side on a lab recording.",
    )
    compare.add_argument("recording", type=Path, help="directory written by lab/run_lab.py")
    compare.add_argument(
        "--eve",
        type=Path,
        required=True,
        help="Suricata's eve.json for the recording, from lab/run_suricata.py; "
        "a run.json beside it adds Suricata's version, rules and timings",
    )
    compare.add_argument(
        "--rules-dir",
        type=Path,
        default=settings.SIGNATURES_DIR,
        help="directory holding default.json and custom.json (default: %(default)s)",
    )
    compare.add_argument("--output", type=Path, help="write the Markdown report to this file")

    check = commands.add_parser(
        "check-detections",
        help="Fail if detection got worse on the lab recordings than the baseline.",
    )
    check.add_argument(
        "recordings",
        type=Path,
        nargs="*",
        help="directories written by lab/run_lab.py (default: every committed recording)",
    )
    check.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help="committed baseline results (default: %(default)s)",
    )
    check.add_argument(
        "--rules-dir",
        type=Path,
        default=settings.SIGNATURES_DIR,
        help="directory holding default.json and custom.json (default: %(default)s)",
    )
    check.add_argument(
        "--write",
        action="store_true",
        help="write this run's results as the new baseline instead of checking",
    )

    summary = commands.add_parser(
        "evaluation-summary",
        help="Score every committed recording with each engine, for the evaluation page.",
    )
    summary.add_argument(
        "--output",
        type=Path,
        default=RESULTS_PATH,
        help="where to write the JSON summary (default: %(default)s)",
    )
    summary.add_argument(
        "--rules-dir",
        type=Path,
        default=settings.SIGNATURES_DIR,
        help="the current rules (default: %(default)s)",
    )
    summary.add_argument(
        "--check",
        action="store_true",
        help="fail (exit code 3) if the committed summary differs from a fresh one",
    )
    summary.add_argument(
        "--original-rules-dir",
        type=Path,
        default=DEFAULT_ORIGINAL_RULES,
        help="the rules SentryWatch started from (default: %(default)s)",
    )

    set_password = commands.add_parser(
        "set-password", help="Set a dashboard user's password, e.g. the admin's."
    )
    set_password.add_argument("username", help="whose password to set, e.g. admin")
    set_password.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from standard input instead of prompting",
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
            summary = replay_pcap(capture, detector, lambda d: _write_detection(sys.stdout, d))
        else:
            with open(output, "w", encoding="utf-8", newline="\n") as stream:
                summary = replay_pcap(capture, detector, lambda d: _write_detection(stream, d))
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
    isolation = _isolate(tally, recording, engine, rules_dir)
    started = time.perf_counter()
    try:
        summary = replay_pcap(recording.capture_path, isolation, detections.append)
    except Scapy_Exception as e:
        print(f"error: {recording.capture_path} is not readable: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    # The per-attack replays are a scoring aid, not part of the engine's speed.
    elapsed = time.perf_counter() - started - isolation.seconds_alone

    result = score(
        group_into_alerts(detections),
        list(recording.episodes),
        recording.host_roles,
        tally.records,
        alone=_alone_alerts(isolation),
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


def _run_compare(
    recording_dir: Path, eve_path: Path, rules_dir: Path, output: Optional[Path]
) -> int:
    """Score SentryWatch (engine v2) and Suricata on one recording."""
    try:
        recording = load_recording(recording_dir)
        suricata_alerts = group_into_alerts(read_eve_alerts(eve_path))
        suricata_run = _read_suricata_run(eve_path.parent / "run.json")
    except (RecordingError, EveError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    detector, rule_count, _ = _build_engine(DEFAULT_ENGINE, rules_dir)
    if detector is None:
        print(f"error: no enabled rules found in {rules_dir}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    detections: list[Detection] = []
    isolation = _isolate(detector, recording, DEFAULT_ENGINE, rules_dir)
    started = time.perf_counter()
    try:
        summary = replay_pcap(recording.capture_path, isolation, detections.append)
    except Scapy_Exception as e:
        print(f"error: {recording.capture_path} is not readable: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    elapsed = time.perf_counter() - started - isolation.seconds_alone

    report = render_comparison(
        ComparisonInput(
            recording_name=recording_dir.resolve().name,
            episodes=list(recording.episodes),
            host_roles=recording.host_roles,
            packets=summary.packets_read,
            tools=[
                ToolRun(
                    name="SentryWatch",
                    alerts=group_into_alerts(detections),
                    alone=_alone_alerts(isolation),
                    processing_seconds=elapsed,
                    wall_seconds=None,
                    setup=f"engine {DEFAULT_ENGINE}, {rule_count} enabled content rules "
                    "plus the behaviour detectors",
                ),
                ToolRun(
                    name="Suricata",
                    alerts=suricata_alerts,
                    processing_seconds=suricata_run.get("suricata_elapsed_seconds"),
                    wall_seconds=suricata_run.get("wall_seconds"),
                    setup=_describe_suricata_run(suricata_run),
                ),
            ],
        )
    )
    return EXIT_OK if _write_report(report, output) else EXIT_INPUT_ERROR


def _read_suricata_run(path: Path) -> dict:
    """The run.json lab/run_suricata.py writes, or an empty dict if there is none."""
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise EveError(f"{path}: {e}") from e


def _describe_suricata_run(run: dict) -> str:
    if not run:
        return "no run.json found, so version, rules and timings are unknown"
    return (
        f"version {run.get('suricata_version')}, ET Open rules downloaded "
        f"{run.get('rules_downloaded')} ({run.get('rules_enabled'):,} enabled; "
        f"sids {', '.join(map(str, run.get('excluded_sids', [])))} left out), "
        f"HOME_NET {run.get('home_net')}"
    )


def _run_check_detections(
    recordings: list[Path], baseline_path: Path, rules_dir: Path, write: bool
) -> int:
    """Replay recordings and compare detection with the committed baseline."""
    checking_all = not recordings
    if checking_all:
        recordings = _committed_recordings()
    results: dict[str, RecordingResult] = {}
    for recording_dir in recordings:
        try:
            results[recording_dir.resolve().name] = _measure(recording_dir, rules_dir)
        except (RecordingError, Scapy_Exception, ValueError) as e:
            print(f"error: {recording_dir}: {e}", file=sys.stderr)
            return EXIT_INPUT_ERROR

    for name, result in results.items():
        print(
            f"{name}: {len(result.detected)} of {result.episodes} attacks detected, "
            f"{result.false_positives} false positives",
            file=sys.stderr,
        )
    if write:
        save_baseline(baseline_path, results)
        print(f"Wrote {baseline_path}", file=sys.stderr)
        return EXIT_OK

    try:
        baseline = load_baseline(baseline_path)
    except BaselineError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    if not checking_all:
        # Recordings named on the command line are compared on their own.
        baseline = {name: baseline[name] for name in results if name in baseline}
    outcome = compare(baseline, results)
    for line in outcome.improvements:
        print(f"better: {line}", file=sys.stderr)
    for line in outcome.regressions:
        print(f"WORSE: {line}", file=sys.stderr)
    if outcome.improvements and not outcome.regressions:
        print("Detection improved; record it with --write.", file=sys.stderr)
    return EXIT_REGRESSION if outcome.regressions else EXIT_OK


def _score_recording(
    recording_dir: Path, rules_dir: Path, engine: str = DEFAULT_ENGINE
) -> tuple[Recording, Score]:
    """Run an engine on a recording and score it, as evaluate does."""
    recording = load_recording(recording_dir)
    detector, _, _ = _build_engine(engine, rules_dir)
    if detector is None:
        raise ValueError(f"no enabled rules found in {rules_dir}")
    detections: list[Detection] = []
    isolation = _isolate(detector, recording, engine, rules_dir)
    replay_pcap(recording.capture_path, isolation, detections.append)
    return recording, score(
        group_into_alerts(detections),
        list(recording.episodes),
        recording.host_roles,
        alone=_alone_alerts(isolation),
    )


def _isolate(
    detector: Detector, recording: Recording, engine: str, rules_dir: Path
) -> EpisodeIsolation:
    """Wrap a replay's detector so each attack is also replayed alone, on a fresh engine."""

    def fresh_engine() -> Detector:
        engine_detector, _, _ = _build_engine(engine, rules_dir)
        if engine_detector is None:
            raise ValueError(f"no enabled rules found in {rules_dir}")
        return engine_detector

    return EpisodeIsolation(detector, recording.episodes, fresh_engine)


def _alone_alerts(isolation: EpisodeIsolation) -> dict[int, list[Alert]]:
    """Each attack's detections when replayed alone, grouped into alerts."""
    return {
        episode_id: group_into_alerts(detections)
        for episode_id, detections in isolation.alone.items()
    }


def _committed_recordings() -> list[Path]:
    return sorted(p.parent for p in DEFAULT_CAPTURES_DIR.glob("*/labels.csv"))


def _run_evaluation_summary(
    output: Path, rules_dir: Path, original_rules_dir: Path, check: bool = False
) -> int:
    """
    Score every committed recording with the original rules and with the
    current engine, and write the summary the evaluation page shows.
    """
    scored = []
    for recording_dir in _committed_recordings():
        try:
            runs = {
                "original": _score_recording(recording_dir, original_rules_dir, "v1"),
                "current": _score_recording(recording_dir, rules_dir, DEFAULT_ENGINE),
            }
        except (RecordingError, Scapy_Exception, ValueError) as e:
            print(f"error: {recording_dir}: {e}", file=sys.stderr)
            return EXIT_INPUT_ERROR
        recording = next(iter(runs.values()))[0]
        scored.append(
            ScoredRecording(recording, {engine: result for engine, (_, result) in runs.items()})
        )
        print(f"Scored {recording_dir.name}", file=sys.stderr)
    summary = summarise(scored)
    if check:
        try:
            committed = read_summary(output)
        except ValueError as e:
            print(f"error: {output} is not valid JSON: {e}", file=sys.stderr)
            return EXIT_INPUT_ERROR
        if committed is None or not same_results(committed, summary):
            print(
                f"{output} is out of date: run python -m app.cli evaluation-summary",
                file=sys.stderr,
            )
            return EXIT_REGRESSION
        print(f"{output} is up to date", file=sys.stderr)
        return EXIT_OK
    try:
        write_summary(summary, output)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    print(f"Wrote {output}", file=sys.stderr)
    return EXIT_OK


def _measure(recording_dir: Path, rules_dir: Path) -> RecordingResult:
    """Run engine v2 on a recording and reduce its score to what the baseline keeps."""
    _, result = _score_recording(recording_dir, rules_dir)
    return RecordingResult(
        episodes=len(result.episodes),
        detected=tuple(sorted(r.episode.name for r in result.episodes if r.detected)),
        false_positives=len(result.alerts) - result.true_positive_alerts,
    )


def _run_load_capture(capture: Path) -> int:
    """
    Feed every packet of a capture to the live detection engine, so its
    alerts appear in the dashboard with their original capture times.
    """
    from app.core.startup_checks import InsecureSettingsError
    from app.database.init_db import init_database
    from app.database.session import SessionLocal
    from app.models.alert import Alert
    from app.services.detector import DetectionEngine
    from app.services.packet_decoder import decode_packet

    if not capture.is_file():
        print(f"error: capture file not found: {capture}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    try:
        init_database()
    except InsecureSettingsError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    engine = DetectionEngine.for_replay()
    db = SessionLocal()
    packets = 0
    try:
        engine.load_signatures(db)
        alerts_before = db.query(Alert).count()
        with PcapReader(str(capture)) as reader:
            for packet in reader:
                captured = decode_packet(packet)
                if captured is None:
                    continue
                engine.process_packet(captured, db)
                packets += 1
                if packets % _LOAD_COMMIT_EVERY == 0:
                    db.commit()
        db.commit()
        new_alerts = db.query(Alert).count() - alerts_before
    except (Scapy_Exception, OSError) as e:
        db.rollback()
        print(f"error: {capture} is not readable: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    finally:
        db.close()
    print(
        f"Loaded {packets} packets from {capture} into {settings.DATABASE_URL}: "
        f"{new_alerts} new alerts",
        file=sys.stderr,
    )
    return EXIT_OK


def _run_export_demo(output: Path) -> int:
    """Write what the API returns after replaying every committed recording."""
    from app.evaluation.demo_data import build_demo_data, write_demo_data

    try:
        data = build_demo_data(
            _committed_recordings(),
            settings.SIGNATURES_DIR,
            json.loads(RESULTS_PATH.read_text(encoding="utf-8")),
        )
        write_demo_data(output, data)
    except (Scapy_Exception, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    print(f"Wrote {len(data['alerts'])} alerts to {output}", file=sys.stderr)
    return EXIT_OK


def _run_set_password(username: str, from_stdin: bool) -> int:
    """Set a user's password in the database named by DATABASE_URL."""
    from sqlalchemy.exc import SQLAlchemyError

    from app.database.session import SessionLocal
    from app.services.admin_account import set_password

    if from_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("New password: ")
        if getpass.getpass("Repeat it: ") != password:
            print("error: the passwords don't match", file=sys.stderr)
            return EXIT_INPUT_ERROR

    db = SessionLocal()
    try:
        set_password(db, username, password)
        db.commit()
    except (LookupError, ValueError) as e:
        print(f"error: {e.args[0]}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except SQLAlchemyError as e:
        print(f"error: could not update {settings.DATABASE_URL}: {e}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    finally:
        db.close()
    print(f"Password set for {username!r}.", file=sys.stderr)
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
    if args.command == "load-capture":
        return _run_load_capture(args.capture)
    if args.command == "export-demo":
        return _run_export_demo(args.output)
    if args.command == "evaluation-summary":
        return _run_evaluation_summary(
            args.output, args.rules_dir, args.original_rules_dir, args.check
        )
    if args.command == "check-detections":
        return _run_check_detections(args.recordings, args.baseline, args.rules_dir, args.write)
    if args.command == "set-password":
        return _run_set_password(args.username, args.password_stdin)
    if args.command == "compare":
        return _run_compare(args.recording, args.eve, args.rules_dir, args.output)
    if args.command == "evaluate":
        return _run_evaluate(
            args.recording, args.rules_dir, args.output, args.engine, args.block_min_severity
        )
    return EXIT_INPUT_ERROR  # unreachable: argparse requires a known command


if __name__ == "__main__":
    sys.exit(main())
