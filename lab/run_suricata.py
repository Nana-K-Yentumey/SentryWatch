#!/usr/bin/env python3
"""
Run Suricata on lab recordings, with the settings in docs/COMPARISON.md.

For each recording, writes to lab/suricata/out/<recording name>/:

    eve.json       Suricata's alerts and other events
    suricata.log   Suricata's own log
    run.json       Suricata version, rules used, settings and timings

The ET Open rules are downloaded once with --update-rules into
lab/suricata/rules/, which git ignores.

Usage:
    python lab/run_suricata.py [--update-rules] RECORDING_DIR [RECORDING_DIR ...]

Needs Docker. Uses only the Python standard library.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

LAB_DIR = Path(__file__).resolve().parent
RULES_DIR = LAB_DIR / "suricata" / "rules"
OUTPUT_ROOT = LAB_DIR / "suricata" / "out"

# Tag 8.0 follows 8.0.x patch releases; run.json records the exact version.
IMAGE = "jasonish/suricata:8.0"
HOME_NET = "[172.28.0.20]"

# Invalid IPv4, TCP and UDP checksum. The lab records on a Docker bridge,
# where packets carry unfinished checksums (see docs/COMPARISON.md).
EXCLUDED_SIDS = frozenset({2200073, 2200074, 2200075})

RUN_TIMEOUT_SECONDS = 900
_SID = re.compile(r"\bsid:\s*(\d+)\s*;")
_ELAPSED = re.compile(r"time elapsed ([\d.]+)s")
_VERSION = re.compile(r"This is Suricata version (\S+)")


class SuricataError(RuntimeError):
    """Suricata or Docker failed."""


def without_excluded_rules(rules: str, excluded: frozenset[int] = EXCLUDED_SIDS) -> str:
    """
    Comment out the enabled rules whose sid is excluded.

    Args:
        rules: Contents of a Suricata rules file
        excluded: sids to switch off

    Returns:
        str: The rules with those lines commented out
    """
    lines = []
    for line in rules.splitlines(keepends=True):
        match = _SID.search(line)
        if match and int(match.group(1)) in excluded and not line.lstrip().startswith("#"):
            line = "# excluded for the comparison: " + line
        lines.append(line)
    return "".join(lines)


def count_enabled_rules(rules: str) -> int:
    """Number of rules that aren't commented out."""
    return sum(1 for line in rules.splitlines() if _SID.search(line) and not line.lstrip().startswith("#"))


def parse_log(log: str) -> tuple[Optional[str], Optional[float]]:
    """
    Read Suricata's version and its own processing time from its log.

    Returns:
        tuple: (version, seconds Suricata reports between starting the
        engine and stopping it), each None if not found
    """
    version = _VERSION.search(log)
    elapsed = _ELAPSED.search(log)
    return (
        version.group(1) if version else None,
        float(elapsed.group(1)) if elapsed else None,
    )


def suricata_command(recording_dir: Path, output_dir: Path) -> list[str]:
    """The docker command that runs Suricata offline on a recording."""
    return [
        "docker", "run", "--rm",
        "-v", f"{recording_dir.resolve()}:/pcap:ro",
        "-v", f"{output_dir.resolve()}:/out",
        IMAGE,
        "-r", "/pcap/capture.pcap",
        "-l", "/out",
        "-S", "/out/comparison.rules",
        "-k", "none",
        "--runmode", "single",
        "--set", f"vars.address-groups.HOME_NET={HOME_NET}",
    ]


def update_rules() -> None:
    """Download the ET Open rules with suricata-update."""
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    _run([
        "docker", "run", "--rm",
        "-v", f"{RULES_DIR}:/var/lib/suricata/rules",
        "--entrypoint", "suricata-update",
        IMAGE, "--no-test", "--no-reload",
    ])


def run(recording_dir: Path) -> Path:
    """
    Run Suricata on one recording.

    Returns:
        Path: Directory holding the output
    """
    rules_path = RULES_DIR / "suricata.rules"
    if not rules_path.is_file():
        raise SuricataError(f"{rules_path} not found; run with --update-rules first")
    if not (recording_dir / "capture.pcap").is_file():
        raise SuricataError(f"{recording_dir} has no capture.pcap")

    output_dir = OUTPUT_ROOT / recording_dir.resolve().name
    output_dir.mkdir(parents=True, exist_ok=True)
    for stale in ("eve.json", "suricata.log", "fast.log", "stats.log"):
        (output_dir / stale).unlink(missing_ok=True)

    downloaded = rules_path.read_text(encoding="utf-8")
    rules = without_excluded_rules(downloaded)
    (output_dir / "comparison.rules").write_text(rules, encoding="utf-8", newline="\n")

    started = time.perf_counter()
    _run(suricata_command(recording_dir, output_dir))
    wall_seconds = time.perf_counter() - started

    version, elapsed = parse_log((output_dir / "suricata.log").read_text(encoding="utf-8"))
    info = {
        "recording": recording_dir.resolve().name,
        "image": IMAGE,
        "suricata_version": version,
        "rules_sha256": hashlib.sha256(downloaded.encode("utf-8")).hexdigest(),
        "rules_downloaded": time.strftime(
            "%Y-%m-%d", time.gmtime(rules_path.stat().st_mtime)
        ),
        "rules_enabled": count_enabled_rules(rules),
        "excluded_sids": sorted(EXCLUDED_SIDS),
        "home_net": HOME_NET,
        "wall_seconds": round(wall_seconds, 1),
        "suricata_elapsed_seconds": elapsed,
    }
    (output_dir / "run.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    return output_dir


def _run(command: list[str]) -> None:
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=RUN_TIMEOUT_SECONDS
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SuricataError(f"could not run {command[0]}: {e}") from e
    if result.returncode != 0:
        raise SuricataError(
            f"{' '.join(command[:3])} ... failed ({result.returncode}): "
            f"{result.stderr.strip()[-500:]}"
        )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("recordings", type=Path, nargs="*", help="directories written by run_lab.py")
    parser.add_argument(
        "--update-rules", action="store_true", help="download the ET Open rules first"
    )
    args = parser.parse_args(argv)
    if not args.recordings and not args.update_rules:
        parser.error("give at least one recording, or --update-rules")
    try:
        if args.update_rules:
            print("Downloading ET Open rules...")
            update_rules()
        for recording in args.recordings:
            print(f"Running Suricata on {recording}...")
            output = run(recording)
            print(f"  wrote {output}")
    except SuricataError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
