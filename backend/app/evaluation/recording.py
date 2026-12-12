"""Reading a labelled recording: its attack episodes and host roles."""

import csv
import json
from dataclasses import dataclass
from pathlib import Path

CAPTURE_FILE = "capture.pcap"
LABELS_FILE = "labels.csv"
MANIFEST_FILE = "manifest.json"


class RecordingError(ValueError):
    """A recording is missing a file or has malformed contents."""


@dataclass(frozen=True)
class Episode:
    """
    One attack run during the recording: the ground truth to detect.

    Attributes:
        episode_id: Position in the run, from 1
        name: Scenario name, e.g. "port_scan_fast"
        attck_ids: MITRE ATT&CK technique IDs the attack represents
        src_ip: Address the attack came from
        start: Lab-clock time the attack started (Unix seconds)
        end: Lab-clock time the attack finished (Unix seconds)
        evasion: How the attack tries to avoid detection; empty if it doesn't
    """

    episode_id: int
    name: str
    attck_ids: tuple[str, ...]
    src_ip: str
    start: float
    end: float
    evasion: str = ""


@dataclass(frozen=True)
class Recording:
    """
    A labelled recording on disk.

    Attributes:
        directory: Where the files are
        episodes: Attack episodes, in the order they ran
        host_roles: Role of each lab address, e.g. {"172.28.0.10": "attacker"}
    """

    directory: Path
    episodes: tuple[Episode, ...]
    host_roles: dict[str, str]

    @property
    def capture_path(self) -> Path:
        return self.directory / CAPTURE_FILE


def load_recording(directory: Path) -> Recording:
    """
    Load the labels and manifest of a recording.

    Args:
        directory: Recording directory written by lab/run_lab.py

    Returns:
        Recording: Episodes and host roles

    Raises:
        RecordingError: If a file is missing or malformed
    """
    for name in (CAPTURE_FILE, LABELS_FILE, MANIFEST_FILE):
        if not (directory / name).is_file():
            raise RecordingError(f"{directory} has no {name}")
    return Recording(
        directory=directory,
        episodes=tuple(_load_episodes(directory / LABELS_FILE)),
        host_roles=_load_host_roles(directory / MANIFEST_FILE),
    )


def _load_episodes(path: Path) -> list[Episode]:
    with open(path, newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    try:
        return [
            Episode(
                episode_id=int(row["episode_id"]),
                name=row["name"],
                attck_ids=tuple(t.strip() for t in row["attck_ids"].split(";") if t.strip()),
                src_ip=row["src_ip"],
                start=float(row["start_ts"]),
                end=float(row["end_ts"]),
                evasion=row.get("evasion", ""),
            )
            for row in rows
        ]
    except (KeyError, ValueError) as e:
        raise RecordingError(f"malformed episode row in {path}: {e}") from e


def _load_host_roles(path: Path) -> dict[str, str]:
    try:
        hosts = json.loads(path.read_text(encoding="utf-8"))["hosts"]
    except (KeyError, json.JSONDecodeError) as e:
        raise RecordingError(f"malformed manifest {path}: {e}") from e
    return {address: role for role, address in hosts.items()}
