"""Tests for loading labelled recordings."""

import json
from pathlib import Path

import pytest

from app.evaluation.recording import RecordingError, load_recording

LABELS = (
    "episode_id,name,attck_ids,src_ip,start_ts,end_ts,exit_code,evasion,description\n"
    "1,cmd,T1190;T1059.004,10.0.0.10,100.5,110.25,0,,Injection\n"
    "2,slow,T1046,10.0.0.10,200,260,0,low and slow,Scan\n"
)


def make_recording(directory: Path, labels: str = LABELS, manifest=None) -> Path:
    directory.mkdir(exist_ok=True)
    (directory / "capture.pcap").write_bytes(b"")
    (directory / "labels.csv").write_text(labels)
    manifest = manifest or {"hosts": {"attacker": "10.0.0.10", "victim": "10.0.0.20"}}
    (directory / "manifest.json").write_text(json.dumps(manifest))
    return directory


class TestLoadRecording:
    def test_reads_episodes(self, tmp_path: Path):
        recording = load_recording(make_recording(tmp_path / "run"))

        first, second = recording.episodes
        assert first.attck_ids == ("T1190", "T1059.004")
        assert (first.start, first.end) == (100.5, 110.25)
        assert second.evasion == "low and slow"

    def test_maps_addresses_to_roles(self, tmp_path: Path):
        recording = load_recording(make_recording(tmp_path / "run"))

        assert recording.host_roles == {"10.0.0.10": "attacker", "10.0.0.20": "victim"}

    @pytest.mark.parametrize("missing", ["capture.pcap", "labels.csv", "manifest.json"])
    def test_missing_file(self, tmp_path: Path, missing: str):
        directory = make_recording(tmp_path / "run")
        (directory / missing).unlink()

        with pytest.raises(RecordingError, match=missing):
            load_recording(directory)

    def test_malformed_episode(self, tmp_path: Path):
        labels = LABELS.replace("100.5", "soon")

        with pytest.raises(RecordingError):
            load_recording(make_recording(tmp_path / "run", labels=labels))

    def test_manifest_without_hosts(self, tmp_path: Path):
        with pytest.raises(RecordingError):
            load_recording(make_recording(tmp_path / "run", manifest={"tools": {}}))
