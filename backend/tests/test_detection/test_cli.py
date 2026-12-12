"""Tests for the replay command line."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from scapy.layers.inet import ICMP, IP, TCP
from scapy.utils import wrpcap

from app.cli import EXIT_INPUT_ERROR, EXIT_OK, main
from app.core.logging import setup_logging

BACKEND_DIR = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _restore_logging():
    """main() reconfigures the global logger; put it back afterwards."""
    yield
    setup_logging()


@pytest.fixture
def pcap_file(tmp_path: Path) -> Path:
    packets = [
        IP(src="172.28.0.10", dst="172.28.0.20") / ICMP(type=8),
        IP(src="172.28.0.10", dst="172.28.0.20") / TCP(dport=22, flags="S"),
    ]
    for index, packet in enumerate(packets):
        packet.time = 1700000000 + index
    path = tmp_path / "sample.pcap"
    wrpcap(str(path), packets)
    return path


class TestReplayCommand:
    def test_writes_json_lines_to_stdout(
        self, pcap_file: Path, repo_rules_dir: Path, capsys: pytest.CaptureFixture
    ):
        code = main(["replay", str(pcap_file), "--rules-dir", str(repo_rules_dir)])

        out, err = capsys.readouterr()
        records = [json.loads(line) for line in out.splitlines()]
        assert code == EXIT_OK
        assert records, "expected at least one detection"
        assert {"timestamp", "rule", "severity", "src_ip", "dest_ip"} <= records[0].keys()
        assert "Replayed 2 packets" in err

    def test_writes_json_lines_to_output_file(
        self, pcap_file: Path, repo_rules_dir: Path, tmp_path: Path, capsys
    ):
        output = tmp_path / "detections.jsonl"

        code = main(
            [
                "replay",
                str(pcap_file),
                "--rules-dir",
                str(repo_rules_dir),
                "--output",
                str(output),
            ]
        )

        out, _ = capsys.readouterr()
        lines = output.read_text(encoding="utf-8").splitlines()
        assert code == EXIT_OK
        assert out == ""
        assert all(json.loads(line)["rule"] for line in lines)

    def test_missing_capture_is_an_input_error(
        self, tmp_path: Path, repo_rules_dir: Path, capsys
    ):
        code = main(
            ["replay", str(tmp_path / "absent.pcap"), "--rules-dir", str(repo_rules_dir)]
        )

        assert code == EXIT_INPUT_ERROR
        assert "not found" in capsys.readouterr().err

    def test_empty_rules_directory_is_an_input_error(
        self, pcap_file: Path, tmp_path: Path, capsys
    ):
        empty_dir = tmp_path / "no-rules"
        empty_dir.mkdir()

        code = main(["replay", str(pcap_file), "--rules-dir", str(empty_dir)])

        assert code == EXIT_INPUT_ERROR
        assert "no enabled rules" in capsys.readouterr().err

    def test_unreadable_capture_is_an_input_error(
        self, tmp_path: Path, repo_rules_dir: Path, capsys
    ):
        not_a_capture = tmp_path / "notes.pcap"
        not_a_capture.write_text("hello")

        code = main(["replay", str(not_a_capture), "--rules-dir", str(repo_rules_dir)])

        assert code == EXIT_INPUT_ERROR
        assert "not a readable capture" in capsys.readouterr().err

    def test_unwritable_output_is_an_input_error(
        self, pcap_file: Path, repo_rules_dir: Path, tmp_path: Path, capsys
    ):
        output = tmp_path / "missing-folder" / "detections.jsonl"

        code = main(
            [
                "replay",
                str(pcap_file),
                "--rules-dir",
                str(repo_rules_dir),
                "--output",
                str(output),
            ]
        )

        assert code == EXIT_INPUT_ERROR
        assert "error:" in capsys.readouterr().err


class TestReplayAsAProgram:
    def test_stdout_holds_only_json_lines(self, pcap_file: Path, tmp_path: Path):
        # A real process, so import-time output would also be caught.
        result = subprocess.run(
            [sys.executable, "-m", "app.cli", "replay", str(pcap_file)],
            cwd=BACKEND_DIR,
            env={**os.environ, "LOG_FILE": str(tmp_path / "ids.log")},
            capture_output=True,
            text=True,
            check=True,
        )

        lines = result.stdout.splitlines()
        assert lines, "expected detections on stdout"
        assert all(isinstance(json.loads(line), dict) for line in lines)
        assert "Replayed 2 packets" in result.stderr
