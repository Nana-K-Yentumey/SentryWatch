"""Tests for the pure parts of the lab runner (no Docker needed)."""

import csv
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_lab  # noqa: E402


class TestParseTimedOutput:
    def test_reads_times_exit_code_and_output(self):
        text = "1797104973.603955965\n1797104974.628575926\n0\nline one\nline two\n"

        start, end, code, output = run_lab.parse_timed_output(text)

        assert start == pytest.approx(1797104973.603956)
        assert end == pytest.approx(1797104974.628576)
        assert code == 0
        assert output == "line one\nline two"

    def test_non_zero_exit_code_is_kept(self):
        _, _, code, output = run_lab.parse_timed_output("1.0\n2.0\n255\n")

        assert code == 255
        assert output == ""

    @pytest.mark.parametrize("text", ["", "1.0\n", "not-a-time\n2.0\n0\n"])
    def test_malformed_output_raises(self, text: str):
        with pytest.raises(run_lab.LabError):
            run_lab.parse_timed_output(text)


requires_sh = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")


def run_in_sh(script: str) -> str:
    return subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, check=True
    ).stdout


class TestTimedCommand:
    def test_wraps_command_between_two_clock_reads(self):
        wrapped = run_lab.timed_command("nmap -sS 172.28.0.20")

        assert wrapped.startswith("date +%s.%N; ")
        assert "nmap -sS 172.28.0.20" in wrapped
        assert wrapped.index("nmap") < wrapped.rindex("date +%s.%N")

    @requires_sh
    def test_runs_commands_containing_single_quotes(self):
        script = run_lab.timed_command("echo 'quoted text'; echo it\\'s; exit 3")

        start, end, code, output = run_lab.parse_timed_output(run_in_sh(script))

        assert code == 3
        assert output == "quoted text\nit's"
        assert end >= start

    @requires_sh
    def test_stops_a_command_that_runs_too_long(self):
        script = run_lab.timed_command("sleep 5", timeout_seconds=1)

        _, _, code, _ = run_lab.parse_timed_output(run_in_sh(script))

        assert code == 124


class TestWriteLabels:
    def test_writes_header_and_rows(self, tmp_path: Path):
        row = {field: "x" for field in run_lab.LABEL_FIELDS}
        path = tmp_path / "labels.csv"

        run_lab.write_labels(path, [row])

        with open(path, newline="", encoding="utf-8") as stream:
            assert list(csv.DictReader(stream)) == [row]


ALL_SCENARIOS = [s for group in run_lab.SCENARIO_SETS.values() for s in group]


class TestScenarios:
    def test_names_are_unique_across_sets(self):
        names = [s.name for s in ALL_SCENARIOS]

        assert len(names) == len(set(names))

    def test_every_scenario_has_attck_ids(self):
        for scenario in ALL_SCENARIOS:
            assert all(
                technique.startswith("T") for technique in scenario.attck_ids.split(";")
            ), scenario.name

    def test_attacks_only_target_the_lab_subnet(self):
        for scenario in ALL_SCENARIOS:
            assert "172.28.0." in scenario.command, scenario.name

    def test_unknown_only_name_for_the_set_is_rejected(self, capsys):
        code = run_lab.main(["--set", "holdout", "--only", "xss"])

        assert code == 2
        assert "names no attack" in capsys.readouterr().err


def test_every_scenario_set_has_a_search_set():
    assert set(run_lab.SEARCH_SETS) == set(run_lab.SCENARIO_SETS)
