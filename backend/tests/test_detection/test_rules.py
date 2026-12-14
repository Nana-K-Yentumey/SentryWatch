"""Tests for loading enabled rules from rule files without a database."""

import json
from pathlib import Path

from app.detection.rules import load_enabled_signatures


def write_rules(path: Path, *rules: dict) -> None:
    path.write_text(json.dumps({"signatures": list(rules)}))


class TestLoadEnabledSignatures:
    def test_reads_default_then_custom(self, tmp_path: Path):
        write_rules(tmp_path / "default.json", {"name": "A"}, {"name": "B"})
        write_rules(tmp_path / "custom.json", {"name": "C"})

        names = [s.name for s in load_enabled_signatures(tmp_path)]

        assert names == ["A", "B", "C"]

    def test_first_rule_with_a_name_wins(self, tmp_path: Path):
        write_rules(tmp_path / "default.json", {"name": "Dup", "severity": "low"})
        write_rules(tmp_path / "custom.json", {"name": "Dup", "severity": "critical"})

        signatures = load_enabled_signatures(tmp_path)

        assert len(signatures) == 1
        assert signatures[0].severity.value == "low"

    def test_disabled_rules_are_left_out(self, tmp_path: Path):
        write_rules(
            tmp_path / "default.json",
            {"name": "On"},
            {"name": "Off", "enabled": False},
        )

        names = [s.name for s in load_enabled_signatures(tmp_path)]

        assert names == ["On"]

    def test_missing_custom_file_is_allowed(self, tmp_path: Path):
        write_rules(tmp_path / "default.json", {"name": "Only"})

        assert [s.name for s in load_enabled_signatures(tmp_path)] == ["Only"]

    def test_repository_rules_load(self, repo_rules_dir: Path):
        signatures = load_enabled_signatures(repo_rules_dir)

        # 15 rules: 3 replaced by behaviour detectors and 6 opt-in policy
        # checks are switched off.
        assert len(signatures) == 6


class TestSkipReplaced:
    def test_replaced_rules_are_left_out_on_request(self, tmp_path: Path):
        write_rules(
            tmp_path / "default.json",
            {"name": "Old scan", "replaced_by": "Port scan"},
            {"name": "Payload"},
        )

        all_names = [s.name for s in load_enabled_signatures(tmp_path)]
        kept = [s.name for s in load_enabled_signatures(tmp_path, skip_replaced=True)]

        assert all_names == ["Old scan", "Payload"]
        assert kept == ["Payload"]

    def test_repository_marks_three_rules_as_replaced(self, repo_rules_dir: Path):
        rules = json.loads((repo_rules_dir / "default.json").read_text())["signatures"]

        replaced = {r["name"] for r in rules if r.get("replaced_by")}

        assert replaced == {
            "ICMP Ping Sweep",
            "TCP SYN Scan Detection",
            "SSH Brute Force Attempt",
        }
