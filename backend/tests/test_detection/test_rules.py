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

        assert len(signatures) == 15
