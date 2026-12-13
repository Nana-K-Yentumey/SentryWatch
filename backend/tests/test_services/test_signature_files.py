"""Tests for reading signatures from the JSON rule files."""

import json
from pathlib import Path

from app.core.enums import ProtocolType, SeverityLevel
from app.services.signature_files import (
    create_signature_from_dict,
    load_signatures_from_file,
)


class TestLoadSignaturesFromFile:
    def test_returns_the_signatures_list(self, tmp_path: Path):
        rule_file = tmp_path / "rules.json"
        rule_file.write_text(json.dumps({"signatures": [{"name": "A"}, {"name": "B"}]}))

        assert load_signatures_from_file(rule_file) == [{"name": "A"}, {"name": "B"}]

    def test_missing_file_returns_empty_list(self, tmp_path: Path):
        assert load_signatures_from_file(tmp_path / "absent.json") == []

    def test_invalid_json_returns_empty_list(self, tmp_path: Path):
        rule_file = tmp_path / "broken.json"
        rule_file.write_text("{not json")

        assert load_signatures_from_file(rule_file) == []


class TestCreateSignatureFromDict:
    def test_maps_strings_to_enums(self):
        signature = create_signature_from_dict(
            {"name": "SSH", "protocol": "TCP", "severity": "High", "dest_port": "22"}
        )

        assert signature.protocol == ProtocolType.TCP
        assert signature.severity == SeverityLevel.HIGH
        assert signature.dest_port == "22"

    def test_applies_defaults_for_missing_fields(self):
        signature = create_signature_from_dict({"name": "Bare"})

        assert signature.protocol == ProtocolType.ANY
        assert signature.severity == SeverityLevel.MEDIUM
        assert signature.enabled is True
        assert signature.pattern is None


class TestAppliesTo:
    def test_is_read_from_the_rule(self):
        signature = create_signature_from_dict({"name": "Web", "applies_to": "http_request"})

        assert signature.applies_to == "http_request"

    def test_defaults_to_raw_matching(self):
        assert create_signature_from_dict({"name": "Raw"}).applies_to is None
