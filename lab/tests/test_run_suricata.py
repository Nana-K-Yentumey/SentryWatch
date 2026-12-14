"""Tests for the Suricata runner's pure parts."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_suricata  # noqa: E402

CHECKSUM = 'alert tcp any any -> any any (msg:"SURICATA TCPv4 invalid checksum"; tcpv4-csum:invalid; sid:2200074; rev:2;)\n'
OTHER = 'alert tcp any any -> any any (msg:"ET SCAN x"; sid:2001219; rev:20;)\n'
DISABLED = '# alert tcp any any -> any any (msg:"off"; sid:2200073; rev:1;)\n'


class TestExcludedRules:
    def test_comments_out_excluded_sids_only(self):
        rules = run_suricata.without_excluded_rules(CHECKSUM + OTHER)

        assert rules.splitlines()[0].startswith("# excluded for the comparison: alert")
        assert rules.splitlines()[1] == OTHER.rstrip("\n")

    def test_leaves_already_disabled_rules_alone(self):
        assert run_suricata.without_excluded_rules(DISABLED) == DISABLED

    def test_counts_only_enabled_rules(self):
        rules = run_suricata.without_excluded_rules(CHECKSUM + OTHER + DISABLED)

        assert run_suricata.count_enabled_rules(rules) == 1

    def test_does_not_match_a_longer_sid(self):
        rule = OTHER.replace("2001219", "22000740")

        assert run_suricata.without_excluded_rules(rule) == rule


class TestParseLog:
    def test_reads_version_and_elapsed_time(self):
        log = (
            "[1 - Suricata-Main] Notice: suricata: This is Suricata version 8.0.8 RELEASE running in USER mode\n"
            "[1 - Suricata-Main] Info: suricata: time elapsed 10.889s\n"
        )

        assert run_suricata.parse_log(log) == ("8.0.8", 10.889)

    def test_missing_values_are_none(self):
        assert run_suricata.parse_log("nothing here") == (None, None)


class TestCommand:
    def test_runs_offline_with_the_comparison_settings(self, tmp_path):
        command = run_suricata.suricata_command(tmp_path / "rec", tmp_path / "out")

        joined = " ".join(command)
        assert "-r /pcap/capture.pcap" in joined
        assert "-S /out/comparison.rules" in joined
        assert "-k none" in joined
        assert "vars.address-groups.HOME_NET=[172.28.0.20]" in joined
        assert command[command.index("-v") + 1].endswith(":/pcap:ro")
