"""Tests for repeating a pcap file."""

import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import repeat_capture  # noqa: E402

HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def record(seconds: int, micros: int, payload: bytes) -> bytes:
    return struct.pack("<IIII", seconds, micros, len(payload), len(payload)) + payload


def times_and_payloads(data: bytes):
    return [(s, rest[12:]) for s, rest in repeat_capture._records(data, "<")]


class TestRepeat:
    def test_copies_follow_each_other_in_time(self):
        data = HEADER + record(100, 5, b"a") + record(103, 0, b"bb")

        result = repeat_capture.repeat(data, 3)

        assert result[:24] == HEADER
        assert times_and_payloads(result) == [
            (100, b"a"), (103, b"bb"), (104, b"a"), (107, b"bb"), (108, b"a"), (111, b"bb"),
        ]

    def test_keeps_the_sub_second_part(self):
        result = repeat_capture.repeat(HEADER + record(100, 123456, b"a"), 2)

        assert struct.unpack("<I", result[24 + 17 + 4:24 + 17 + 8])[0] == 123456

    def test_one_copy_is_unchanged(self):
        data = HEADER + record(100, 0, b"a")

        assert repeat_capture.repeat(data, 1) == data

    def test_rejects_pcapng(self):
        with pytest.raises(repeat_capture.CaptureError, match="pcapng"):
            repeat_capture.repeat(b"\x0a\x0d\x0d\x0a" + b"\0" * 20, 2)

    def test_rejects_truncated_packet(self):
        with pytest.raises(repeat_capture.CaptureError, match="truncated"):
            repeat_capture.repeat(HEADER + record(100, 0, b"abc")[:-1], 2)
