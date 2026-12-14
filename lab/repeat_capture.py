#!/usr/bin/env python3
"""
Repeat a pcap file end to end, to make a larger file for speed tests.

Each copy's timestamps are shifted to start after the previous copy ends,
so the result reads as one long recording. Only classic pcap files (not
pcapng) are supported; that is what the lab's tcpdump writes.

Usage:
    python lab/repeat_capture.py INPUT.pcap OUTPUT.pcap --times N

Uses only the Python standard library.
"""

import argparse
import struct
import sys
from pathlib import Path
from typing import Optional

_GLOBAL_HEADER_SIZE = 24
_RECORD_HEADER_SIZE = 16
# Magic number, as read in each byte order, and whether the fraction of a
# second is in microseconds (True) or nanoseconds (False).
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", True),
    b"\xa1\xb2\xc3\xd4": (">", True),
    b"\x4d\x3c\xb2\xa1": ("<", False),
    b"\xa1\xb2\x3c\x4d": (">", False),
}
_GAP_SECONDS = 1


class CaptureError(ValueError):
    """The input isn't a classic pcap file."""


def repeat(data: bytes, times: int) -> bytes:
    """
    Repeat the packets in a pcap file, shifting each copy in time.

    Args:
        data: Contents of a classic pcap file
        times: Number of copies, at least 1

    Returns:
        bytes: A pcap file with the packets repeated

    Raises:
        CaptureError: If data isn't a classic pcap file, or is truncated
    """
    if times < 1:
        raise ValueError("times must be at least 1")
    if data[:4] not in _MAGIC:
        raise CaptureError("not a classic pcap file (pcapng isn't supported)")
    order, _ = _MAGIC[data[:4]]
    records = list(_records(data, order))
    if not records:
        return data
    first, last = records[0][0], records[-1][0]
    span = last - first + _GAP_SECONDS

    output = [data[:_GLOBAL_HEADER_SIZE]]
    for copy in range(times):
        shift = copy * span
        for seconds, rest in records:
            output.append(struct.pack(order + "I", seconds + shift) + rest)
    return b"".join(output)


def _records(data: bytes, order: str):
    """Yield (whole seconds, rest of the record) for each packet."""
    offset = _GLOBAL_HEADER_SIZE
    while offset < len(data):
        header = data[offset:offset + _RECORD_HEADER_SIZE]
        if len(header) < _RECORD_HEADER_SIZE:
            raise CaptureError(f"truncated record header at byte {offset}")
        seconds, _, captured, _ = struct.unpack(order + "IIII", header)
        end = offset + _RECORD_HEADER_SIZE + captured
        if end > len(data):
            raise CaptureError(f"truncated packet at byte {offset}")
        yield seconds, data[offset + 4:end]
        offset = end


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--times", type=int, required=True, help="number of copies")
    args = parser.parse_args(argv)
    try:
        args.output.write_bytes(repeat(args.input.read_bytes(), args.times))
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
