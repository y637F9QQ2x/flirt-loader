"""Helpers for masked byte patterns ("558BEC..83" style hex with ``..`` wildcards).

A pattern is a pair ``(data, mask)`` of equal length.  ``mask[i]`` is 0xFF for
a fixed byte and 0x00 for a wildcard ("variant") byte; ``data[i]`` is 0 at
wildcard positions so that equal patterns compare equal.
"""

from __future__ import annotations

import re
from typing import Tuple, Union

from .constants import PATTERN_LENGTH
from .errors import ParseError

__all__ = [
    "FIXED",
    "WILDCARD",
    "parse_hex_pattern",
    "format_hex_pattern",
    "normalize_pattern",
    "fixed_count",
]

FIXED = 0xFF
WILDCARD = 0x00

BytesLike = Union[bytes, bytearray, memoryview]

_PATTERN_RE = re.compile(r"(?:[0-9A-Fa-f]{2}|\.\.)*")


def parse_hex_pattern(token: str, *, max_bytes: int, what: str = "pattern") -> Tuple[bytes, bytes]:
    """Parse ``token`` (pairs of hex digits or ``..``) into ``(data, mask)``."""
    if len(token) % 2:
        raise ParseError(f"{what} has an odd number of characters")
    count = len(token) // 2
    if count > max_bytes:
        raise ParseError(f"{what} is {count} bytes long; at most {max_bytes} are allowed")
    if _PATTERN_RE.fullmatch(token) is None:
        raise ParseError(f"{what} contains characters other than hex digit pairs and '..'")
    # The regex guarantees aligned pairs, so a pair starting with "." is "..".
    data = bytes.fromhex(token.replace("..", "00"))
    mask = bytes(WILDCARD if token[2 * index] == "." else FIXED for index in range(count))
    return data, mask


def format_hex_pattern(data: BytesLike, mask: BytesLike) -> str:
    """Inverse of :func:`parse_hex_pattern` (upper-case hex)."""
    if len(data) != len(mask):
        raise ValueError("pattern data and mask differ in length")
    return "".join(".." if m == WILDCARD else f"{b:02X}" for b, m in zip(bytes(data), bytes(mask)))


def normalize_pattern(data: BytesLike, mask: BytesLike, length: int = PATTERN_LENGTH) -> Tuple[bytes, bytes]:
    """Validate a pattern and pad it with wildcards to ``length`` bytes.

    Raises ``ValueError`` for mismatched lengths, over-long patterns or mask
    bytes other than 0x00/0xFF.  Data bytes under wildcards are zeroed.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)) or not isinstance(mask, (bytes, bytearray, memoryview)):
        raise TypeError("pattern data and mask must be bytes-like")
    data = bytes(data)
    mask = bytes(mask)
    if len(data) != len(mask):
        raise ValueError("pattern data and mask differ in length")
    if len(data) > length:
        raise ValueError(f"pattern is {len(data)} bytes long; at most {length} are allowed")
    if mask.translate(None, b"\x00\xff"):
        raise ValueError("mask bytes must be 0x00 (wildcard) or 0xFF (fixed)")
    pad = length - len(data)
    data = bytes(b if m else 0 for b, m in zip(data, mask)) + bytes(pad)
    return data, mask + bytes(pad)


def fixed_count(mask: BytesLike) -> int:
    """Number of fixed (non-wildcard) bytes in ``mask``."""
    return bytes(mask).count(FIXED)
