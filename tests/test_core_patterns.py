from __future__ import annotations

import pytest

from flirt_loader.core.errors import ParseError
from flirt_loader.core.patterns import fixed_count, format_hex_pattern, normalize_pattern, parse_hex_pattern


def test_parse_and_format():
    data, mask = parse_hex_pattern("55..8bEC", max_bytes=32)
    assert data == b"\x55\x00\x8b\xec"
    assert mask == b"\xff\x00\xff\xff"
    assert format_hex_pattern(data, mask) == "55..8BEC"
    assert fixed_count(mask) == 3


def test_empty_pattern():
    assert parse_hex_pattern("", max_bytes=4) == (b"", b"")


@pytest.mark.parametrize("token", ["5", "55.", ".5", "5.", "G0", "0x55", "55 66", "５５", "+1", "..5"])
def test_invalid_patterns(token):
    with pytest.raises(ParseError):
        parse_hex_pattern(token, max_bytes=32)


def test_length_limit():
    parse_hex_pattern("00" * 4, max_bytes=4)
    with pytest.raises(ParseError, match="at most 4"):
        parse_hex_pattern("00" * 5, max_bytes=4)


def test_format_rejects_mismatched_lengths():
    with pytest.raises(ValueError):
        format_hex_pattern(b"\x00", b"")


def test_normalize_pads_and_zeroes_wildcards():
    data, mask = normalize_pattern(b"\x55\x99", b"\xff\x00", 4)
    assert data == b"\x55\x00\x00\x00"
    assert mask == b"\xff\x00\x00\x00"


@pytest.mark.parametrize(
    "data, mask",
    [(b"\x00", b""), (b"\x00" * 5, b"\xff" * 5), (b"\x00", b"\x01")],
)
def test_normalize_rejects(data, mask):
    with pytest.raises(ValueError):
        normalize_pattern(data, mask, 4)


def test_normalize_type_check():
    with pytest.raises(TypeError):
        normalize_pattern("55", "ff", 4)  # type: ignore[arg-type]
