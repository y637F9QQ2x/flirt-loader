from __future__ import annotations

import random

import pytest

from _flirt_helpers import known_pat_text
from flirt_loader.core.errors import EncodeError
from flirt_loader.core.pat_parser import PatternEntry, PublicName, parse_pat
from flirt_loader.core.pat_writer import format_pat, format_pat_line


def test_known_file_round_trips_byte_for_byte():
    text = known_pat_text()
    assert format_pat(parse_pat(text)) == text


def test_line_format():
    entry = PatternEntry(
        leading_bytes=b"\x55\x8b",
        mask=b"\xff\x00",
        crc16=0,
        crc_len=0,
        total_len=0x12345,
        publics=[PublicName(0, "_a"), PublicName(0x10, "_b", True)],
        ref_names=[(4, "_r"), (-0x20, "_n")],
        tail=b"\x00\xc3",
        tail_mask=b"\x00\xff",
    )
    assert format_pat_line(entry) == (
        "55" + ".." * 31 + " 00 0000 12345 :0000 _a :0010@ _b ^0004 _r ^-0020 _n ..C3"
    )


def test_file_format_and_empty_input():
    assert format_pat([]) == "---\n"
    assert format_pat([], terminator=False) == ""
    entry = PatternEntry(b"\xc3", b"\xff", 0, 0, 1, ["_ret"])
    assert format_pat([entry], terminator=False) == format_pat_line(entry) + "\n"


@pytest.mark.parametrize("name", ["a b", "", "x\ty", ":x", "^y", "z\x00"])
def test_unwritable_names(name):
    entry = PatternEntry(b"\xc3", b"\xff", 0, 0, 1, ["_ok"])
    entry.publics = [PublicName(0, name)] if name else []
    with pytest.raises(EncodeError):
        format_pat_line(entry)


def test_unwritable_reference_name():
    entry = PatternEntry(b"\xc3", b"\xff", 0, 0, 1, ["_ok"], ref_names=[(0, "bad name")])
    with pytest.raises(EncodeError):
        format_pat_line(entry)


@pytest.mark.parametrize(
    "fields",
    [dict(crc_len=0, crc16=1, total_len=0x40), dict(crc_len=0x40, crc16=1, total_len=0x40)],
)
def test_inconsistent_layout_is_rejected(fields):
    entry = PatternEntry(b"\xc3", b"\xff", names=["_f"], **fields)
    with pytest.raises(EncodeError):
        format_pat_line(entry)


def test_tail_past_module_end_is_rejected():
    entry = PatternEntry(b"\xc3", b"\xff", 0, 0, 33, ["_f"], tail=b"\x01\x02", tail_mask=b"\xff\xff")
    with pytest.raises(EncodeError):
        format_pat_line(entry)


def test_limits(monkeypatch):
    from flirt_loader.core import pat_writer

    entry = PatternEntry(b"\xc3", b"\xff", 0, 0, 0x100, ["_a", "_b"], tail=b"\x00" * 8, tail_mask=b"\xff" * 8)
    monkeypatch.setattr(pat_writer, "MAX_NAMES_PER_LINE", 1)
    with pytest.raises(EncodeError, match="names"):
        format_pat_line(entry)
    monkeypatch.setattr(pat_writer, "MAX_NAMES_PER_LINE", 10)
    monkeypatch.setattr(pat_writer, "MAX_TAIL_LENGTH", 4)
    with pytest.raises(EncodeError, match="tail"):
        format_pat_line(entry)


def _random_name(rng):
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@?$"
    return rng.choice("_?abc") + "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 12)))


def random_entry(rng):
    """A random entry that satisfies every consistency rule of the format."""
    length = rng.randrange(0, 33)
    mask = bytes(rng.choice((0, 0xFF)) for _ in range(length))
    leading = bytes(rng.randrange(256) for _ in range(length))
    crc_len = rng.choice([0, 0, rng.randrange(1, 256)])
    total = rng.randrange(32 + crc_len, 32 + crc_len + 400) if crc_len else rng.randrange(0, 600)
    room = max(0, total - 32 - crc_len)
    tail_len = rng.randrange(0, min(room, 80) + 1) if room else 0
    tail_mask = bytes(rng.choice((0, 0xFF, 0xFF)) for _ in range(tail_len))
    tail = bytes(rng.randrange(256) for _ in range(tail_len))
    publics = [PublicName(rng.randrange(0, 0x10000), _random_name(rng), rng.random() < 0.2)
               for _ in range(rng.randrange(1, 4))]
    refs = [(rng.randrange(-0x1000, 0x10000), _random_name(rng)) for _ in range(rng.randrange(0, 3))]
    return PatternEntry(
        leading_bytes=leading,
        mask=mask,
        crc16=rng.randrange(1, 0x10000) if crc_len else 0,
        crc_len=crc_len,
        total_len=total,
        publics=publics,
        ref_names=refs,
        tail=tail,
        tail_mask=tail_mask,
    )


def test_random_round_trips():
    rng = random.Random(42)
    entries = [random_entry(rng) for _ in range(2000)]
    text = format_pat(entries)
    parsed = parse_pat(text, require_terminator=True)
    assert parsed == entries
    assert format_pat(parsed) == text
