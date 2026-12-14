"""Regression tests: memory and time bounds of loading and matching, cancellation, report size caps."""

from __future__ import annotations

import tracemalloc

import pytest

from flirt_loader.core import matcher as matcher_module
from flirt_loader.core import report
from flirt_loader.core.crc16 import flirt_crc16
from flirt_loader.core.errors import CANCEL_POLL_INTERVAL, Cancelled
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.matcher import MAX_ACCEPTED_MODULES, MAX_COLLISION_NAMES, Matcher
from flirt_loader.core.pat_parser import parse_pat
from flirt_loader.core.planner import Plan
from flirt_loader.core.sig_parser import parse_sig
from flirt_loader.core.sig_writer import sig_from_patterns, write_sig


def _one_byte_line(name: str, length: str = "0001", tail: str = "") -> str:
    """A module whose only fixed byte is the leading 0x55 (evidence 1), optionally with a tail."""
    return "55" + ".." * 31 + f" 00 0000 {length} :0000 {name}" + (f" {tail}" if tail else "")


def _cancel_after(polls: int):
    calls = [0]

    def should_cancel() -> bool:
        calls[0] += 1
        return calls[0] > polls

    return should_cancel, calls


# --- .pat tails are kept compactly --------------------------------------------------------------------------------

def test_pat_tails_do_not_become_one_object_per_byte():
    """Eight modules with 60000 fixed tail bytes each: compiling them must not build millions of objects."""
    tail_bytes = 60_000
    lines = [
        "5589E5" + ".." * 29 + f" 00 0000 10000 :0000 _big{index} " + "AB" * tail_bytes for index in range(8)
    ]
    entries = parse_pat("\n".join(lines))
    tracemalloc.start()
    try:
        compiled = Matcher(entries)
        retained, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # one tuple (and offset int) per byte needed about 40 MB retained and 80 MB at the peak
    assert peak < 12 * 1024 * 1024
    assert retained < 6 * 1024 * 1024
    func = bytes.fromhex("5589E5") + bytes(29) + b"\xab" * tail_bytes
    (first, *_rest) = compiled.match(func)
    assert first.evidence == 3 + tail_bytes and compiled.needed_length == 32 + tail_bytes


def test_pat_tail_block_matches_like_single_bytes():
    """Fixed and wildcard tail bytes, mismatches and buffers that end inside the tail."""
    crc = bytes(2)
    line = "5589E5" + ".." * 29 + f" 02 {flirt_crc16(crc):04X} 0040 :0000 _f AB..CD....EF"
    entries = parse_pat(line)
    compiled = Matcher(entries)
    assert compiled.needed_length == 32 + 2 + 6
    head = bytes.fromhex("5589E5") + bytes(29) + crc
    good = head + bytes.fromhex("AB11CD2233EF")
    (result,) = compiled.match(good)
    assert result.name == "_f" and result.evidence == 3 + 2 + 3
    assert compiled.match(head + bytes.fromhex("AB11CD2233EE")) == []  # last fixed byte differs
    assert compiled.match(head + bytes.fromhex("AC11CD2233EF")) == []  # first fixed byte differs
    # the buffer ends inside the tail: undecided while the present fixed bytes agree
    outcome = compiled.match_detailed(head + bytes.fromhex("AB11CD"))
    assert outcome.results == [] and outcome.truncated
    outcome = compiled.match_detailed(head + bytes.fromhex("AB11CE"))
    assert outcome.results == [] and not outcome.truncated
    outcome = compiled.match_detailed(head)
    assert outcome.results == [] and outcome.truncated
    # tail bytes past the window are not checked
    far = parse_pat("5589E5" + ".." * 29 + " 00 0000 20000 :0000 _far " + ".." * matcher_module.PAT_TAIL_WINDOW + "AB")
    (result,) = Matcher(far).match(bytes.fromhex("5589E5") + bytes(29))
    assert result.evidence == 3


# --- matching one function is bounded and cancellable -------------------------------------------------------------

def test_too_many_matching_modules_stop_the_walk(monkeypatch):
    count = MAX_ACCEPTED_MODULES * 2
    entries = parse_pat("\n".join(_one_byte_line(f"_c{index:05d}") for index in range(count)))
    compiled = Matcher(entries)
    verified = [0]
    real = matcher_module._verify

    def counting(*args):
        verified[0] += 1
        return real(*args)

    monkeypatch.setattr(matcher_module, "_verify", counting)
    results = compiled.match(b"\x55" + bytes(63))
    assert verified[0] == MAX_ACCEPTED_MODULES + 1
    assert len(results) == MAX_COLLISION_NAMES
    assert all(result.collision for result in results)
    assert results[0].confidence <= round((1 / 32) / MAX_ACCEPTED_MODULES, 6)


def test_overflow_with_one_name_is_still_a_collision():
    entries = parse_pat("\n".join(_one_byte_line("_same") for _ in range(MAX_ACCEPTED_MODULES + 1)))
    (result,) = Matcher(entries).match(b"\x55" + bytes(63))
    assert result.collision and result.confidence == round((1 / 32) / MAX_ACCEPTED_MODULES, 6)
    # exactly the cap is no overflow
    (result,) = Matcher(entries[:-1]).match(b"\x55" + bytes(63))
    assert not result.collision and result.confidence == round(1 / 32, 6)


def test_matching_polls_for_cancellation():
    entries = parse_pat("\n".join(_one_byte_line(f"_c{index:05d}") for index in range(CANCEL_POLL_INTERVAL + 10)))
    compiled = Matcher(entries)
    should_cancel, calls = _cancel_after(0)
    with pytest.raises(Cancelled):
        compiled.match_detailed(b"\x55" + bytes(63), should_cancel=should_cancel)
    assert calls[0] == 1
    # small work never polls
    should_cancel, calls = _cancel_after(0)
    Matcher(entries[:10]).match_detailed(b"\x55" + bytes(63), should_cancel=should_cancel)
    assert calls[0] == 0


# --- loading is cancellable -----------------------------------------------------------------------------------------

def _many_lines(count: int) -> str:
    return "\n".join(_one_byte_line(f"_n{index:05d}") for index in range(count))


def test_parse_pat_polls_for_cancellation():
    should_cancel, calls = _cancel_after(0)
    with pytest.raises(Cancelled):
        parse_pat(_many_lines(CANCEL_POLL_INTERVAL + 5), should_cancel=should_cancel)
    assert calls[0] == 1
    should_cancel, calls = _cancel_after(0)
    assert len(parse_pat(_many_lines(10), should_cancel=should_cancel)) == 10 and calls[0] == 0


def test_matcher_compilation_polls_for_cancellation():
    entries = parse_pat(_many_lines(CANCEL_POLL_INTERVAL + 5))
    with pytest.raises(Cancelled):
        Matcher(entries, should_cancel=lambda: True)


def test_parse_sig_polls_for_cancellation():
    data = write_sig(sig_from_patterns(parse_pat(_many_lines(CANCEL_POLL_INTERVAL + 5))))
    with pytest.raises(Cancelled):
        parse_sig(data, should_cancel=lambda: True)
    assert parse_sig(data, should_cancel=lambda: False).tree is not None


@pytest.mark.parametrize("kind", ["pat", "sig"])
def test_load_signatures_polls_for_cancellation(kind):
    text = _many_lines(CANCEL_POLL_INTERVAL + 5)
    data = text.encode() if kind == "pat" else write_sig(sig_from_patterns(parse_pat(text)))
    with pytest.raises(Cancelled):
        load_signatures(data, should_cancel=lambda: True)
    assert load_signatures(data, should_cancel=lambda: False).module_count == CANCEL_POLL_INTERVAL + 5


# --- report bullet lists are capped ---------------------------------------------------------------------------------

def test_warning_bullets_are_capped():
    warnings = [f"file{index}.pat: line {index}: invalid CRC length" for index in range(66_000)]
    text = report.apply_report("many", Plan(), [], scanned=1, warnings=warnings)
    assert text.count("\n- file") == report.MAX_REPORT_BULLETS
    assert len(text) < 2 * report.MAX_BULLET_CHARS + 16 * 1024
    assert f"- ... {66_000 - report.MAX_REPORT_BULLETS} more not shown" in text
    # long items: the character cap applies before the item cap
    long_items = ["x" * 10_000 for _ in range(50)]
    text = report.apply_report("long", Plan(), [], scanned=1, warnings=long_items)
    shown = text.count("- " + "x" * 10_000)
    assert shown < 50 and f"- ... {50 - shown} more not shown" in text
    # a short list is unchanged
    text = report.apply_report("few", Plan(), [], scanned=1, warnings=["one", "two"])
    assert "- one\n- two\n" in text and "more not shown" not in text
