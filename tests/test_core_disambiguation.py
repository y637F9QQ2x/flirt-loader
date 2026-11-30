"""How the matcher tells colliding modules apart: specificity, function extent and references."""

from __future__ import annotations

import pytest

from _flirt_helpers import make_pat_line, oracle_flirt_crc16
from flirt_loader.core.matcher import FULL_EVIDENCE, FunctionExtent, Matcher, RefTarget, match_function
from flirt_loader.core.pat_parser import parse_pat

BODY = bytes(range(0x40, 0xA0))  # 96 bytes, no relocations
PATTERN = BODY[:32].hex().upper()


def _crc_line(crc_len, length, name, extra=""):
    crc = oracle_flirt_crc16(BODY[32:32 + crc_len]) if crc_len else 0
    return f"{PATTERN} {crc_len:02X} {crc:04X} {length:04X} :0000 {name}{extra}"


def test_a_pattern_only_module_loses_against_a_crc_verified_one():
    """The finding's example: short_a (pattern only) vs long_b (pattern + 16 CRC bytes)."""
    entries = parse_pat("\n".join([_crc_line(0, 0x20, "short_a"), _crc_line(0x10, 0x60, "long_b")]))
    (result,) = match_function(BODY, entries)
    assert result.name == "long_b" and not result.collision and result.alternatives == ()
    assert result.confidence == 1.0 and result.evidence == 48
    # when the CRC block differs, only the pattern-only module is left
    changed = bytearray(BODY)
    changed[40] ^= 0xFF
    (result,) = match_function(bytes(changed), entries)
    assert result.name == "short_a" and result.confidence == 1.0


def test_identical_evidence_is_still_a_collision():
    entries = parse_pat("\n".join([_crc_line(0x10, 0x60, "_one"), _crc_line(0x10, 0x60, "_two")]))
    results = match_function(BODY, entries)
    assert [r.name for r in results] == ["_one", "_two"]
    assert all(r.collision and r.confidence == 0.5 and r.raw_confidence == 1.0 for r in results)


def test_overlapping_but_not_nested_evidence_is_a_collision():
    """A checks a tail byte B does not, B checks a pattern byte A leaves open: neither rules the other out."""
    pattern_a = PATTERN[:-2] + ".."  # byte 31 is a wildcard for A
    line_a = f"{pattern_a} 00 0000 0060 :0000 _a {BODY[32:34].hex().upper()}"
    line_b = f"{PATTERN} 00 0000 0060 :0000 _b"
    results = match_function(BODY, parse_pat("\n".join([line_a, line_b])))
    assert sorted(r.name for r in results) == ["_a", "_b"] and all(r.collision for r in results)


def test_three_levels_of_specificity():
    entries = parse_pat("\n".join([
        _crc_line(0, 0x20, "_pattern_only"),
        _crc_line(0x08, 0x60, "_crc8"),
        _crc_line(0x08, 0x60, "_crc8_tail", " " + BODY[40:44].hex().upper()),
    ]))
    assert [r.name for r in match_function(BODY, entries)] == ["_crc8_tail"]


def test_verified_references_count_as_evidence():
    code = bytearray(BODY)
    line = make_pat_line(bytes(code), {7, 8, 9, 10}, [(0, "_caller_a")], [(7, "_callee")])
    other = make_pat_line(bytes(code), {7, 8, 9, 10}, [(0, "_caller_b")], [(7, "_elsewhere")])
    entries = parse_pat("\n".join([line, other]))
    # without names nothing distinguishes them
    assert all(r.collision for r in match_function(bytes(code), entries))
    # a confirming (not authoritative) name verifies one reference: that module checked more
    soft = lambda offset: RefTarget(("_callee",), authoritative=False)  # noqa: E731
    (result,) = match_function(bytes(code), entries, ref_resolver=soft)
    assert result.name == "_caller_a" and result.verified_refs == 1 and not result.collision
    # a module without the reference is ruled out by one that verified it
    plain = make_pat_line(bytes(code), {7, 8, 9, 10}, [(0, "_caller_plain")])
    entries = parse_pat("\n".join([line, plain]))
    assert [r.name for r in match_function(bytes(code), entries, ref_resolver=soft)] == ["_caller_a"]


def test_extent_rules_out_a_module_running_into_another_function():
    entries = parse_pat("\n".join([_crc_line(0x10, 0x40, "_short"), _crc_line(0x10, 0x100, "_long")]))
    assert all(r.collision for r in match_function(BODY, entries))
    (result,) = match_function(BODY, entries, extent=FunctionExtent(other_starts=(0x80,)))
    assert result.name == "_short" and not result.collision
    # a function starting at a public offset of the long module belongs to it
    with_public = parse_pat("\n".join([
        _crc_line(0x10, 0x40, "_short"),
        _crc_line(0x10, 0x100, "_long", " :0080 _long_part"),
    ]))
    results = match_function(BODY, with_public, extent=FunctionExtent(other_starts=(0x80,)))
    assert sorted(r.name for r in results) == ["_long", "_short"]
    # when every module runs into the next function, the extent decides nothing
    results = match_function(BODY, entries, extent=FunctionExtent(other_starts=(0x30,)))
    assert all(r.collision for r in results)


def test_specificity_wins_before_the_extent():
    """Verified bytes beat a function start the analysis may have split off (a funclet, a no-return tail)."""
    entries = parse_pat("\n".join([
        _crc_line(0x10, 0x40, "_short"),
        _crc_line(0x10, 0x100, "_long_with_tail", " " + BODY[48:52].hex().upper()),
    ]))
    (result,) = match_function(BODY, entries, extent=FunctionExtent(other_starts=(0x50,)))
    assert result.name == "_long_with_tail"


def test_extent_size_prefers_the_module_of_that_length():
    entries = parse_pat("\n".join([_crc_line(0x10, 0x40, "_forty"), _crc_line(0x10, 0x60, "_sixty")]))
    (result,) = match_function(BODY, entries, extent=FunctionExtent(size=0x60))
    assert result.name == "_sixty"
    assert len(match_function(BODY, entries, extent=FunctionExtent(size=0x50))) == 2  # neither fits exactly
    assert len(match_function(BODY, entries, extent=FunctionExtent())) == 2
    assert len(match_function(BODY, entries, extent=FunctionExtent(size=0))) == 2


def test_specificity_wins_before_the_size_preference():
    entries = parse_pat("\n".join([_crc_line(0, 0x60, "_weak_exact"), _crc_line(0x10, 0x40, "_strong")]))
    (result,) = match_function(BODY, entries, extent=FunctionExtent(size=0x60))
    assert result.name == "_strong"


def test_a_single_match_ignores_the_extent():
    entries = parse_pat(_crc_line(0x10, 0x100, "_long"))
    (result,) = Matcher(entries).match(BODY, extent=FunctionExtent(size=0x20, other_starts=(0x30,)))
    assert result.name == "_long" and result.confidence == 1.0


def test_same_name_at_several_strengths_is_one_result():
    entries = parse_pat("\n".join([_crc_line(0, 0x20, "_same"), _crc_line(0x10, 0x60, "_same")]))
    (result,) = match_function(BODY, entries)
    assert result.evidence == 48 and not result.collision
    assert result.confidence == min(1.0, 48 / FULL_EVIDENCE) == 1.0


def test_function_extent_defaults():
    extent = FunctionExtent()
    assert extent.size is None and extent.other_starts == ()
    with pytest.raises(Exception):
        extent.size = 5  # type: ignore[misc]
