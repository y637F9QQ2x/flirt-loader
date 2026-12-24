"""Every cap or skipped name is counted and reported: collision lists, names outside a module, the bytes after a
compressed tree, the rejected-line count and the planner's limit counters."""

from __future__ import annotations

import zlib

import pytest

import binaryninja as bn
from test_core_sig_parser import SIMPLE_TREE, simple_file
from flirt_loader import runner
from flirt_loader.core import matcher as matcher_module
from flirt_loader.core import planner as planner_module
from flirt_loader.core.errors import ParseError
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.matcher import MAX_COLLISION_NAMES, Matcher, MatchResult
from flirt_loader.core.pat_parser import MAX_COLLECTED_ERRORS, parse_pat
from flirt_loader.core.planner import CollisionNote, FunctionState, NearMiss, Plan, merge_file_matches, plan_renames
from flirt_loader.core.report import apply_report, collision_tag, limits_hint, nothing_applied_hints
from flirt_loader.core.sig_parser import parse_sig

FUNCTION = b"\x55" + bytes(63)


def _one_byte_line(name: str, length: str = "0001") -> str:
    """A module whose only fixed byte is the leading 0x55."""
    return "55" + ".." * 31 + f" 00 0000 {length} :0000 {name}"


def _colliding(count: int):
    return parse_pat("\n".join(_one_byte_line(f"_c{index:05d}") for index in range(count)))


def _states(*addresses):
    return {address: FunctionState(address, f"sub_{address:x}", True) for address in addresses}


# --- the collision caps are carried into the plan and the report ---------------------------------------------------

def test_match_results_carry_the_full_number_of_colliding_names():
    count = MAX_COLLISION_NAMES + 6
    results = Matcher(_colliding(count)).match(FUNCTION)
    assert len(results) == MAX_COLLISION_NAMES
    assert all(result.total_names == count and not result.names_at_least for result in results)
    (single,) = Matcher(_colliding(1)).match(FUNCTION)
    assert single.total_names == 1 and not single.names_at_least and not single.collision


def test_an_overflowing_walk_marks_the_count_as_a_lower_bound(monkeypatch):
    monkeypatch.setattr(matcher_module, "MAX_ACCEPTED_MODULES", 100)
    results = Matcher(_colliding(300)).match(FUNCTION)
    assert len(results) == MAX_COLLISION_NAMES
    assert all(result.names_at_least and result.total_names == 101 for result in results)


def test_the_plan_and_the_report_show_the_real_number_of_candidates():
    count = MAX_COLLISION_NAMES + 6
    results = Matcher(_colliding(count)).match(FUNCTION)
    plan = plan_renames(_states(0x10), {0x10: results}, min_confidence=0.0)
    (note,) = plan.collisions
    assert len(note.candidates) == MAX_COLLISION_NAMES and note.total == count and not note.at_least
    assert note.truncated
    report = apply_report("a.pat", plan, [], scanned=1)
    assert f"\\.\\.\\. {count - 12} more |" in report  # 12 candidates are shown per cell (escaped Markdown)
    assert f"{MAX_COLLISION_NAMES} candidates" in limits_hint(plan)
    assert f"... {count - 12} more" in collision_tag(note, "a.pat")


def test_an_overflow_prints_at_least(monkeypatch):
    monkeypatch.setattr(matcher_module, "MAX_ACCEPTED_MODULES", 100)
    results = Matcher(_colliding(300)).match(FUNCTION)
    plan = plan_renames(_states(0x10), {0x10: results}, min_confidence=0.0)
    (note,) = plan.collisions
    assert note.at_least and note.total == 101
    report = apply_report("a.pat", plan, [], scanned=1)
    assert f"\\.\\.\\. at least {101 - 12} more |" in report
    assert "lower bounds" in limits_hint(plan)
    # a near miss carries the same information
    weak = plan_renames(_states(0x10), {0x10: results}, min_confidence=0.99)
    (miss,) = weak.near_misses
    assert miss.at_least and miss.truncated
    assert f"at least {101 - 12} more |" in apply_report("a.pat", weak, [], scanned=1)


def test_a_complete_collision_is_not_flagged():
    results = Matcher(_colliding(3)).match(FUNCTION)
    plan = plan_renames(_states(0x10), {0x10: results}, min_confidence=0.0)
    (note,) = plan.collisions
    assert note.total == 0 and not note.at_least and not note.truncated
    assert limits_hint(plan) is None
    assert "more" not in apply_report("a.pat", plan, [], scanned=1).split("## Collisions", 1)[1]


def test_merged_files_keep_the_hidden_names_counted():
    count = MAX_COLLISION_NAMES + 6
    many = Matcher(_colliding(count)).match(FUNCTION)
    other = Matcher(parse_pat(_one_byte_line("_other"))).match(FUNCTION)
    merged = merge_file_matches([("a.pat", {0x10: many}), ("b.pat", {0x10: other})])[0x10]
    assert len(merged) == MAX_COLLISION_NAMES
    assert all(result.total_names >= count and result.names_at_least for result in merged)
    plan = plan_renames(_states(0x10), {0x10: merged}, min_confidence=0.0)
    (note,) = plan.collisions
    assert note.at_least and note.total >= count


def test_the_runner_logs_a_warning_when_a_cap_was_hit():
    plan = Plan(collisions=[CollisionNote(0x10, "sub_10", ("_a", "_b"), 1.0, "collision", total=70)],
                near_misses=[NearMiss(0x20, "sub_20", ("_c", "_d"), 0.1, total=9000, at_least=True)])
    runner._log_plan_limits(plan)
    warnings = [text for level, text, _ in bn.LOG if level == "warn"]
    assert any("2 function(s) matched more names" in text and "at least 9000" in text for text in warnings)
    bn.LOG.clear()
    runner._log_plan_limits(Plan(collisions=[CollisionNote(0x10, "sub_10", ("_a", "_b"), 1.0, "collision")]))
    assert not [text for level, text, _ in bn.LOG if level == "warn"]


# --- names outside the matched module are counted ------------------------------------------------------------------

def test_a_primary_name_outside_the_module_is_counted_and_explained():
    (entry,) = parse_pat("55" + ".." * 31 + " 00 0000 0020 :0040 _bar\n---\n")
    results = Matcher([entry]).match(FUNCTION)
    assert results and results[0].offset == 0x40
    plan = plan_renames(_states(0x10), {0x10: results}, min_confidence=0.0)
    assert plan.matched == 1 and plan.renames == [] and plan.outside_module == 1
    report = apply_report("a.pat", plan, [], scanned=1)
    assert "- module names outside the matched module (not applied): 1" in report
    hints = nothing_applied_hints(plan, scanned=1)
    assert any(hint.startswith("1 name(s) of matched modules were not applied") for hint in hints)
    runner._log_plan_limits(plan)
    assert any(level == "warn" and "outside the module's length" in text for level, text, _ in bn.LOG)


def test_module_names_outside_the_module_are_counted():
    publics = ((0, "_f", False), (0x8, "_in", False), (0x40, "_past", False), (-4, "_before", False))
    result = MatchResult("_f", 1.0, 0, 0x20, publics, raw_confidence=1.0, evidence=32)
    plan = plan_renames(_states(0x10, 0x18), {0x10: [result]}, min_confidence=0.5)
    assert sorted(rename.new_name for rename in plan.renames) == ["_f", "_in"]
    assert plan.outside_module == 2 and plan.over_limit == 0
    assert "outside the matched module (not applied): 2" in apply_report("a.pat", plan, plan.renames, scanned=2)


def test_an_inside_name_is_not_counted_as_outside():
    publics = ((0, "_f", False), (0, "_alias", False), (0x8, "_in", False))
    result = MatchResult("_f", 1.0, 0, 0x20, publics, raw_confidence=1.0, evidence=32)
    plan = plan_renames(_states(0x10, 0x18), {0x10: [result]}, min_confidence=0.5)
    assert plan.outside_module == 0
    assert "outside the matched module" not in apply_report("a.pat", plan, plan.renames, scanned=2)


# --- bytes after a compressed stream are counted -------------------------------------------------------------------

@pytest.mark.parametrize("pack", [zlib.compress, lambda data: _raw_deflate(data)])
def test_bytes_after_a_compressed_tree_are_counted_and_reported(pack):
    clean = simple_file(10, pack(SIMPLE_TREE), features=0x10)
    assert parse_sig(clean).trailing_bytes == 0
    padded = simple_file(10, pack(SIMPLE_TREE) + b"\x01\x02\x03\x04", features=0x10)
    assert parse_sig(padded).trailing_bytes == 4
    loaded = load_signatures(padded, source="a.sig")
    assert any("4 byte(s) after the end of the signature tree" in warning for warning in loaded.warnings)


def _raw_deflate(data: bytes) -> bytes:
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


# --- the rejected-line count says "at least" at the cap ------------------------------------------------------------

def test_the_all_rejected_error_says_at_least_at_the_cap():
    text = "\n".join("zz not a pattern line" for _ in range(MAX_COLLECTED_ERRORS + 500)) + "\n"
    with pytest.raises(ParseError, match=rf"at least {MAX_COLLECTED_ERRORS} rejected"):
        load_signatures(text.encode(), source="bad.pat")
    with pytest.raises(ParseError) as caught:
        load_signatures(b"zz bad\nyy bad\n", source="bad.pat")
    assert "(2 rejected" in str(caught.value) and "at least 2" not in str(caught.value)


# --- the limit counters count each left-out name once --------------------------------------------------------------

def test_dropped_names_over_the_list_limit_are_counted_once(monkeypatch):
    monkeypatch.setattr(planner_module, "MAX_DROPPED", 1)
    publics = ((0, "_f", False), (0x8, "_a", False), (0xC, "_b", False))
    result = MatchResult("_f", 1.0, 0, 0x20, publics, raw_confidence=1.0, evidence=32)
    plan = plan_renames(_states(0x10), {0x10: [result]}, min_confidence=0.5)
    assert len(plan.dropped) == 1 and plan.dropped_over_limit == 1
    assert "module names without a function (not applied): 2" in apply_report("a.pat", plan, [], scanned=1)


def test_dropped_over_limit_counts_a_repeated_proposal_once(monkeypatch):
    monkeypatch.setattr(planner_module, "MAX_DROPPED", 1)
    publics = ((0, "_f", False), (0x8, "_a", False), (0xC, "_b", False))
    first = MatchResult("_f", 1.0, 0, 0x20, publics, raw_confidence=1.0, evidence=32)
    # a second function whose module names the same addresses with the same names
    second = MatchResult("_g", 1.0, 0, 0x20, ((0, "_g", False), (0x4, "_a", False), (0x8, "_b", False)),
                         raw_confidence=1.0, evidence=32)
    plan = plan_renames(_states(0x10, 0x14), {0x10: [first], 0x14: [second]}, min_confidence=0.5)
    # (0x18, "_a") and (0x1C, "_b") are each proposed twice; only one fits the list
    assert len(plan.dropped) == 1 and plan.dropped_over_limit == 1


def test_over_limit_counts_only_names_that_would_have_been_proposed(monkeypatch):
    monkeypatch.setattr(planner_module, "MAX_MODULE_NAMES_PER_MATCH", 2)
    lines = "55" + ".." * 31 + " 00 0000 0020 :0000 _f :0004 _a :0008 _b :0040 _past :0000 _f\n---\n"
    results = Matcher(parse_pat(lines)).match(FUNCTION)
    (result,) = results
    assert result.module_name_counts == (2, 1)
    plan = plan_renames(_states(0x10, 0x14, 0x18), {0x10: results}, min_confidence=0.0)
    # the repeated _f and _a are taken; _b is over the limit; _past lies outside the module (and the repeated
    # matched name is neither): the old count was every entry left, 2
    assert sorted(rename.new_name for rename in plan.renames) == ["_a", "_f"]
    assert plan.over_limit == 1 and plan.outside_module == 1
