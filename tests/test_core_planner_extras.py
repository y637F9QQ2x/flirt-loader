"""Planner additions: function creation, near misses, kept names, dropped names, sources, merging files."""

from __future__ import annotations

import dataclasses

from test_core_planner import result, state, states
from flirt_loader.core.matcher import MAX_COLLISION_NAMES
from flirt_loader.core.planner import (
    CollisionNote,
    DroppedName,
    FunctionState,
    KeptName,
    NearMiss,
    Plan,
    PlannedRename,
    default_state,
    merge_file_matches,
    plan_renames,
)

MODULE = [(0, "_outer", False), (0x40, "_inner", False)]


def _with(found, **fields):
    return dataclasses.replace(found, **fields)


def test_module_names_without_a_function_are_listed_as_dropped():
    matches = {0x1000: [result("_outer", publics=MODULE)]}
    plan = plan_renames(states(state(0x1000)), matches, min_confidence=0.5)
    assert [r.address for r in plan.renames] == [0x1000]
    assert plan.dropped == [DroppedName(0x1040, "_inner", 0x1000, "")]
    assert plan.created == 0


def test_module_names_create_functions_when_allowed():
    matches = {0x1000: [result("_outer", publics=MODULE)]}
    plan = plan_renames(states(state(0x1000)), matches, min_confidence=0.5, create_functions=True)
    inner = [r for r in plan.renames if r.address == 0x1040]
    assert inner == [PlannedRename(0x1040, "sub_1040", "_inner", 1.0, 0x1000, True, True, "")]
    assert plan.created == 1 and plan.dropped == []


def test_state_at_decides_where_functions_may_be_created():
    matches = {0x1000: [result("_outer", publics=MODULE + [(0x80, "_data_like", False)], length=0x100)]}
    looked_up = []

    def state_at(address):
        looked_up.append(address)
        if address == 0x1080:
            return None  # not code
        return FunctionState(address, "exported_name", False)

    plan = plan_renames(states(state(0x1000)), matches, min_confidence=0.5, create_functions=True,
                        state_at=state_at)
    assert sorted(looked_up) == [0x1040, 0x1080]
    assert plan.dropped == [DroppedName(0x1080, "_data_like", 0x1000, "")]
    # the address already carries a real name: kept unless renaming named functions is on
    assert plan.kept == [KeptName(0x1040, "exported_name", "_inner", 1.0, "")]
    plan = plan_renames(states(state(0x1000)), matches, min_confidence=0.5, create_functions=True,
                        state_at=state_at, rename_named=True)
    assert [(r.address, r.old_name, r.create_function) for r in plan.renames] == [
        (0x1000, "sub_1000", False), (0x1040, "exported_name", True)
    ]


def test_a_primary_name_at_an_offset_can_create_its_function():
    matches = {0x1000: [result("_inner", offset=0x10)]}
    plan = plan_renames(states(state(0x1000)), matches, min_confidence=0.5, create_functions=True)
    assert [(r.address, r.create_function, r.via_module) for r in plan.renames] == [(0x1010, True, True)]


def test_near_misses_are_listed():
    collided = [result("_a", 0.1, collision=True, raw=0.2), result("_b", 0.1, collision=True, raw=0.2)]
    matches = {0x10: [result("_weak", 0.3)], 0x20: collided}
    plan = plan_renames(states(state(0x10), state(0x20)), matches, min_confidence=0.5)
    assert plan.below_threshold == 2
    assert plan.near_misses == [
        NearMiss(0x10, "sub_10", ("_weak",), 0.3, ""),
        NearMiss(0x20, "sub_20", ("_a", "_b"), 0.2, ""),
    ]


def test_kept_names_are_listed():
    plan = plan_renames(states(state(0x10, "main")), {0x10: [result("_strlen", 0.9)]}, min_confidence=0.5)
    assert plan.kept == [KeptName(0x10, "main", "_strlen", 0.9, "")]


def test_sources_flow_into_the_plan():
    tagged = _with(result("_strlen", 0.9), source="libc.sig")
    collided = [_with(result("_a", 0.5, collision=True, raw=1.0), source="x.sig"),
                _with(result("_b", 0.5, collision=True, raw=1.0), source="y.sig")]
    plan = plan_renames(states(state(0x10), state(0x20)), {0x10: [tagged], 0x20: collided}, min_confidence=0.5)
    assert plan.renames[0].source == "libc.sig"
    assert plan.collisions == [CollisionNote(0x20, "sub_20", ("_a", "_b"), 1.0, "collision", "x.sig, y.sig")]


def test_conflict_names_its_sources():
    one = result("_one", publics=[(0, "_one", False), (0x100, "_x", False)], length=0x200)
    two = result("_two", publics=[(0, "_two", False), (0x80, "_y", False)], length=0x200)
    matches = {0x1000: [_with(one, source="a.sig")], 0x1080: [_with(two, source="b.sig")]}
    plan = plan_renames(states(state(0x1000), state(0x1080), state(0x1100)), matches, min_confidence=0.5)
    assert plan.collisions == [CollisionNote(0x1100, "sub_1100", ("_x", "_y"), 1.0, "conflict", "a.sig, b.sig")]


def test_default_state_and_plan_defaults():
    assert default_state(0x401000) == FunctionState(0x401000, "sub_401000", True)
    plan = Plan()
    assert plan.near_misses == plan.kept == plan.dropped == [] and plan.created == 0


def test_merge_single_file_tags_the_source():
    merged = merge_file_matches([("a.sig", {0x10: [result("_x")]}), ("b.sig", {})])
    assert [(r.name, r.source) for r in merged[0x10]] == [("_x", "a.sig")]


def test_merge_prefers_the_file_with_more_evidence():
    strong = _with(result("_strlen"), evidence=40)
    weak = _with(result("_my_strlen", 0.6), evidence=20)
    merged = merge_file_matches([("weak.pat", {0x10: [weak]}), ("strong.sig", {0x10: [strong]})])
    (only,) = merged[0x10]
    assert (only.name, only.source, only.collision) == ("_strlen", "strong.sig", False)


def test_merge_equal_evidence_with_different_names_is_a_collision():
    first = _with(result("_a", 0.75, raw=0.75), evidence=24)
    second = _with(result("_b", 0.75, raw=0.75), evidence=24)
    merged = merge_file_matches([("x.sig", {0x10: [first]}), ("y.sig", {0x10: [second]})])
    assert [(r.name, r.source, r.collision, r.confidence, r.alternatives) for r in merged[0x10]] == [
        ("_a", "x.sig", True, 0.375, ("_b",)),
        ("_b", "y.sig", True, 0.375, ("_a",)),
    ]
    plan = plan_renames(states(state(0x10)), merged, min_confidence=0.5)
    assert plan.collisions[0].candidates == ("_a", "_b") and plan.collisions[0].source == "x.sig, y.sig"


def test_merge_agreeing_files_keep_the_best_result():
    first = _with(result("_same", 0.5, raw=0.5), evidence=16)
    second = _with(result("_same", 0.9, raw=0.9), evidence=16)
    (merged,) = merge_file_matches([("x.sig", {0x10: [first]}), ("y.sig", {0x10: [second]})])[0x10]
    assert (merged.name, merged.confidence, merged.source, merged.collision) == ("_same", 0.9, "y.sig", False)


def test_merge_keeps_a_collision_inside_the_winning_file():
    inside = [_with(result("_a", 0.5, collision=True, raw=1.0, alternatives=["_b"]), evidence=40),
              _with(result("_b", 0.5, collision=True, raw=1.0, alternatives=["_a"]), evidence=40)]
    other = _with(result("_c"), evidence=20)
    merged = merge_file_matches([("lib.sig", {0x10: inside}), ("other.sig", {0x10: [other]})])
    assert sorted(r.name for r in merged[0x10]) == ["_a", "_b"] and all(r.collision for r in merged[0x10])


def test_merging_many_colliding_names_is_bounded():
    """3 files with 64 equally strong names each: 64 names are kept, the confidence divides by all 192."""
    per_file = []
    for prefix in ("a", "b", "c"):
        found = [_with(result(f"_{prefix}{index:02d}", 0.75, raw=0.75), evidence=24) for index in range(64)]
        per_file.append((f"{prefix}.sig", {0x10: found}))
    merged = merge_file_matches(per_file)[0x10]
    assert len(merged) == MAX_COLLISION_NAMES == 64
    assert [r.name for r in merged] == [f"_a{index:02d}" for index in range(64)]
    assert all(r.collision and len(r.alternatives) == 63 for r in merged)
    assert all(r.confidence == round(0.75 / 192, 6) for r in merged)
    assert merged[0].alternatives == tuple(f"_a{index:02d}" for index in range(1, 64))
