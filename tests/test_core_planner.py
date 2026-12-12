from __future__ import annotations

from flirt_loader.core.matcher import MatchResult
from flirt_loader.core.planner import CollisionNote, FunctionState, Plan, PlannedRename, plan_renames


def state(address, name=None):
    name = name or f"sub_{address:x}"
    return FunctionState(address, name, name.startswith("sub_"))


def result(name, confidence=1.0, offset=0, length=0x100, publics=None, collision=False, raw=None, alternatives=()):
    return MatchResult(
        name=name,
        confidence=confidence,
        offset=offset,
        module_length=length,
        publics=tuple(publics) if publics is not None else ((offset, name, False),),
        raw_confidence=raw if raw is not None else confidence,
        collision=collision,
        alternatives=tuple(alternatives),
    )


def states(*items):
    return {item.address: item for item in items}


def test_simple_rename():
    plan = plan_renames(states(state(0x1000)), {0x1000: [result("_strlen", 0.9)]}, min_confidence=0.5)
    assert plan.renames == [PlannedRename(0x1000, "sub_1000", "_strlen", 0.9, 0x1000, False)]
    assert (plan.matched, plan.unchanged, plan.skipped_named, plan.below_threshold) == (1, 0, 0, 0)
    assert plan.collisions == []


def test_threshold_and_empty_results():
    plan = plan_renames(states(state(0x10), state(0x20)), {0x10: [result("_a", 0.4)], 0x20: []}, min_confidence=0.5)
    assert plan.renames == [] and plan.below_threshold == 1 and plan.matched == 1


def test_named_functions_are_kept_unless_requested():
    named = states(state(0x10, "main"))
    matches = {0x10: [result("_strlen")]}
    plan = plan_renames(named, matches, min_confidence=0.5)
    assert plan.renames == [] and plan.skipped_named == 1
    plan = plan_renames(named, matches, min_confidence=0.5, rename_named=True)
    assert plan.renames[0].old_name == "main"


def test_already_named_is_unchanged():
    plan = plan_renames(states(state(0x10, "_strlen")), {0x10: [result("_strlen")]}, min_confidence=0.5)
    assert plan.renames == [] and plan.unchanged == 1


def test_collisions_are_reported_not_renamed():
    collided = [
        result("_a", 0.5, collision=True, raw=1.0, alternatives=["_b"]),
        result("_b", 0.5, collision=True, raw=1.0, alternatives=["_a"]),
    ]
    plan = plan_renames(states(state(0x10)), {0x10: collided}, min_confidence=0.6)
    assert plan.renames == []
    assert plan.collisions == [CollisionNote(0x10, "sub_10", ("_a", "_b"), 1.0, "collision")]
    weak = [result("_a", 0.1, collision=True, raw=0.2), result("_b", 0.1, collision=True, raw=0.2)]
    plan = plan_renames(states(state(0x10)), {0x10: weak}, min_confidence=0.6)
    assert plan.collisions == [] and plan.below_threshold == 1


def test_module_names_name_other_functions():
    publics = [(0, "_outer", False), (0x40, "_inner", True), (0x200, "_past_the_end", False), (0, "_alias", False)]
    matches = {0x1000: [result("_outer", publics=publics, length=0x100)]}
    plan = plan_renames(states(state(0x1000), state(0x1040), state(0x1200)), matches, min_confidence=0.5)
    assert [(r.address, r.new_name, r.via_module, r.source_address) for r in plan.renames] == [
        (0x1000, "_outer", False, 0x1000),
        (0x1040, "_inner", True, 0x1000),
    ]
    plan = plan_renames(states(state(0x1000), state(0x1040)), matches, min_confidence=0.5, apply_module_names=False)
    assert [r.address for r in plan.renames] == [0x1000]


def test_primary_name_at_an_offset():
    matches = {0x1000: [result("_inner", offset=0x10)]}
    plan = plan_renames(states(state(0x1000), state(0x1010)), matches, min_confidence=0.5)
    assert [(r.address, r.new_name, r.via_module) for r in plan.renames] == [(0x1010, "_inner", True)]
    # without a function at the offset nothing is renamed
    assert plan_renames(states(state(0x1000)), matches, min_confidence=0.5).renames == []


def test_primary_name_outside_the_module_is_not_applied():
    """A public offset past the module length would name (and create) a function in unrelated code."""
    permissive = lambda address: FunctionState(address, f"sub_{address:x}", True)  # noqa: E731
    far = {0x1000: [result("_far", offset=0x10000, length=0x20)]}
    plan = plan_renames(states(state(0x1000)), far, min_confidence=0.5, create_functions=True, state_at=permissive)
    assert plan.renames == [] and plan.created == 0 and plan.matched == 1
    assert not any(r.address == 0x11000 for r in plan.renames)
    inside = {0x1000: [result("_inner", offset=0x10, length=0x40)]}
    plan = plan_renames(states(state(0x1000)), inside, min_confidence=0.5, create_functions=True, state_at=permissive)
    assert [(r.address, r.new_name, r.create_function) for r in plan.renames] == [(0x1010, "_inner", True)]


def test_direct_match_beats_module_names():
    matches = {
        0x1000: [result("_outer", publics=[(0, "_outer", False), (0x40, "_guess", False)])],
        0x1040: [result("_real", 0.8)],
    }
    plan = plan_renames(states(state(0x1000), state(0x1040)), matches, min_confidence=0.5)
    assert {r.address: r.new_name for r in plan.renames} == {0x1000: "_outer", 0x1040: "_real"}


def test_disagreeing_module_names_conflict():
    matches = {
        0x1000: [result("_one", publics=[(0, "_one", False), (0x100, "_x", False)], length=0x200)],
        0x1080: [result("_two", publics=[(0, "_two", False), (0x80, "_y", False)], length=0x200)],
    }
    plan = plan_renames(states(state(0x1000), state(0x1080), state(0x1100)), matches, min_confidence=0.5)
    assert {r.address for r in plan.renames} == {0x1000, 0x1080}
    assert plan.collisions == [CollisionNote(0x1100, "sub_1100", ("_x", "_y"), 1.0, "conflict")]


def test_agreeing_module_names_merge():
    matches = {
        0x1000: [result("_one", 0.7, publics=[(0, "_one", False), (0x100, "_shared", False)], length=0x200)],
        0x1080: [result("_two", 0.9, publics=[(0, "_two", False), (0x80, "_shared", False)], length=0x200)],
    }
    plan = plan_renames(states(state(0x1000), state(0x1080), state(0x1100)), matches, min_confidence=0.5)
    shared = [r for r in plan.renames if r.address == 0x1100]
    assert shared == [PlannedRename(0x1100, "sub_1100", "_shared", 0.9, 0x1080, True)]


def test_module_name_resolves_a_collision():
    collided = [result("_a", 0.5, collision=True, raw=1.0), result("_b", 0.5, collision=True, raw=1.0)]
    matches = {
        0x1000: [result("_outer", publics=[(0, "_outer", False), (0x40, "_b", False)])],
        0x1040: collided,
    }
    plan = plan_renames(states(state(0x1000), state(0x1040)), matches, min_confidence=0.6)
    assert {r.address: r.new_name for r in plan.renames} == {0x1000: "_outer", 0x1040: "_b"}
    assert plan.collisions == []
    # a module name outside the candidates leaves the collision alone
    matches[0x1000] = [result("_outer", publics=[(0, "_outer", False), (0x40, "_zzz", False)])]
    plan = plan_renames(states(state(0x1000), state(0x1040)), matches, min_confidence=0.6)
    assert [r.address for r in plan.renames] == [0x1000]
    assert [note.address for note in plan.collisions] == [0x1040]


def test_unknown_functions_are_ignored():
    plan = plan_renames({}, {0x10: [result("_a")]}, min_confidence=0.5)
    assert plan.renames == [] and plan.matched == 1


def test_collision_for_a_function_without_state():
    collided = [result("_a", 0.5, collision=True, raw=1.0), result("_b", 0.5, collision=True, raw=1.0)]
    plan = plan_renames({}, {0x10: collided}, min_confidence=0.5)
    assert plan.collisions[0].current_name == ""


def test_plan_defaults():
    assert Plan() == Plan([], [], 0, 0, 0, 0)
