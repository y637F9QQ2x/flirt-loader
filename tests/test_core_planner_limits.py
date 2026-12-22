"""Hostile module names: one plan does bounded work whatever a signature file claims.

A crafted module can define 65,535 public names (one at every byte of a
64 KiB module); matched once, it used to plan a new function at every byte
after the function, with planning time and memory growing as matched
functions x names.  These tests pin the limits (names per matched module,
module names per run, created functions, listed dropped names), the
once-per-address ``state_at`` lookups and the cancellation polling.
"""

from __future__ import annotations

import os
import time
import tracemalloc

from flirt_loader.core.loader import load_signatures
from flirt_loader.core.matcher import MatchResult
from flirt_loader.core.planner import (
    CANCEL_POLL_INTERVAL,
    MAX_CREATED_FUNCTIONS,
    MAX_DROPPED,
    MAX_MODULE_NAMES_PER_MATCH,
    MAX_MODULE_PROPOSALS,
    DroppedName,
    FunctionState,
    Plan,
    plan_renames,
)
from flirt_loader.core.report import apply_report, limits_hint

NAMES = 65_535
#: The first 16 bytes of the known strlen function: 16 fixed bytes give exactly the default 50% confidence.
LEADING = "558BEC8B4D088BC1803800740340EBF8"
STRLEN_CODE = bytes.fromhex("558BEC8B4D088BC1803800740340EBF82BC15DC3")


class CountingPublics(tuple):
    """A publics tuple that counts how many of its entries the planner looks at."""

    examined = 0

    def __iter__(self):
        for item in tuple.__iter__(self):
            CountingPublics.examined += 1
            yield item


def hostile_publics(count: int = NAMES):
    return CountingPublics((index, f"n{index}", False) for index in range(count))


def hostile_result(publics=None, length: int = 0x10000) -> MatchResult:
    publics = hostile_publics() if publics is None else publics
    return MatchResult("n0", 1.0, 0, length, publics, raw_confidence=1.0, evidence=32)


def _shared(addresses, publics=None):
    """The same hostile match (one publics tuple) for every address, as the matcher returns it."""
    result = hostile_result(publics)
    return {address: [result] for address in addresses}


def default_states(addresses):
    return {address: FunctionState(address, f"sub_{address:x}", True) for address in addresses}


def counting_state_at(calls):
    def state_at(address):
        calls[address] = calls.get(address, 0) + 1
        return FunctionState(address, f"sub_{address:x}", True)

    return state_at


def hostile_pat_text(count: int = NAMES, length: int = 0x10000) -> str:
    """One .pat line (about 0.84 MB for 65,535 names): 16 fixed bytes, no CRC block, a name at every offset."""
    names = " ".join(f":{index:04X} n{index}" for index in range(count))
    return f"{LEADING}{'..' * 16} 00 0000 {length:08X} {names}\n---\n"


def test_one_module_with_65535_names_plans_at_most_the_per_match_limit():
    CountingPublics.examined = 0
    calls = {}
    plan = plan_renames(default_states([0x100000]), {0x100000: [hostile_result()]}, min_confidence=0.5,
                        create_functions=True, state_at=counting_state_at(calls))
    assert len(plan.renames) == MAX_MODULE_NAMES_PER_MATCH + 1  # the matched function and its first module names
    assert plan.created == MAX_MODULE_NAMES_PER_MATCH <= MAX_CREATED_FUNCTIONS
    assert sorted(calls) == [0x100000 + offset for offset in range(1, MAX_MODULE_NAMES_PER_MATCH + 1)]
    assert set(calls.values()) == {1}
    assert sum(calls.values()) <= MAX_CREATED_FUNCTIONS + MAX_MODULE_PROPOSALS
    # the primary name, the names taken, and the one entry that hit the limit
    assert CountingPublics.examined == MAX_MODULE_NAMES_PER_MATCH + 2
    assert plan.over_limit == NAMES - 1 - MAX_MODULE_NAMES_PER_MATCH
    assert plan.dropped == [] and plan.dropped_over_limit == 0 and not plan.cancelled


def test_created_functions_are_capped_per_plan():
    """Three matches far apart would create 3 x 4096 functions: the plan creates 10,000 and counts the rest."""
    addresses = [0x1000000 * (index + 1) for index in range(3)]
    assert 3 * MAX_MODULE_NAMES_PER_MATCH > MAX_CREATED_FUNCTIONS
    calls = {}
    plan = plan_renames(default_states(addresses), _shared(addresses),
                        min_confidence=0.5, create_functions=True, state_at=counting_state_at(calls))
    assert plan.created == MAX_CREATED_FUNCTIONS and len(calls) == MAX_CREATED_FUNCTIONS
    capped = 3 * MAX_MODULE_NAMES_PER_MATCH - MAX_CREATED_FUNCTIONS
    assert plan.over_limit == 3 * (NAMES - 1 - MAX_MODULE_NAMES_PER_MATCH) + capped
    assert len(plan.renames) == MAX_CREATED_FUNCTIONS + 3


def test_module_names_per_run_are_capped():
    """Matches far apart (distinct targets): exactly MAX_MODULE_PROPOSALS module names are looked at."""
    full, partial = divmod(MAX_MODULE_PROPOSALS, MAX_MODULE_NAMES_PER_MATCH)
    count = full + 5
    addresses = [0x1000000 * (index + 1) for index in range(count)]
    CountingPublics.examined = 0
    publics = hostile_publics()
    calls = {}
    plan = plan_renames(default_states(addresses), _shared(addresses, publics),
                        min_confidence=0.5, create_functions=True, state_at=counting_state_at(calls))
    rest = count - full - 1
    not_looked_at = (full * (NAMES - 1 - MAX_MODULE_NAMES_PER_MATCH) + (NAMES - 1 - partial)
                     + rest * (NAMES - 1))
    over_the_function_limit = MAX_MODULE_PROPOSALS - MAX_CREATED_FUNCTIONS
    assert plan.over_limit == not_looked_at + over_the_function_limit
    assert plan.created == len(calls) == MAX_CREATED_FUNCTIONS
    # every taken name, plus per match its primary name and the entry that hit a limit
    assert CountingPublics.examined == MAX_MODULE_PROPOSALS + 2 * count


def test_many_matches_of_a_hostile_module_stay_bounded():
    """400 matched functions 0x100 apart: bounded lookups, iterations and memory (it used to need GiBs)."""
    addresses = [0x100000 + 0x100 * index for index in range(400)]
    CountingPublics.examined = 0
    publics = hostile_publics()
    calls = {}
    tracemalloc.start()
    started = time.process_time()
    try:
        plan = plan_renames(default_states(addresses), _shared(addresses, publics),
                            min_confidence=0.5, create_functions=True, state_at=counting_state_at(calls))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    used = time.process_time() - started
    assert peak < 256 * 1024 * 1024
    if os.environ.get("FLIRT_LOADER_PERF"):  # clock comparisons are opt-in; the bounds below are functional
        assert used < 30, used
    assert plan.created <= MAX_CREATED_FUNCTIONS and len(calls) <= MAX_CREATED_FUNCTIONS
    assert set(calls.values()) == {1}
    assert CountingPublics.examined <= MAX_MODULE_PROPOSALS + 2 * len(addresses)
    planned = len(plan.renames) + len(plan.kept) + plan.unchanged + sum(len(n.candidates) for n in plan.collisions)
    assert planned <= MAX_MODULE_PROPOSALS + len(addresses)
    assert plan.over_limit > 0 and plan.matched == len(addresses)


def test_refused_addresses_are_looked_up_once_and_dropped_names_are_capped():
    addresses = [0x100000 + 0x100 * index for index in range(40)]
    assert 40 * MAX_MODULE_NAMES_PER_MATCH > MAX_DROPPED
    calls = {}

    def refuse(address):
        calls[address] = calls.get(address, 0) + 1
        return None

    plan = plan_renames(default_states(addresses), _shared(addresses),
                        min_confidence=0.5, create_functions=True, state_at=refuse)
    assert calls and set(calls.values()) == {1}  # each distinct address once
    starts = set(addresses)
    to_functions = sum(1 for address in addresses for offset in range(1, MAX_MODULE_NAMES_PER_MATCH + 1)
                       if address + offset in starts)
    assert len(plan.dropped) == MAX_DROPPED
    assert len(plan.dropped) + plan.dropped_over_limit == 40 * MAX_MODULE_NAMES_PER_MATCH - to_functions
    assert plan.created == 0 and plan.dropped == sorted(plan.dropped, key=lambda item: (item.address, item.name))


def test_without_function_creation_dropped_names_are_capped_too():
    addresses = [0x100000 + 0x100 * index for index in range(40)]
    plan = plan_renames(default_states(addresses), _shared(addresses),
                        min_confidence=0.5)
    assert len(plan.dropped) == MAX_DROPPED and plan.dropped_over_limit > 0 and plan.created == 0


def test_planning_can_be_cancelled():
    addresses = [0x100000 + 0x100 * index for index in range(400)]
    polls = []

    def should_cancel():
        polls.append(1)
        return len(polls) > 1  # false at the first poll, true at the second

    plan = plan_renames(default_states(addresses), _shared(addresses),
                        min_confidence=0.5, create_functions=True, state_at=counting_state_at({}),
                        should_cancel=should_cancel)
    assert len(polls) == 2
    assert plan == Plan(apply_module_names=True, create_functions=True, cancelled=True)
    assert plan.renames == [] and plan.created == 0


def test_cancellation_is_polled_sparingly_and_changes_nothing_when_not_requested():
    addresses = [0x100000 + 0x100 * index for index in range(20)]
    matches = _shared(addresses)
    polls = []
    expected = plan_renames(default_states(addresses), matches, min_confidence=0.5, create_functions=True,
                            state_at=counting_state_at({}))
    plan = plan_renames(default_states(addresses), matches, min_confidence=0.5, create_functions=True,
                        state_at=counting_state_at({}), should_cancel=lambda: polls.append(1) or False)
    assert plan == expected and not plan.cancelled
    # 20 x 4096 module names, 20 matched functions and the planned addresses: one poll per 4096 steps
    assert 20 <= len(polls) <= (20 * MAX_MODULE_NAMES_PER_MATCH * 2 + 40) // CANCEL_POLL_INTERVAL + 1


def test_small_modules_are_planned_exactly_as_before():
    """Ordinary modules (a few names) never reach a limit: nothing is counted as over the limits."""
    publics = ((0, "_outer", False), (0x40, "_inner", False), (0, "_alias", False), (0x200, "_past", False),
               (0x40, "_inner", False))
    result = MatchResult("_outer", 1.0, 0, 0x100, publics, raw_confidence=1.0)
    plan = plan_renames(default_states([0x1000]), {0x1000: [result]}, min_confidence=0.5, create_functions=True)
    assert [(r.address, r.new_name, r.create_function) for r in plan.renames] == [
        (0x1000, "_outer", False), (0x1040, "_inner", True)
    ]
    assert (plan.over_limit, plan.dropped_over_limit, plan.cancelled) == (0, 0, False)
    assert limits_hint(plan) is None


def test_hostile_pat_file_end_to_end():
    """The 0.84 MB .pat line is generated here (never committed); load, match and plan it."""
    text = hostile_pat_text()
    assert len(text) > 800_000
    signatures = load_signatures(text.encode("ascii"), source="hostile.pat")
    code = STRLEN_CODE + bytes(64)
    (found,) = signatures.matcher.match(code)
    assert (found.name, found.confidence, len(found.publics)) == ("n0", 0.5, NAMES)
    addresses = [0x400000 + 0x100 * index for index in range(30)]
    calls = {}
    plan = plan_renames(default_states(addresses), {address: [found] for address in addresses},
                        min_confidence=0.5, create_functions=True, state_at=counting_state_at(calls))
    assert plan.created <= MAX_CREATED_FUNCTIONS and len(calls) <= MAX_CREATED_FUNCTIONS
    assert set(calls.values()) == {1}
    assert plan.over_limit >= 30 * (NAMES - 1 - MAX_MODULE_NAMES_PER_MATCH)
    markdown = apply_report("hostile.pat", plan, plan.renames, scanned=30, preview=True)
    hint = limits_hint(plan)
    assert hint is not None and f"**Limits:** {hint}" in markdown
    assert f"{plan.over_limit} module name(s) were not planned" in markdown
    assert len(markdown) <= 16 * 1024 * 1024


def test_the_report_counts_dropped_names_that_are_not_listed():
    plan = Plan(dropped=[DroppedName(0x10, "_x", 0x1, "")], dropped_over_limit=7, over_limit=3, matched=1)
    markdown = apply_report("x.pat", plan, [], scanned=1, links=False)
    assert "- module names without a function (not applied): 8" in markdown
    assert "3 module name(s) were not planned" in markdown
    assert "7 more module name(s) without a function are not listed" in markdown
    assert "8 module name(s) were not applied" in markdown  # the "why nothing was applied" hint


def test_a_dropped_name_proposed_twice_is_listed_once():
    """The first proposal of an address and name is listed; repeats neither duplicate nor count it."""
    publics = ((0, "_a", False), (0x40, "_x", False), (0x40, "_x", False))
    first = MatchResult("_a", 1.0, 0, 0x100, publics, raw_confidence=1.0)
    second = MatchResult("_b", 1.0, 0, 0x100, ((0, "_b", False), (0x20, "_x", False)), raw_confidence=1.0)
    plan = plan_renames(default_states([0x1000, 0x1020]), {0x1000: [first], 0x1020: [second]}, min_confidence=0.5)
    assert plan.dropped == [DroppedName(0x1040, "_x", 0x1000, "")]
    assert (plan.dropped_over_limit, plan.over_limit) == (0, 0)
