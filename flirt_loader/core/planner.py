"""Deciding which names to apply, given match results and the current function names.

Pure logic shared by the Binary Ninja adapter and the tests:

* a function whose own match is a collision (several names) is not renamed;
  it is reported, unless another module's public name for that address picks
  one of the colliding candidates;
* a match below the confidence threshold is ignored (and listed as a near
  miss);
* the public names a matched module defines at other offsets name the
  functions that start there ("module names"), if enabled; a function's own
  match wins over module names, and disagreeing module names cancel out;
  where no function starts at such an offset, the name is either planned
  together with a new function (``create_functions``) or listed as dropped;
* functions that already carry a non-default name keep it unless
  ``rename_named`` is set (and are listed as kept).

The work of one plan is bounded whatever the signature file claims: at most
:data:`MAX_MODULE_NAMES_PER_MATCH` module names are taken from one matched
module, :data:`MAX_MODULE_PROPOSALS` module names from all of them, at most
:data:`MAX_CREATED_FUNCTIONS` functions are created and
:data:`MAX_DROPPED` dropped names are listed.  What the limits leave out is
only counted (:attr:`Plan.over_limit`, :attr:`Plan.dropped_over_limit`).
Names a matched module defines outside its own length are not applied
either; they are counted in :attr:`Plan.outside_module`.

:func:`merge_file_matches` combines the results of several signature files
before planning: when files disagree about a function, the file whose match
verified the most bytes wins, and equally strong disagreeing files make a
collision.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .matcher import MAX_COLLISION_NAMES, MatchResult

__all__ = [
    "FunctionState",
    "PlannedRename",
    "CollisionNote",
    "NearMiss",
    "KeptName",
    "DroppedName",
    "Plan",
    "plan_renames",
    "merge_file_matches",
    "default_state",
    "MAX_MODULE_NAMES_PER_MATCH",
    "MAX_MODULE_PROPOSALS",
    "MAX_CREATED_FUNCTIONS",
    "MAX_DROPPED",
    "CANCEL_POLL_INTERVAL",
]

#: Module names taken from one matched module (real modules define a handful).
MAX_MODULE_NAMES_PER_MATCH = 4096
#: Module names proposed by one plan, over every matched module.
MAX_MODULE_PROPOSALS = 250_000
#: Functions one plan may create for module names.
MAX_CREATED_FUNCTIONS = 10_000
#: Module names without a function listed in one plan (the rest are counted).
MAX_DROPPED = 100_000
#: ``should_cancel`` is polled every this many steps of planning.
CANCEL_POLL_INTERVAL = 4096

_DIRECT = 0
_MODULE = 1


@dataclass(frozen=True)
class FunctionState:
    address: int
    name: str
    is_default: bool  # the current name was generated (sub_XXXX), not given


@dataclass(frozen=True)
class PlannedRename:
    address: int
    old_name: str
    new_name: str
    confidence: float
    source_address: int  # function whose match produced the name
    via_module: bool  # named by another public of the matched module
    create_function: bool = False  # no function starts at ``address`` yet; create one
    source: str = ""  # signature file of the match ("" = the run's only file)


@dataclass(frozen=True)
class CollisionNote:
    address: int
    current_name: str
    candidates: Tuple[str, ...]
    confidence: float  # best confidence before the collision penalty
    reason: str  # "collision" (several modules match) or "conflict" (module names disagree)
    source: str = ""
    #: distinct names that matched, when more than ``candidates`` lists (at most MAX_COLLISION_NAMES); else 0
    total: int = 0
    #: ``total`` is only a lower bound (more modules matched than the matcher collects)
    at_least: bool = False

    @property
    def truncated(self) -> bool:
        """Whether ``candidates`` leaves out some of the names that matched."""
        return self.at_least or self.total > len(self.candidates)


@dataclass(frozen=True)
class NearMiss:
    """A match that was not applied because its confidence is below the threshold."""

    address: int
    current_name: str
    candidates: Tuple[str, ...]  # one name, or every name of a collision
    confidence: float  # confidence before any collision penalty
    source: str = ""
    total: int = 0  # as CollisionNote.total
    at_least: bool = False  # as CollisionNote.at_least

    @property
    def truncated(self) -> bool:
        """Whether ``candidates`` leaves out some of the names that matched."""
        return self.at_least or self.total > len(self.candidates)


@dataclass(frozen=True)
class KeptName:
    """A function that keeps its existing name although a signature names it differently."""

    address: int
    current_name: str
    proposed_name: str
    confidence: float
    source: str = ""


@dataclass(frozen=True)
class DroppedName:
    """A module name for an address where no function starts (and none may be created)."""

    address: int
    name: str
    source_address: int
    source: str = ""


@dataclass
class Plan:
    renames: List[PlannedRename] = field(default_factory=list)
    collisions: List[CollisionNote] = field(default_factory=list)
    matched: int = 0  # functions with at least one match
    unchanged: int = 0  # already carry the proposed name
    skipped_named: int = 0  # carry a non-default name and rename_named is off
    below_threshold: int = 0
    near_misses: List[NearMiss] = field(default_factory=list)
    kept: List[KeptName] = field(default_factory=list)
    dropped: List[DroppedName] = field(default_factory=list)
    # how the plan was made (for explaining dropped names): the effective planning switches
    apply_module_names: bool = True
    create_functions: bool = False
    #: module names left out because the file defines more than one plan takes (see the MAX_* limits)
    over_limit: int = 0
    #: module names without a function that are not listed in ``dropped`` (more than MAX_DROPPED)
    dropped_over_limit: int = 0
    #: names of matched modules that lie outside the module's own length (offset < 0 or >= its length)
    outside_module: int = 0
    #: planning stopped because ``should_cancel`` asked for it; the plan is empty
    cancelled: bool = False

    @property
    def created(self) -> int:
        """Planned renames that also create a function."""
        return sum(1 for rename in self.renames if rename.create_function)


def default_state(address: int) -> FunctionState:
    """State of an address without a function or symbol (Binary Ninja would call it ``sub_<address>``)."""
    return FunctionState(address, f"sub_{address:x}", True)


_Proposal = Tuple[int, str, float, int, str]  # kind, name, confidence, source address, source file


class _Cancelled(Exception):
    """Raised inside :func:`plan_renames` when ``should_cancel`` fires; it never leaves the function."""


def plan_renames(
    states: Mapping[int, FunctionState],
    matches: Mapping[int, Sequence[MatchResult]],
    *,
    min_confidence: float,
    rename_named: bool = False,
    apply_module_names: bool = True,
    create_functions: bool = False,
    state_at: Optional[Callable[[int], Optional[FunctionState]]] = None,
    should_cancel: Optional[Callable[[], bool]] = None,
) -> Plan:
    """Turn per-function match results into a deterministic rename plan.

    ``states`` holds the functions that may be renamed.  A name for an
    address outside ``states`` is planned with ``create_function=True`` when
    ``create_functions`` is set and ``state_at(address)`` (default:
    :func:`default_state`) describes the address; ``state_at`` returns
    ``None`` for addresses where no function can be created (it is asked at
    most once per address).  Otherwise the name is listed in
    :attr:`Plan.dropped`.

    The module names of a signature file are taken only up to the limits
    :data:`MAX_MODULE_NAMES_PER_MATCH`, :data:`MAX_MODULE_PROPOSALS` and
    :data:`MAX_CREATED_FUNCTIONS`; the names left out are counted in
    :attr:`Plan.over_limit`.  ``should_cancel`` is polled every
    :data:`CANCEL_POLL_INTERVAL` steps; when it returns true, planning stops
    and an empty plan with :attr:`Plan.cancelled` set is returned.
    """
    plan = Plan(apply_module_names=apply_module_names, create_functions=create_functions)
    try:
        _plan_into(plan, states, matches, min_confidence=min_confidence, rename_named=rename_named,
                   apply_module_names=apply_module_names, create_functions=create_functions,
                   lookup=state_at if state_at is not None else default_state, should_cancel=should_cancel)
    except _Cancelled:
        return Plan(apply_module_names=apply_module_names, create_functions=create_functions, cancelled=True)
    return plan


def _plan_into(
    plan: Plan,
    states: Mapping[int, FunctionState],
    matches: Mapping[int, Sequence[MatchResult]],
    *,
    min_confidence: float,
    rename_named: bool,
    apply_module_names: bool,
    create_functions: bool,
    lookup: Callable[[int], Optional[FunctionState]],
    should_cancel: Optional[Callable[[], bool]],
) -> None:
    proposals: Dict[int, List[_Proposal]] = {}
    collided: Dict[int, CollisionNote] = {}
    extra: Dict[int, FunctionState] = {}
    dropped: Dict[Tuple[int, str], DroppedName] = {}
    rejected: Set[int] = set()  # addresses state_at refused: never asked again
    over_dropped: Set[Tuple[int, str]] = set()  # dropped names counted in dropped_over_limit
    steps = 0
    budget = MAX_MODULE_PROPOSALS

    def step() -> None:
        nonlocal steps
        steps += 1
        if should_cancel is not None and steps % CANCEL_POLL_INTERVAL == 0 and should_cancel():
            raise _Cancelled()

    def drop(target: int, name: str, origin: int, source: str) -> None:
        key = (target, name)
        if key in dropped or key in over_dropped:
            return
        if len(dropped) >= MAX_DROPPED:
            over_dropped.add(key)
            plan.dropped_over_limit += 1
            return
        dropped[key] = DroppedName(target, name, origin, source)

    def propose(target: int, kind: int, name: str, confidence: float, origin: int, source: str) -> None:
        step()
        if target not in states and target not in extra:
            if not create_functions or target in rejected:
                drop(target, name, origin, source)
                return
            if len(extra) >= MAX_CREATED_FUNCTIONS:
                plan.over_limit += 1
                return
            found = lookup(target)
            if found is None:
                rejected.add(target)
                drop(target, name, origin, source)
                return
            extra[target] = found
        proposals.setdefault(target, []).append((kind, name, confidence, origin, source))

    for address in sorted(matches):
        step()
        results = list(matches[address])
        if not results:
            continue
        plan.matched += 1
        state = states.get(address)
        current = state.name if state else ""
        if any(result.collision for result in results):
            best = max(result.raw_confidence for result in results)
            names = tuple(sorted({result.name for result in results}))
            sources = sorted({result.source for result in results})
            source = ", ".join(item for item in sources if item)
            total = max([len(names)] + [result.total_names for result in results])
            total = total if total > len(names) else 0  # 0: ``names`` lists every name that matched
            at_least = any(result.names_at_least for result in results)
            if best < min_confidence:
                plan.below_threshold += 1
                plan.near_misses.append(NearMiss(address, current, names, best, source, total, at_least))
                continue
            collided[address] = CollisionNote(address, current, names, best, "collision", source, total, at_least)
            continue
        best_result = results[0]
        if best_result.confidence < min_confidence:
            plan.below_threshold += 1
            plan.near_misses.append(
                NearMiss(address, current, (best_result.name,), best_result.confidence, best_result.source)
            )
            continue
        limit = max(best_result.module_length, 1)
        if 0 <= best_result.offset < limit:  # a name outside the matched module would land in unrelated code
            kind = _DIRECT if best_result.offset == 0 else _MODULE
            propose(address + best_result.offset, kind, best_result.name, best_result.confidence, address,
                    best_result.source)
        else:
            plan.outside_module += 1
        if apply_module_names:
            publics = best_result.publics
            primary = (best_result.offset, best_result.name)
            primary_seen = False
            taken = 0
            seen_inside = seen_outside = 0  # names looked at so far, counted as in MatchResult.module_name_counts
            for index, (offset, name, _local) in enumerate(publics):
                if not primary_seen and (offset, name) == primary:
                    primary_seen = True  # the matched name itself, handled above
                    continue
                if taken >= MAX_MODULE_NAMES_PER_MATCH or budget <= 0:
                    counts = best_result.module_name_counts
                    if counts is None:  # not known (a result not made by the matcher): every entry left
                        plan.over_limit += len(publics) - index
                    else:  # only the names that would have been proposed are over the limit
                        plan.over_limit += counts[0] - seen_inside
                        plan.outside_module += counts[1] - seen_outside
                    break
                taken += 1
                budget -= 1
                if (offset, name) == primary or not 0 < offset < limit:
                    if not 0 <= offset < limit:
                        seen_outside += 1
                        plan.outside_module += 1
                    continue
                seen_inside += 1
                propose(address + offset, _MODULE, name, best_result.confidence, address, best_result.source)

    collisions: Dict[int, CollisionNote] = dict(collided)
    for target in sorted(proposals):
        step()
        entries = proposals[target]
        if target in collided:
            allowed: Set[str] = set(collided[target].candidates)
            entries = [entry for entry in entries if entry[1] in allowed]
            if not entries:
                continue
        top = min(entry[0] for entry in entries)
        chosen = [entry for entry in entries if entry[0] == top]
        names = sorted({entry[1] for entry in chosen})
        state = states.get(target) or extra[target]
        confidence = max(entry[2] for entry in chosen)
        if len(names) > 1:
            if target not in collisions:
                sources = ", ".join(sorted({entry[4] for entry in chosen if entry[4]}))
                collisions[target] = CollisionNote(target, state.name, tuple(names), confidence, "conflict", sources)
            continue
        collisions.pop(target, None)  # a module name resolved the collision
        name = names[0]
        winner = min((entry for entry in chosen if entry[2] == confidence), key=lambda entry: (entry[3], entry[4]))
        if state.name == name:
            plan.unchanged += 1
            continue
        if not state.is_default and not rename_named:
            plan.skipped_named += 1
            plan.kept.append(KeptName(target, state.name, name, confidence, winner[4]))
            continue
        plan.renames.append(
            PlannedRename(target, state.name, name, confidence, winner[3], top == _MODULE, target in extra, winner[4])
        )
    plan.collisions = [collisions[address] for address in sorted(collisions)]
    plan.dropped = [dropped[key] for key in sorted(dropped)]


def merge_file_matches(
    per_file: Sequence[Tuple[str, Mapping[int, Sequence[MatchResult]]]],
) -> Dict[int, List[MatchResult]]:
    """Combine the match results of several signature files (in the given order).

    Every result is tagged with its file (``MatchResult.source``).  For a
    function matched by several files with different names, only the files
    whose best match verified the most bytes (``evidence``) are kept; if
    those still disagree, their names form a collision (each confidence is
    divided by the number of names, as for a collision inside one file, and
    at most :data:`~.matcher.MAX_COLLISION_NAMES` of the strongest are kept).
    """
    merged: Dict[int, List[MatchResult]] = {}
    by_address: Dict[int, List[Tuple[str, List[MatchResult]]]] = {}
    for source, matches in per_file:
        for address, results in matches.items():
            tagged = [dataclasses.replace(result, source=source) for result in results]
            if tagged:
                by_address.setdefault(address, []).append((source, tagged))
    for address in sorted(by_address):
        files = by_address[address]
        if len(files) == 1:
            merged[address] = files[0][1]
            continue
        strongest = max(max(result.evidence for result in results) for _, results in files)
        winners = [results for _, results in files if max(result.evidence for result in results) == strongest]
        best: Dict[Tuple[str, int], MatchResult] = {}
        for results in winners:
            for result in results:
                key = (result.name, result.offset)
                current = best.get(key)
                if current is None or (result.raw_confidence, result.evidence) > (current.raw_confidence, current.evidence):
                    best[key] = result
        distinct = len(best)
        # a file may have matched more names than it returned: the merged count is at least its count
        total = max([distinct] + [result.total_names for results in winners for result in results])
        at_least = any(
            result.names_at_least or result.total_names > len(results) for results in winners for result in results
        )
        # at most MAX_COLLISION_NAMES names, the strongest first; the confidence still divides by all of them
        kept = sorted(
            best.items(),
            key=lambda entry: (-entry[1].raw_confidence, -entry[1].evidence, entry[0], entry[1].source),
        )[:MAX_COLLISION_NAMES]
        kept_keys = sorted(key for key, _ in kept)
        combined: List[MatchResult] = []
        for (name, offset), result in kept:
            alternatives = tuple(other for other, other_offset in kept_keys if (other, other_offset) != (name, offset))
            confidence = result.raw_confidence / distinct if distinct > 1 else result.raw_confidence
            combined.append(dataclasses.replace(
                result, confidence=round(confidence, 6), collision=distinct > 1, alternatives=alternatives,
                total_names=total, names_at_least=at_least,
            ))
        combined.sort(key=lambda result: (-result.confidence, result.name, result.offset, result.source))
        merged[address] = combined
    return merged
