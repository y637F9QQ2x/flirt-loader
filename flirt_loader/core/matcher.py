"""Matching function bytes against FLIRT signatures.

A module matches the bytes ``buf`` of a function (``buf[0]`` = function start) when

1. its leading pattern matches: every fixed pattern byte is present and
   equal (wildcards always match, even past the end of ``buf``);
2. the CRC-16 (:func:`~.crc16.flirt_crc16`) of the ``crc_len`` bytes that
   follow the pattern equals the stored value (all of them must be present);
3. every tail byte matches (offsets count from the end of the CRC block);
4. no referenced name contradicts the symbol the program actually refers to
   at that offset, when a resolver is supplied (unknown targets are allowed,
   and names the resolver marks as not authoritative can confirm a reference
   but never contradict one).

The pattern tree is walked depth-first along every branch that matches, so
wildcard branches are never missed.  Confidence grows with the number of
verified bytes: ``min(1, evidence / 32)`` where evidence counts fixed pattern
bytes, CRC bytes, tail bytes and 8 per verified reference; a name flagged as
an unresolved collision by ``sigmake`` gets half.

When modules with different names match, they are told apart in this order:

1. a module whose verified evidence (the byte offsets it compared plus the
   references it verified) is a strict subset of another matching module's
   evidence loses: the other module checked everything it checked and more;
2. with a :class:`FunctionExtent`, a module whose length runs past the start
   of another function (one that is not at one of the module's own public
   names) loses against modules that do not;
3. with a known function size, modules whose length equals it win.

Only names that are still indistinguishable are returned as a collision;
each of their confidences is divided by the number of distinct names.  At
most :data:`MAX_COLLISION_NAMES` of them (the strongest) are returned, so a
signature file with thousands of identical modules cannot make every result
hold thousands of alternatives; the confidence is still divided by the full
number of names.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

from .crc16 import flirt_crc16
from .names import names_equivalent, normalize_reference_name
from .pat_parser import PatternEntry
from .sig_model import SigFile, SigModule, SigNode
from .tree import build_tree, module_from_pattern

__all__ = [
    "MatchResult",
    "MatchOutcome",
    "RefTarget",
    "FunctionExtent",
    "Matcher",
    "match_function",
    "RefResolver",
    "FULL_EVIDENCE",
    "REFERENCE_WEIGHT",
    "COLLISION_FLAG_FACTOR",
    "PAT_TAIL_WINDOW",
    "MAX_COLLISION_NAMES",
    "MAX_DOMINANCE_KEYS",
]

#: Evidence (verified bytes) that yields confidence 1.0.
FULL_EVIDENCE = 32
#: Evidence credited for each referenced name that resolves to the expected symbol.
REFERENCE_WEIGHT = 8
#: Confidence factor for names flagged as unresolved collisions in a ``.sig`` file.
COLLISION_FLAG_FACTOR = 0.5
#: For ``.pat`` input, fixed tail bytes this close to the end of the CRC block are verified.  The value
#: keeps pattern (32) + the longest CRC block (255) + window within the 64 KiB the adapter reads per function.
PAT_TAIL_WINDOW = 64 * 1024 - 32 - 255
#: At most this many names are taken from one resolver call.
_MAX_RESOLVED_NAMES = 64
#: Most names returned for one function when modules with different names collide.
MAX_COLLISION_NAMES = 64
#: Above this many distinct evidence sets among the modules matching one function, the subset rule (see the
#: module docstring) is skipped and only the extent rules apply; only crafted signature files get there.
MAX_DOMINANCE_KEYS = 128


@dataclass(frozen=True)
class RefTarget:
    """Names a resolver found for one reference.

    With ``authoritative=False`` (for example names the analysis generated
    for data) a matching name still verifies the reference, but a different
    name does not reject the module.
    """

    names: Tuple[str, ...]
    authoritative: bool = True


@dataclass(frozen=True)
class FunctionExtent:
    """What the analysis knows about the function being matched (all offsets count from its start).

    ``size`` is the number of bytes the analysis assigned to the function
    (``None`` when unknown); ``other_starts`` lists the offsets (> 0) of the
    other functions that start shortly after it.
    """

    size: Optional[int] = None
    other_starts: Tuple[int, ...] = ()


RefNames = Union[None, str, RefTarget, Iterable[str]]
#: ``resolver(offset)`` -> name(s) of what the code at ``function start + offset`` refers to.
RefResolver = Callable[[int], RefNames]

SignatureSource = Union[SigFile, SigNode, Sequence[PatternEntry]]


@dataclass(frozen=True)
class MatchResult:
    """One candidate name for a function.

    ``name`` is defined ``offset`` bytes from the function start (0 for the
    function itself).  ``publics`` lists every ``(offset, name, local)`` of the
    matching module, ``references`` its ``(offset, name)`` references.
    ``raw_confidence`` is the confidence before the collision division.
    """

    name: str
    confidence: float
    offset: int = 0
    module_length: int = 0
    publics: Tuple[Tuple[int, str, bool], ...] = ()
    references: Tuple[Tuple[int, str], ...] = ()
    evidence: int = 0
    verified_refs: int = 0
    unresolved_refs: int = 0
    raw_confidence: float = 0.0
    collision: bool = False
    alternatives: Tuple[str, ...] = ()
    #: signature file the match came from (set when results of several files are merged)
    source: str = ""


class MatchOutcome(NamedTuple):
    """Results plus whether some module could not be checked because ``func_bytes`` ended too early."""

    results: List[MatchResult]
    truncated: bool


class _Candidate:
    __slots__ = (
        "crc_len", "crc16", "length", "tails", "refs", "name", "offset", "publics", "public_offsets", "flagged",
        "order", "fixed", "pattern_bits", "depth",
    )

    def __init__(
        self, module: SigModule, fixed: int, order: int, tail_window: Optional[int], pattern_bits: int, depth: int
    ) -> None:
        publics = tuple((p.offset, p.name, p.local) for p in module.publics if p.name)
        primary = next((p for p in module.publics if p.name and p.offset == 0), None)
        if primary is None:
            primary = next(p for p in module.publics if p.name)
        self.crc_len = module.crc_len
        self.crc16 = module.crc16
        self.length = module.length
        tails = ((t.offset, t.value) for t in module.tail_bytes)
        if tail_window is not None:
            tails = ((offset, value) for offset, value in tails if offset < tail_window)
        self.tails: Tuple[Tuple[int, int], ...] = tuple(tails)
        self.refs: Tuple[Tuple[int, str], ...] = tuple((r.offset, r.name) for r in module.references if r.name)
        self.name = primary.name
        self.offset = primary.offset
        self.publics = publics
        self.public_offsets = frozenset(offset for offset, _, _ in publics)
        self.flagged = primary.collision
        self.order = order
        self.fixed = fixed
        #: bit i set = the fixed pattern byte at offset i is compared
        self.pattern_bits = pattern_bits
        #: offset where the CRC block starts (end of the pattern)
        self.depth = depth

    def region(self) -> int:
        """Bit set of every byte offset (from the function start) this module compares."""
        bits = self.pattern_bits | (((1 << self.crc_len) - 1) << self.depth)
        tail_start = self.depth + self.crc_len
        for offset, _ in self.tails:
            bits |= 1 << (tail_start + offset)
        return bits

    def overruns(self, extent: FunctionExtent) -> bool:
        """True if another function starts inside this module at an offset that is not one of its names."""
        return any(0 < start < self.length and start not in self.public_offsets for start in extent.other_starts)


class _Node:
    __slots__ = ("length", "checks", "fixed", "bits", "by_first", "wild_first", "candidates")

    def __init__(self, node: SigNode, fixed_before: int, bits_before: int, start: int) -> None:
        self.length = len(node.pattern)
        self.checks: Tuple[Tuple[int, int], ...] = tuple(
            (index, value) for index, (value, keep) in enumerate(zip(node.pattern, node.mask)) if keep
        )
        self.fixed = fixed_before + len(self.checks)
        bits = bits_before
        for index, _ in self.checks:
            bits |= 1 << (start + index)
        #: offsets (from the function start) of every fixed byte on the path to this node
        self.bits = bits
        self.by_first: Dict[int, List["_Node"]] = {}
        self.wild_first: List["_Node"] = []
        self.candidates: List[_Candidate] = []


def _resolve(resolver: RefResolver, offset: int) -> Tuple[Tuple[str, ...], bool]:
    """``(names, authoritative)``; a failing or odd resolver means "unknown", never a crash."""
    try:
        found = resolver(offset)
        if found is None:
            return (), True
        if isinstance(found, RefTarget):
            source: Iterable[object] = found.names
            authoritative = bool(found.authoritative)
        elif isinstance(found, str):
            source = (found,)
            authoritative = True
        else:
            source = found
            authoritative = True
        names = tuple(name for name in itertools.islice(source, _MAX_RESOLVED_NAMES) if isinstance(name, str) and name)
        return names, authoritative
    except Exception:
        return (), True


_SHORT = object()  # _verify: rejected because the buffer ends too early


class Matcher:
    """Signatures compiled for repeated matching.

    ``source`` is a :class:`SigFile`, a :class:`SigNode` tree or a sequence of
    :class:`PatternEntry` (which is turned into a tree first; for those, the
    fixed tail bytes within :data:`PAT_TAIL_WINDOW` bytes of the CRC block are
    verified as well).
    """

    def __init__(self, source: SignatureSource) -> None:
        tail_window: Optional[int] = None
        if isinstance(source, SigFile):
            root = source.tree
        elif isinstance(source, SigNode):
            root = source
        else:
            entries = list(source)
            for entry in entries:
                if not isinstance(entry, PatternEntry):
                    raise TypeError("signatures must be a SigFile, a SigNode or PatternEntry objects")
            root = build_tree((e.leading_bytes, e.mask, module_from_pattern(e)) for e in entries)
            tail_window = PAT_TAIL_WINDOW
        self.module_count = 0
        #: bytes from the function start that suffice to check every module
        self.needed_length = 0
        self._root = self._compile(root, tail_window)

    def _compile(self, root: SigNode, tail_window: Optional[int]) -> _Node:
        """Iterative pre-order copy of the tree with per-node first-byte indexes."""
        compiled_root = _Node(root, 0, 0, 0)
        order = 0
        stack: List[Tuple[SigNode, _Node, int]] = [(root, compiled_root, len(root.pattern))]
        while stack:
            node, compiled, depth = stack.pop()
            for module in node.modules:
                self.module_count += 1
                if not any(public.name for public in module.publics):
                    continue  # nothing to report for a module without names
                candidate = _Candidate(module, compiled.fixed, order, tail_window, compiled.bits, depth)
                order += 1
                compiled.candidates.append(candidate)
                end = depth + candidate.crc_len
                if candidate.tails:
                    end += max(offset for offset, _ in candidate.tails) + 1
                self.needed_length = max(self.needed_length, end, depth)
            pending: List[Tuple[SigNode, _Node, int]] = []
            for child in node.children:
                compiled_child = _Node(child, compiled.fixed, compiled.bits, depth)
                if child.pattern and child.mask[0]:
                    compiled.by_first.setdefault(child.pattern[0], []).append(compiled_child)
                else:
                    compiled.wild_first.append(compiled_child)
                pending.append((child, compiled_child, depth + len(child.pattern)))
            stack.extend(reversed(pending))
        return compiled_root

    def match_detailed(
        self,
        func_bytes: Union[bytes, bytearray, memoryview],
        *,
        ref_resolver: Optional[RefResolver] = None,
        min_confidence: float = 0.0,
        extent: Optional[FunctionExtent] = None,
    ) -> MatchOutcome:
        """Like :meth:`match`, and also tell whether more bytes could have changed the result."""
        if not isinstance(func_bytes, (bytes, bytearray, memoryview)):
            raise TypeError(f"function bytes must be bytes-like, not {type(func_bytes).__name__}")
        buf = bytes(func_bytes)
        size = len(buf)
        truncated = False
        crc_cache: Dict[Tuple[int, int], int] = {}
        accepted: List[_Accepted] = []
        stack: List[Tuple[_Node, int]] = [(self._root, 0)]
        while stack:
            node, pos = stack.pop()
            matched = True
            for index, value in node.checks:
                where = pos + index
                if where >= size:
                    truncated = True
                    matched = False
                    break
                if buf[where] != value:
                    matched = False
                    break
            if not matched:
                continue
            end = pos + node.length
            for candidate in node.candidates:
                outcome = _verify(candidate, end, buf, ref_resolver, crc_cache)
                if outcome is _SHORT:
                    truncated = True
                elif outcome is not None:
                    accepted.append(_Accepted(candidate, *outcome))  # type: ignore[misc]
            for child in node.wild_first:
                stack.append((child, end))
            if node.by_first:
                if end < size:
                    for child in node.by_first.get(buf[end], ()):
                        stack.append((child, end))
                else:
                    truncated = True
        return MatchOutcome(_rank(accepted, min_confidence, extent), truncated)

    def match(
        self,
        func_bytes: Union[bytes, bytearray, memoryview],
        *,
        ref_resolver: Optional[RefResolver] = None,
        min_confidence: float = 0.0,
        extent: Optional[FunctionExtent] = None,
    ) -> List[MatchResult]:
        """Every name whose module matches ``func_bytes``, best first (see the module docstring for collisions)."""
        return self.match_detailed(
            func_bytes, ref_resolver=ref_resolver, min_confidence=min_confidence, extent=extent
        ).results


def _verify(
    candidate: _Candidate, start: int, buf: bytes, resolver: Optional[RefResolver], crc_cache: Dict[Tuple[int, int], int]
) -> object:
    """``(evidence, verified references, unresolved count)``, ``None`` (no match) or ``_SHORT`` (too short)."""
    crc_end = start + candidate.crc_len
    if candidate.crc_len:
        if crc_end > len(buf):
            return _SHORT
        key = (start, candidate.crc_len)
        crc = crc_cache.get(key)
        if crc is None:
            crc = flirt_crc16(buf[start:crc_end])
            crc_cache[key] = crc
        if crc != candidate.crc16:
            return None
    elif candidate.crc16:
        return None  # the CRC of an empty block is 0
    for offset, value in candidate.tails:
        where = crc_end + offset
        if where >= len(buf):
            return _SHORT
        if buf[where] != value:
            return None
    verified: List[Tuple[int, str]] = []
    unresolved = 0
    if candidate.refs:
        if resolver is None:
            unresolved = len(candidate.refs)
        else:
            for offset, expected in candidate.refs:
                found, authoritative = _resolve(resolver, offset)
                if found and any(names_equivalent(expected, name) for name in found):
                    verified.append((offset, normalize_reference_name(expected) or expected))
                elif found and authoritative:
                    return None  # the code refers to something else
                else:
                    unresolved += 1
    evidence = candidate.fixed + candidate.crc_len + len(candidate.tails) + REFERENCE_WEIGHT * len(verified)
    if evidence <= 0:
        return None  # nothing was actually compared
    return evidence, frozenset(verified), unresolved


class _Accepted(NamedTuple):
    candidate: _Candidate
    evidence: int
    verified: FrozenSet[Tuple[int, str]]
    unresolved: int


#: What a matching module verified: the compared byte offsets (bit set) and the verified references.
_Evidence = Tuple[int, FrozenSet[Tuple[int, str]]]


def _dominated_key(low: _Evidence, high: _Evidence) -> bool:
    """True if evidence ``high`` covers everything evidence ``low`` covers, and more."""
    (low_region, low_verified), (high_region, high_verified) = low, high
    if low_region & ~high_region or not low_verified <= high_verified:
        return False
    return low_region != high_region or low_verified != high_verified


def _drop_unless(groups: Dict[Tuple[str, int], List[_Accepted]], keep: Callable[[_Accepted], bool]) -> None:
    """Keep only the names with a module satisfying ``keep``, unless none or all of them have one."""
    kept = {key for key, items in groups.items() if any(keep(item) for item in items)}
    if kept and len(kept) < len(groups):
        for key in [key for key in groups if key not in kept]:
            del groups[key]


def _narrow(groups: Dict[Tuple[str, int], List[_Accepted]], extent: Optional[FunctionExtent]) -> None:
    """Drop the names that other matching names rule out (see the module docstring); edits ``groups``.

    A name loses when every module giving it is dominated by a module of
    another name.  Dominance depends only on a module's evidence (compared
    offsets, verified references), so it is decided once per distinct
    evidence instead of once per pair of modules: ``owners`` maps each
    evidence to the names whose modules have it, and "a module of another
    name" is "an evidence owned by some name other than this one".
    """
    if len(groups) > 1:
        owners: Dict[_Evidence, Set[Tuple[str, int]]] = {}
        keys_of: Dict[Tuple[str, int], Set[_Evidence]] = {}
        for group, items in groups.items():
            for item in items:
                evidence = (item.candidate.region(), item.verified)
                owners.setdefault(evidence, set()).add(group)
                keys_of.setdefault(group, set()).add(evidence)
        if len(owners) <= MAX_DOMINANCE_KEYS:
            evidences = list(owners)
            stronger = {key: [other for other in evidences if _dominated_key(key, other)] for key in evidences}
            beaten = [
                group for group, mine in keys_of.items()
                if all(
                    any(len(owners[other]) > 1 or group not in owners[other] for other in stronger[key])
                    for key in mine
                )
            ]
            for group in beaten:
                del groups[group]
    if len(groups) > 1 and extent is not None and extent.other_starts:
        _drop_unless(groups, lambda item: not item.candidate.overruns(extent))
    if len(groups) > 1 and extent is not None and extent.size:
        size = extent.size
        _drop_unless(groups, lambda item: item.candidate.length == size)


def _rank(
    accepted: List[_Accepted], min_confidence: float, extent: Optional[FunctionExtent] = None
) -> List[MatchResult]:
    groups: Dict[Tuple[str, int], List[_Accepted]] = {}
    for item in accepted:
        groups.setdefault((item.candidate.name, item.candidate.offset), []).append(item)
    if len(groups) > 1:
        _narrow(groups, extent)
    best: Dict[Tuple[str, int], Tuple[Tuple[float, int, int], _Accepted, float]] = {}
    for key, items in groups.items():
        for item in items:
            confidence = min(1.0, item.evidence / FULL_EVIDENCE)
            if item.candidate.flagged:
                confidence *= COLLISION_FLAG_FACTOR
            rank = (confidence, item.evidence, -item.candidate.order)
            current = best.get(key)
            if current is None or rank > current[0]:
                best[key] = (rank, item, confidence)
    distinct = len(best)
    shown = sorted(best.items(), key=lambda entry: (-entry[1][2], -entry[1][1].evidence, entry[0]))
    shown = shown[:MAX_COLLISION_NAMES]
    shown_keys = sorted(key for key, _ in shown)
    results: List[MatchResult] = []
    for (name, offset), (_, item, confidence) in shown:
        candidate = item.candidate
        final = confidence / distinct if distinct > 1 else confidence
        alternatives = tuple(other for other, other_offset in shown_keys if (other, other_offset) != (name, offset))
        results.append(
            MatchResult(
                name=name,
                confidence=round(final, 6),
                offset=offset,
                module_length=candidate.length,
                publics=candidate.publics,
                references=candidate.refs,
                evidence=item.evidence,
                verified_refs=len(item.verified),
                unresolved_refs=item.unresolved,
                raw_confidence=round(confidence, 6),
                collision=distinct > 1,
                alternatives=alternatives,
            )
        )
    results.sort(key=lambda result: (-result.confidence, result.name, result.offset))
    return [result for result in results if result.confidence >= min_confidence]


def match_function(
    func_bytes: Union[bytes, bytearray, memoryview],
    tree: SignatureSource,
    *,
    ref_resolver: Optional[RefResolver] = None,
    min_confidence: float = 0.0,
    extent: Optional[FunctionExtent] = None,
) -> List[MatchResult]:
    """Match one function against a signature tree or a list of ``.pat`` entries.

    For many functions build a :class:`Matcher` once and call
    :meth:`Matcher.match`; this helper compiles the signatures on every call.
    """
    return Matcher(tree).match(func_bytes, ref_resolver=ref_resolver, min_confidence=min_confidence, extent=extent)
