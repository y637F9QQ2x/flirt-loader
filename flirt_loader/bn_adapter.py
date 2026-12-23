"""Binary Ninja glue: turns views and functions into core inputs and applies the results.

Everything that touches the Binary Ninja API lives here (and in ``plugin``);
matching and decision making are done by the pure ``core`` package.
"""

from __future__ import annotations

import bisect
import contextlib
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

import binaryninja
from binaryninja import Symbol, SymbolType

from .core.compat import ViewFacts
from .core.errors import Cancelled
from .core.loader import SignatureSet
from .core.matcher import FunctionExtent, MatchResult, RefTarget
from .core.names import is_default_name
from .core.planner import FunctionState, Plan, PlannedRename
from .core.report import (
    COMMENT_PREFIX,
    collision_comment,
    collision_tag,
    comment_lines,
    merge_comment,
    names_source,
    rename_comment,
    rename_tag,
    strip_comment,
)

__all__ = [
    "LOGGER",
    "METADATA_KEY",
    "LEGACY_METADATA_KEY",
    "MAX_FUNCTION_READ",
    "TAG_MATCH",
    "TAG_COLLISION",
    "ScanResult",
    "ApplyOutcome",
    "RemoveOutcome",
    "Demangled",
    "log",
    "view_arch_name",
    "view_facts",
    "is_eligible",
    "function_state",
    "collect_states",
    "state_at",
    "entry_functions",
    "wait_for_analysis",
    "function_extent",
    "read_function_bytes",
    "make_ref_resolver",
    "scan_functions",
    "demangle_name",
    "apply_plan",
    "load_records",
    "records_summary",
    "remove_applied",
    "remove_applied_detailed",
]

LOGGER = "FLIRT Loader"
#: Per-view state (the undo records): a versioned summary here, the records under ``METADATA_KEY.<n>``.
METADATA_KEY = "flirt_loader.state"
#: Where version 1.0.0 kept the same records.  Still read; the next Apply or Remove moves them to
#: :data:`METADATA_KEY` and deletes the old entries in the same undo step, so no undo record is lost.
LEGACY_METADATA_KEY = "flirt_loader.applied"
#: Bytes read first from each function start; more only when a module needs them.
INITIAL_READ = 512
#: Most bytes ever read from one function start.
MAX_FUNCTION_READ = 64 * 1024
#: Undo records kept in the view's metadata (older ones are dropped with a warning).
MAX_RECORDS = 2_000_000
#: Undo records per metadata entry; larger sets are split over several keys.
RECORDS_PER_CHUNK = 50_000
#: "Remove applied names and comments" reports its progress (and can be cancelled) every this many records.
REMOVE_PROGRESS_INTERVAL = 1000
#: Applying a plan polls for cancellation every this many names and collision notes.
APPLY_CANCEL_INTERVAL = 256
#: Warning of a run whose undo records are not stored because a newer version wrote the existing ones.
NEWER_RECORDS_WARNING = (
    "the undo records in this view were written by a newer FLIRT Loader; the names of this run are not recorded "
    "for \"Remove applied names and comments\" (Edit > Undo still works)"
)
#: Code/data references followed per referencing instruction.
MAX_REFERENCE_TARGETS = 16
#: Starts of following functions passed to the matcher per function.
MAX_OTHER_STARTS = 64
#: Tag types for applied names and for collisions that need a review.
TAG_MATCH = "FLIRT"
TAG_COLLISION = "FLIRT collision"
_TAG_ICONS = {TAG_MATCH: "\U0001F4DA", TAG_COLLISION: "❓"}

# Functions that are only stubs for code outside the view.
_SKIPPED_SYMBOL_TYPES = frozenset({
    SymbolType.ImportAddressSymbol,
    SymbolType.ImportedFunctionSymbol,
    SymbolType.ImportedDataSymbol,
    SymbolType.ExternalSymbol,
})
# Auto-defined symbols of these types may carry names the analysis made up.
_GENERATED_SYMBOL_TYPES = frozenset({SymbolType.DataSymbol, SymbolType.LocalLabelSymbol})
# Architectures whose relative calls/jumps store a 32-bit displacement counted from the end of the field.
_REL32_ARCHITECTURES = frozenset({"x86", "x86_64"})
# Analysis states in which functions are still being created.
_BUSY_STATES = ("DiscoveryState", "DisassembleState", "AnalyzeState", "ExtendedAnalyzeState")
#: Seconds between two checks of the analysis state (and of cancellation) while waiting for the analysis.
ANALYSIS_POLL_SECONDS = 0.25
#: Seconds between two checks of cancellation while another FLIRT task of the view updates its undo records.
RECORDS_LOCK_POLL_SECONDS = 0.25
# One lock per view (by session id) around every read-modify-write of the undo records: two tasks on one view
# (Apply and Remove, or two Applies) would otherwise each write back their own copy and lose the other's.
_RECORD_LOCKS: Dict[Any, threading.Lock] = {}
_RECORD_LOCKS_GUARD = threading.Lock()


def log(level: str, message: str) -> None:
    writer = {
        "debug": binaryninja.log_debug,
        "info": binaryninja.log_info,
        "warn": binaryninja.log_warn,
        "error": binaryninja.log_error,
    }.get(level, binaryninja.log_info)
    writer(message, logger=LOGGER)


def view_arch_name(bv: Any) -> Optional[str]:
    try:
        arch = bv.arch
        return None if arch is None else str(arch.name)
    except Exception:
        return None


def _attempt(read: Callable[[], Any]) -> Any:
    try:
        return read()
    except Exception:
        return None


def view_facts(bv: Any) -> ViewFacts:
    """Architecture, address size, view type and platform of ``bv`` (``None`` where unreadable)."""
    address_size = _attempt(lambda: int(bv.address_size))
    if not address_size:
        address_size = _attempt(lambda: int(bv.arch.address_size))
    view_type = _attempt(lambda: str(bv.view_type))
    platform = _attempt(lambda: None if bv.platform is None else str(bv.platform.name))
    return ViewFacts(view_arch_name(bv), address_size or None, view_type, platform)


def is_eligible(func: Any) -> bool:
    """True for functions with code in the view (not import or external stubs)."""
    try:
        symbol = func.symbol
        return symbol is None or symbol.type not in _SKIPPED_SYMBOL_TYPES
    except Exception:
        return False


def function_state(func: Any) -> FunctionState:
    name = str(func.name)
    return FunctionState(int(func.start), name, is_default_name(name))


def collect_states(bv: Any, functions: Optional[Iterable[Any]] = None) -> Dict[int, FunctionState]:
    """Current names of every eligible function (of ``functions``, default: the view's), by start address."""
    states: Dict[int, FunctionState] = {}
    for func in list(bv.functions if functions is None else functions):
        try:
            if is_eligible(func):
                state = function_state(func)
                states[state.address] = state
        except Exception as exc:
            log("debug", f"ignoring a function whose state cannot be read: {exc}")
    return states


def state_at(bv: Any, address: int) -> Optional[FunctionState]:
    """State of an address where a function may be created, or ``None`` when that is not possible.

    The address must hold executable code of the view and must not be an
    import; an existing symbol there provides the current name.  It must not
    fall inside an instruction of an existing function: a function started
    there would decode from the middle of that instruction.  An address on an
    instruction boundary, or one whose containing instruction a function does
    not know, is allowed.  Any error while asking the view gives ``None``.
    """
    try:
        func = bv.get_function_at(address)
        if func is not None:
            return function_state(func) if is_eligible(func) else None
        if not bv.is_valid_offset(address) or not bv.is_offset_executable(address):
            return None
        for other in list(bv.get_functions_containing(address) or ()):
            site = other.get_instruction_containing_address(address)
            if site is not None and site != address:
                return None  # mid-instruction of an existing function
        symbol = bv.get_symbol_at(address)
    except Exception:
        return None
    if symbol is None:
        return FunctionState(address, f"sub_{address:x}", True)
    if symbol.type in _SKIPPED_SYMBOL_TYPES:
        return None
    name = str(symbol.name)
    return FunctionState(address, name, is_default_name(name))


def entry_functions(bv: Any) -> List[Any]:
    """The program's entry functions (entry point, TLS callbacks, init arrays); empty when unknown."""
    found: List[Any] = []
    try:
        found = [func for func in bv.entry_functions if func is not None]
    except Exception:
        found = []
    if not found:
        func = _attempt(lambda: bv.entry_function)
        if func is not None:
            found = [func]
    return found


def wait_for_analysis(
    bv: Any, on_wait: Optional[Callable[[], None]] = None, should_cancel: Optional[Callable[[], bool]] = None
) -> Optional[str]:
    """Wait while the analysis is still creating functions; returns a note for the report, if any.

    ``on_wait`` is called just before waiting (for a progress message).  With
    ``should_cancel``, the analysis state is polled instead of blocking in
    ``update_analysis_and_wait``, and the wait ends as soon as
    ``should_cancel()`` returns true (the caller checks it again).
    """
    progress = _attempt(lambda: bv.analysis_progress)
    state = getattr(progress, "state", None)
    if state is None:
        return None
    names = binaryninja.AnalysisState
    if state == names.IdleState:
        return None
    if state not in tuple(getattr(names, name) for name in _BUSY_STATES):
        return (
            f"Binary Ninja's analysis is not running ({progress}); functions it has not created yet were not "
            "matched."
        )
    if on_wait is not None:
        on_wait()
    busy = tuple(getattr(names, name) for name in _BUSY_STATES)
    try:
        if should_cancel is None:
            bv.update_analysis_and_wait()
        else:
            bv.update_analysis()
            while getattr(_attempt(lambda: bv.analysis_progress), "state", None) in busy:
                if should_cancel():
                    return "Stopped waiting for Binary Ninja's analysis because the task was cancelled."
                time.sleep(ANALYSIS_POLL_SECONDS)
    except Exception as exc:
        return f"Binary Ninja's analysis was still running ({exc}); some functions may not have been matched."
    return "Waited for Binary Ninja's analysis to finish before matching."


def function_extent(func: Any, starts: Sequence[int]) -> Optional[FunctionExtent]:
    """Size of ``func`` and the offsets of the functions starting after it (``starts`` sorted)."""
    try:
        start = int(func.start)
    except Exception:
        return None
    size: Optional[int] = None
    try:
        ranges = list(func.address_ranges)
        if ranges and all(int(item.start) >= start for item in ranges):
            size = max(int(item.end) for item in ranges) - start
    except Exception:
        size = None
    index = bisect.bisect_right(starts, start)
    others = tuple(
        address - start for address in starts[index:index + MAX_OTHER_STARTS] if address - start < MAX_FUNCTION_READ
    )
    if not size and not others:
        return None
    return FunctionExtent(size if size and size > 0 else None, others)


def read_function_bytes(bv: Any, start: int, length: int) -> bytes:
    """Up to ``length`` bytes (capped at MAX_FUNCTION_READ) from ``start``; fewer at the end of the data."""
    length = max(0, min(int(length), MAX_FUNCTION_READ))
    if not length:
        return b""
    data = bv.read(start, length)
    return bytes(data) if data else b""


def _names_at(bv: Any, address: int, overlay: Optional[Mapping[int, str]] = None) -> Tuple[List[str], bool]:
    """Non-default names of ``address`` and whether they are authoritative.

    Names of code, imports and anything a user defined are authoritative.
    Data names Binary Ninja generated itself may not be the library's names,
    so they can confirm a referenced name but not contradict it.  A name this
    run plans to give the address (``overlay``) is added as a confirming,
    non-authoritative name.
    """
    names: List[str] = []
    authoritative = True
    symbol = bv.get_symbol_at(address)
    if symbol is not None:
        candidates: Iterable[Any] = (symbol.raw_name, symbol.short_name, symbol.full_name)
        authoritative = not symbol.auto or symbol.type not in _GENERATED_SYMBOL_TYPES
    else:
        func = bv.get_function_at(address)
        candidates = (func.name,) if func is not None else ()
    for name in candidates:
        if isinstance(name, str) and name and not is_default_name(name) and name not in names:
            names.append(name)
    planned = overlay.get(address) if overlay else None
    if planned and planned not in names:
        if not names:
            authoritative = False
        names.append(planned)
    return names, authoritative


def _instruction_at(bv: Any, func: Any, address: int) -> Tuple[int, Any]:
    """Start of the instruction covering ``address`` and its function; ``(address, func)`` if none is known."""
    site = func.get_instruction_containing_address(address)
    if site is not None:
        return site, func
    for other in list(bv.get_functions_containing(address) or ()):
        if other is func:
            continue
        site = other.get_instruction_containing_address(address)
        if site is not None:
            return site, other
    return address, func


def _decoded_targets(bv: Any, address: int) -> List[Tuple[int, bool]]:
    """Addresses the field at ``address`` may hold: an absolute pointer and (x86) a rel32 displacement.

    A pointer is trusted when a relocation covers the field; decoded values
    are otherwise only used to confirm a name.
    """
    targets: List[Tuple[int, bool]] = []
    size = _attempt(lambda: int(bv.address_size)) or 4
    big = _attempt(lambda: int(bv.endianness)) == 1
    data = bytes(bv.read(address, size) or b"")
    if len(data) == size:
        relocated = False
        ranges = _attempt(lambda: list(bv.relocation_ranges_at(address))) or []
        for item in ranges:
            if int(item[0]) <= address < int(item[1]):
                relocated = True
        targets.append((int.from_bytes(data, "big" if big else "little"), relocated))
    if view_arch_name(bv) in _REL32_ARCHITECTURES:
        field_bytes = data[:4] if len(data) >= 4 else bytes(bv.read(address, 4) or b"")
        if len(field_bytes) == 4:
            targets.append((address + 4 + int.from_bytes(field_bytes, "little", signed=True), False))
    return [(target, trusted) for target, trusted in targets if 0 <= target < 1 << 64 and target != address]


def make_ref_resolver(
    bv: Any, func: Any, overlay: Optional[Mapping[int, str]] = None, looked_up: Optional[Set[int]] = None
) -> Callable[[int], RefTarget]:
    """``resolver(offset)``: names of what the code at ``func.start + offset`` refers to.

    The instruction covering that address (in ``func`` or in another function
    containing it) is asked for its code and data references.  When those
    give no name, the stored field itself is decoded (absolute pointer, x86
    rel32).  Unknown targets and API failures yield no names ("cannot verify").
    Every address whose names were consulted is added to ``looked_up``.
    """
    start = int(func.start)
    cache: Dict[int, RefTarget] = {}

    def collect(targets: Iterable[Tuple[int, bool]]) -> Tuple[List[str], bool]:
        names: List[str] = []
        authoritative = False
        seen: Set[int] = set()
        for target, trusted_site in targets:
            if target in seen:
                continue
            seen.add(target)
            if len(seen) > MAX_REFERENCE_TARGETS:
                break
            if looked_up is not None:
                looked_up.add(target)
            found, trusted = _names_at(bv, target, overlay)
            if found and trusted and trusted_site:
                authoritative = True
            for name in found:
                if name not in names:
                    names.append(name)
        return names, authoritative

    def resolve(offset: int) -> RefTarget:
        address = start + offset
        if address in cache:
            return cache[address]
        try:
            site, owner = _instruction_at(bv, func, address)
            targets = list(bv.get_code_refs_from(site, owner))
            targets.extend(bv.get_data_refs_from(site))
            names, authoritative = collect((target, True) for target in targets)
            if not names:
                names, authoritative = collect(_decoded_targets(bv, address))
        except Exception:
            names, authoritative = [], False
        result = RefTarget(tuple(names), authoritative)
        cache[address] = result
        return result

    return resolve


@dataclass
class ScanResult:
    states: Dict[int, FunctionState] = field(default_factory=dict)
    matches: Dict[int, List[MatchResult]] = field(default_factory=dict)
    scanned: int = 0
    failed: int = 0
    #: start addresses of the functions counted in ``failed`` (``("unknown", index)`` when unreadable)
    failed_at: Set[Any] = field(default_factory=set)
    cancelled: bool = False
    #: functions whose result depended on referenced names (re-checked once names are planned)
    ref_sensitive: Set[int] = field(default_factory=set)
    #: addresses whose names the reference checks consulted
    ref_targets: Set[int] = field(default_factory=set)


def _function_starts(bv: Any) -> List[int]:
    starts: List[int] = []
    for func in list(bv.functions):
        try:
            starts.append(int(func.start))
        except Exception:
            continue
    return sorted(set(starts))


def scan_functions(
    bv: Any,
    signatures: SignatureSet,
    functions: Sequence[Any],
    *,
    verify_references: bool = True,
    progress: Optional[Callable[[int, int], None]] = None,
    should_cancel: Optional[Callable[[], bool]] = None,
    overlay: Optional[Mapping[int, str]] = None,
    starts: Optional[Sequence[int]] = None,
) -> ScanResult:
    """Match every eligible function in ``functions`` against ``signatures``.

    Each function is first read with :data:`INITIAL_READ` bytes; only when a
    module could not be checked because those bytes ended early is the
    function read again with the length every module needs.  ``overlay``
    holds names this run plans to give (they confirm references);
    ``starts`` the sorted start addresses of every function of the view
    (computed when omitted), used to tell colliding modules apart by length.
    """
    result = ScanResult()
    matcher = signatures.matcher
    full = min(max(1, signatures.needed_length), MAX_FUNCTION_READ)
    initial = min(full, INITIAL_READ)
    total = len(functions)
    if starts is None:
        starts = _function_starts(bv)
    for index, func in enumerate(functions):
        if should_cancel is not None and should_cancel():
            result.cancelled = True
            break
        if progress is not None and index % 128 == 0:
            progress(index, total)
        try:
            if not is_eligible(func):
                continue
            state = function_state(func)
            result.states[state.address] = state
            data = read_function_bytes(bv, state.address, initial)
            used = [False]
            resolver: Optional[Callable[[int], RefTarget]] = None
            if verify_references:
                resolve = make_ref_resolver(bv, func, overlay, result.ref_targets)

                def resolver(offset: int, resolve: Callable[[int], RefTarget] = resolve) -> RefTarget:
                    used[0] = True
                    return resolve(offset)

            extent = function_extent(func, starts)
            found, truncated = matcher.match_detailed(
                data, ref_resolver=resolver, extent=extent, should_cancel=should_cancel
            )
            if truncated and len(data) == initial < full:
                data = read_function_bytes(bv, state.address, full)
                found = matcher.match_detailed(
                    data, ref_resolver=resolver, extent=extent, should_cancel=should_cancel
                ).results
        except Cancelled:
            result.cancelled = True
            break
        except Exception as exc:
            result.failed += 1
            start = _attempt(lambda: int(func.start))
            result.failed_at.add(("unknown", index) if start is None else start)
            log("debug", f"could not match a function: {exc}")
            continue
        result.scanned += 1
        if used[0]:
            result.ref_sensitive.add(state.address)
        if found:
            result.matches[state.address] = found
    if progress is not None and not result.cancelled:
        progress(total, total)
    return result


# ---------------------------------------------------------------------------
# applying names
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Demangled:
    short_name: str
    full_name: str
    type: Any = None  # Binary Ninja Type, when the mangling encodes one


def demangle_name(bv: Any, name: str) -> Optional[Demangled]:
    """The demangled form of an MSVC (``?...``) or Itanium (``_Z...``) name; ``None`` for other names."""
    if name.startswith("?"):
        demangler = getattr(binaryninja, "demangle_ms", None)
        mangled = name
    elif name.startswith("_Z") or name.startswith("__Z"):
        demangler = getattr(binaryninja, "demangle_gnu3", None)
        mangled = name[1:] if name.startswith("__Z") else name
    else:
        return None
    arch = _attempt(lambda: bv.arch)
    if demangler is None or arch is None:
        return None
    try:
        result = demangler(arch, mangled, False)
        if isinstance(result, tuple):
            demangled_type, parts = result
        else:
            demangled_type, parts = result.type, result.name
        parts = getattr(parts, "name", parts)
        if isinstance(parts, str):
            parts = [parts]
        short_name = "::".join(str(part) for part in parts if part)
    except Exception:
        return None
    if not short_name or short_name in (name, mangled):
        return None
    full_name = short_name
    if demangled_type is not None:
        after = _attempt(lambda: demangled_type.get_string_after_name())
        if isinstance(after, str):
            full_name = short_name + after
    return Demangled(short_name, full_name, demangled_type)


def _symbol(bv: Any, address: int, name: str, demangle: bool) -> Tuple[Any, Optional[Demangled]]:
    demangled = demangle_name(bv, name) if demangle else None
    if demangled is None:
        return Symbol(SymbolType.LibraryFunctionSymbol, address, name), None
    return Symbol(SymbolType.LibraryFunctionSymbol, address, demangled.short_name, demangled.full_name, name), demangled


def _is_function_type(value: Any) -> bool:
    type_class = getattr(binaryninja, "TypeClass", None)
    return type_class is not None and getattr(value, "type_class", None) == type_class.FunctionTypeClass


def _tag_type(bv: Any, name: str) -> Any:
    existing = _attempt(lambda: bv.get_tag_type(name))
    if existing is None:
        existing = bv.create_tag_type(name, _TAG_ICONS[name])
    return existing


def _our_tags(func: Any) -> List[Any]:
    tags: List[Any] = []
    for name in (TAG_MATCH, TAG_COLLISION):
        tags.extend(_attempt(lambda: list(func.get_function_tags(tag_type=name))) or [])
    return tags


def _tag_name(tag: Any) -> str:
    tag_type = getattr(tag, "type", None)
    return str(getattr(tag_type, "name", tag_type))


def _set_tag(bv: Any, func: Any, name: str, data: str) -> None:
    """Replace the plugin's tags on ``func`` by one ``name`` tag."""
    _tag_type(bv, name)
    for tag in _our_tags(func):
        func.remove_user_function_tag(tag)
    func.add_tag(name, data)


@dataclass
class ApplyOutcome:
    applied: List[PlannedRename] = field(default_factory=list)
    commented: int = 0
    tagged: int = 0
    created: int = 0
    typed: int = 0
    failures: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    #: the run was cancelled part-way and every change it made was reverted
    cancelled: bool = False


class _ApplyCancelled(Exception):
    """Raised inside :func:`apply_plan`'s undo transaction so Binary Ninja reverts the whole run."""


def _empty_records() -> Dict[str, Any]:
    return {"version": 2, "renames": [], "comments": [], "tags": []}


def _record_list(stored: Any, key: str) -> List[Any]:
    """``stored[key]`` as a list when it is a list or tuple; a missing or malformed entry holds no records."""
    value = stored.get(key) if isinstance(stored, dict) else None
    return list(value) if isinstance(value, (list, tuple)) else []


def _chunk_key(index: int, base: str = METADATA_KEY) -> str:
    return f"{base}.{index}"


def _query(bv: Any, key: str) -> Any:
    try:
        return bv.query_metadata(key)
    except Exception:  # KeyError when absent; anything else means unreadable
        return None


def _max_chunks() -> int:
    """Most chunk entries :func:`_store_records` ever writes (read at call time: the limits can change)."""
    return -(-MAX_RECORDS // max(1, RECORDS_PER_CHUNK))


def _chunk_count(head: Any) -> int:
    """Chunk entries a version 2 head announces, clamped to what this version writes (0: not chunked).

    A stored count is never trusted as a loop bound: a crafted view could
    announce billions of chunks.  Clamping (instead of rejecting) still lets
    the real chunk keys be read and cleaned up.
    """
    if isinstance(head, dict) and head.get("version") == 2:
        count = head.get("chunks")
        if isinstance(count, int) and not isinstance(count, bool) and count > 0:
            return min(count, _max_chunks())
    return 0


def _is_newer(head: Any) -> bool:
    """True for undo records written in a newer format than this version knows (they are left alone)."""
    version = head.get("version") if isinstance(head, dict) else None
    return isinstance(version, int) and not isinstance(version, bool) and version > 2


def _heads(bv: Any) -> List[Tuple[str, Dict[str, Any]]]:
    """``(key, summary)`` of the stored undo records: :data:`METADATA_KEY` first, then the 1.0.0 key."""
    heads: List[Tuple[str, Dict[str, Any]]] = []
    for key in (METADATA_KEY, LEGACY_METADATA_KEY):
        head = _query(bv, key)
        if isinstance(head, dict):
            heads.append((key, head))
    return heads


def _records_are_newer(bv: Any) -> bool:
    """True when a newer version wrote the view's undo records (this version then leaves them alone)."""
    return any(_is_newer(head) for _, head in _heads(bv))


def _address(value: Any) -> bool:
    """True for a plain integer that can be an address (not a bool, not negative, below 2**64)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1 << 64


def _parts(bv: Any, base: str, head: Dict[str, Any]) -> List[Any]:
    """The entries that hold the records of one summary: its chunks, or the summary itself (single entry)."""
    chunks = _chunk_count(head)
    return [_query(bv, _chunk_key(index, base)) for index in range(chunks)] if chunks else [head]


def load_records(bv: Any) -> Dict[str, Any]:
    """The undo records this plugin stored in ``bv`` (empty when absent or malformed).

    Records are kept under :data:`METADATA_KEY` (a small summary) and
    ``METADATA_KEY.<n>`` (chunks of records).  Records version 1.0.0 kept
    under :data:`LEGACY_METADATA_KEY` (same layout) are read as well, after
    the current ones, and so is the older single-entry layout (everything in
    the summary entry itself, written only by pre-release builds).  Records
    whose address is not a valid address are dropped.
    """
    renames: List[Any] = []
    comments: List[Any] = []
    tags: List[Any] = []
    for base, head in _heads(bv):
        for part in _parts(bv, base, head):
            renames += _record_list(part, "renames")
            comments += _record_list(part, "comments")
            tags += _record_list(part, "tags")
    return {
        "version": 2,
        "renames": [
            item for item in renames
            if isinstance(item, dict) and _address(item.get("address")) and isinstance(item.get("name"), str)
        ],
        "comments": [item for item in comments if _address(item)],
        "tags": [item for item in tags if _address(item)],
    }


def records_summary(bv: Any) -> Optional[Dict[str, Any]]:
    """``{"renames", "comments", "tags", "sources"}`` counts of the stored records; ``None`` when there are none.

    Cheap for chunked records (only the summary entries are read).  Records
    written by a newer version count as none: this version leaves them alone.
    Records of version 1.0.0 (:data:`LEGACY_METADATA_KEY`) are counted too.
    """
    heads = _heads(bv)
    if not heads or any(_is_newer(head) for _, head in heads):
        return None
    summary: Dict[str, Any] = {"renames": 0, "comments": 0, "tags": 0, "sources": {}}
    sources: Dict[str, int] = summary["sources"]
    for base, head in heads:
        if _chunk_count(head):
            for kind in ("renames", "comments", "tags"):
                count = head.get(kind)
                summary[kind] += count if isinstance(count, int) else 0
            stored = head.get("sources")
            for name, count in (stored.items() if isinstance(stored, dict) else ()):
                if isinstance(count, int) and not isinstance(count, bool):
                    sources[str(name)] = sources.get(str(name), 0) + count
            continue
        renames: List[Any] = []
        for part in _parts(bv, base, head):
            renames += _record_list(part, "renames")
            summary["comments"] += sum(1 for item in _record_list(part, "comments") if _address(item))
            summary["tags"] += sum(1 for item in _record_list(part, "tags") if _address(item))
        for record in renames:
            if isinstance(record, dict) and _address(record.get("address")) and isinstance(record.get("name"), str):
                summary["renames"] += 1
                source = str(record.get("source") or "")
                sources[source] = sources.get(source, 0) + 1
    if not (summary["renames"] or summary["comments"] or summary["tags"]):
        return None
    return summary


def _store_records(bv: Any, records: Dict[str, Any]) -> List[str]:
    """Write ``records`` (newest :data:`MAX_RECORDS` of each kind) in chunks; returns warnings."""
    warnings: List[str] = []
    dropped = max(0, len(records["renames"]) - MAX_RECORDS)
    if dropped:
        warnings.append(
            f"only the newest {MAX_RECORDS} undo records are kept: the {dropped} oldest name(s) can no longer be "
            "removed with \"Remove applied names and comments\" (Edit > Undo still works)"
        )
    renames = records["renames"][-MAX_RECORDS:]
    comments = sorted(set(records["comments"]))[-MAX_RECORDS:]
    tags = sorted(set(records.get("tags", [])))[-MAX_RECORDS:]
    previous = _chunk_count(_query(bv, METADATA_KEY))
    if not (renames or comments or tags):
        _remove_records(bv)
        return warnings
    size = max(1, RECORDS_PER_CHUNK)
    chunks = max(1, -(-max(len(renames), len(comments), len(tags)) // size))
    for index in range(chunks):
        window = slice(index * size, (index + 1) * size)
        bv.store_metadata(_chunk_key(index), {
            "renames": renames[window], "comments": comments[window], "tags": tags[window],
        })
    for index in range(chunks, previous):
        _remove_key(bv, _chunk_key(index))
    sources: Dict[str, int] = {}
    for record in renames:
        source = str(record.get("source") or "")
        sources[source] = sources.get(source, 0) + 1
    bv.store_metadata(METADATA_KEY, {
        "version": 2, "chunks": chunks, "renames": len(renames), "comments": len(comments), "tags": len(tags),
        "sources": sources,
    })
    # the caller loaded the 1.0.0 records into ``records``: they are stored above now, so the old entries go
    _remove_base(bv, LEGACY_METADATA_KEY)
    records["renames"], records["comments"], records["tags"] = renames, comments, tags
    return warnings


def _remove_key(bv: Any, key: str) -> None:
    try:
        bv.remove_metadata(key)
    except Exception as exc:  # harmless: reverting is idempotent, the next run skips what is done
        log("debug", f"could not remove the undo records ({key}): {exc}")


def _remove_base(bv: Any, base: str) -> None:
    """Delete the summary entry ``base`` and its chunks (nothing when it is absent)."""
    head = _query(bv, base)
    if head is None:
        return
    for index in range(_chunk_count(head)):
        _remove_key(bv, _chunk_key(index, base))
    _remove_key(bv, base)


def _remove_records(bv: Any) -> None:
    """Delete every undo record entry, the current ones and those of version 1.0.0."""
    for index in range(_chunk_count(_query(bv, METADATA_KEY))):
        _remove_key(bv, _chunk_key(index))
    _remove_key(bv, METADATA_KEY)
    _remove_base(bv, LEGACY_METADATA_KEY)


def _records_key(bv: Any) -> Any:
    session = _attempt(lambda: bv.file.session_id)
    if isinstance(session, int) and not isinstance(session, bool):
        return "session", session
    return "view", id(bv)


@contextlib.contextmanager
def _records_lock(bv: Any, should_cancel: Optional[Callable[[], bool]] = None) -> Iterator[None]:
    """Hold the undo-record lock of ``bv``; while waiting for it, ``should_cancel()`` is polled."""
    with _RECORD_LOCKS_GUARD:
        lock = _RECORD_LOCKS.setdefault(_records_key(bv), threading.Lock())
    while not lock.acquire(timeout=RECORDS_LOCK_POLL_SECONDS):
        if should_cancel is not None and should_cancel():
            raise _ApplyCancelled()
    try:
        yield
    finally:
        lock.release()


def _source_platform(bv: Any, rename: PlannedRename) -> Any:
    """Platform of the function whose match planned ``rename``; None (the view's platform) when unknown."""
    source_address = getattr(rename, "source_address", None)
    if source_address is None:
        return None
    func = _attempt(lambda: bv.get_function_at(source_address))
    return _attempt(lambda: func.platform) if func is not None else None


def _set_comment(func: Any, line: str) -> None:
    func.comment = merge_comment(func.comment or "", line)


def apply_plan(
    bv: Any,
    plan: Plan,
    *,
    source: str,
    add_comments: bool = True,
    add_tags: bool = True,
    demangle: bool = True,
    apply_types: bool = False,
    should_cancel: Optional[Callable[[], bool]] = None,
) -> ApplyOutcome:
    """Define the planned names (one undo step) and record how to revert them.

    Every name becomes a user ``LibraryFunctionSymbol``; mangled C++ names are
    demangled (``demangle``) and keep the mangled form as raw name.  Planned
    renames with ``create_function`` create the function first.  When the
    view holds undo records of a newer version, they are left untouched and
    this run's names are not recorded (with a warning).

    ``should_cancel`` is polled before the first name and then every
    :data:`APPLY_CANCEL_INTERVAL` names and collision notes.  When it returns
    true, the undo transaction is reverted (nothing of this run stays) and an
    outcome with ``cancelled`` set and nothing applied is returned.
    """
    try:
        with _records_lock(bv, should_cancel):
            return _apply_plan(bv, plan, source=source, add_comments=add_comments, add_tags=add_tags,
                               demangle=demangle, apply_types=apply_types, should_cancel=should_cancel)
    except _ApplyCancelled:
        return ApplyOutcome(cancelled=True)


def _apply_plan(
    bv: Any,
    plan: Plan,
    *,
    source: str,
    add_comments: bool,
    add_tags: bool,
    demangle: bool,
    apply_types: bool,
    should_cancel: Optional[Callable[[], bool]],
) -> ApplyOutcome:
    outcome = ApplyOutcome()
    newer = _records_are_newer(bv)
    records = load_records(bv)
    steps = 0

    def poll() -> None:
        # outside every per-item try/except: the exception must leave the transaction to revert it
        nonlocal steps
        if should_cancel is not None and steps % max(1, APPLY_CANCEL_INTERVAL) == 0 and should_cancel():
            raise _ApplyCancelled()
        steps += 1

    with bv.undoable_transaction():
        for rename in plan.renames:
            poll()
            try:
                created = False
                func = bv.get_function_at(rename.address)
                if func is None and rename.create_function:
                    # the matched function's platform (Thumb code in an ARM view), else the view's default
                    func = bv.create_user_function(rename.address, _source_platform(bv, rename))
                    if func is None:
                        raise RuntimeError("Binary Ninja could not create a function there")
                    created = True
                previous = bv.get_symbol_at(rename.address)
                previous_user = previous is not None and not previous.auto
                symbol, demangled = _symbol(bv, rename.address, rename.new_name, demangle)
                bv.define_user_symbol(symbol)
                record: Dict[str, Any] = {
                    "address": rename.address,
                    "name": rename.new_name,
                    "previous": rename.old_name,
                    "previous_user": bool(previous_user),
                    "previous_type": int(previous.type) if previous_user else 0,
                    "source": rename.source or source,
                }
                if created:
                    record["created_function"] = True
                    outcome.created += 1
                if (apply_types and demangled is not None and func is not None and _is_function_type(demangled.type)
                        and not func.has_user_type):
                    func.set_user_type(demangled.type)
                    record["type_applied"] = True
                    outcome.typed += 1
                records["renames"].append(record)
                outcome.applied.append(rename)
                if func is not None and add_comments:
                    _set_comment(func, rename_comment(rename, source))
                    records["comments"].append(rename.address)
                    outcome.commented += 1
                if func is not None and add_tags:
                    _set_tag(bv, func, TAG_MATCH, rename_tag(rename, source))
                    records["tags"].append(rename.address)
                    outcome.tagged += 1
            except Exception as exc:
                outcome.failures.append(f"0x{rename.address:x} ({rename.new_name}): {exc}")
        if add_comments or add_tags:
            for note in plan.collisions:
                poll()
                try:
                    func = bv.get_function_at(note.address)
                    if func is None:
                        continue
                    if add_comments:
                        _set_comment(func, collision_comment(note, source))
                        records["comments"].append(note.address)
                        outcome.commented += 1
                    if add_tags:
                        _set_tag(bv, func, TAG_COLLISION, collision_tag(note, source))
                        records["tags"].append(note.address)
                        outcome.tagged += 1
                except Exception as exc:
                    outcome.failures.append(f"0x{note.address:x} (comment): {exc}")
        if newer:
            outcome.warnings.append(NEWER_RECORDS_WARNING)
        else:
            outcome.warnings += _store_records(bv, records)
    return outcome


@dataclass
class RemoveOutcome:
    restored: int = 0
    cleaned: int = 0
    tags: int = 0
    functions: int = 0
    kept: int = 0  # names left alone because they were renamed after FLIRT Loader set them

    @property
    def pair(self) -> Tuple[int, int]:
        return self.restored, self.cleaned


def _symbol_names(symbol: Any) -> Set[str]:
    names = set()
    for attribute in ("raw_name", "name"):
        value = _attempt(lambda: getattr(symbol, attribute))
        if isinstance(value, str):
            names.add(value)
    return names


def _given_names(bv: Any, name: str) -> Set[str]:
    """Every form under which a name this plugin gave can show up as a later run's previous name."""
    names = {name}
    demangled = _attempt(lambda: demangle_name(bv, name))
    if isinstance(demangled, Demangled):
        names.update((demangled.short_name, demangled.full_name))
    return names


def _splice_superseded(bv: Any, record: Dict[str, Any], later: Optional[Dict[str, Any]]) -> bool:
    """Hand ``record``'s previous name on to ``later`` when a later run replaced ``record``'s name.

    ``later`` is the next kept record at the same address.  When its
    previous name is the name ``record`` gave, removing ``record`` alone must
    not leave ``later`` restoring that name: ``later`` takes over what
    ``record`` would have restored, and the function ``record`` created (if
    any), which removing ``later`` then removes.  Returns ``True`` when it did.
    """
    if later is None or not later.get("previous_user"):
        return False
    previous = later.get("previous")
    name = record.get("name")
    if not isinstance(previous, str) or not isinstance(name, str) or previous not in _given_names(bv, name):
        return False
    later["previous"] = record.get("previous")
    later["previous_user"] = bool(record.get("previous_user"))
    later["previous_type"] = record.get("previous_type", 0) if record.get("previous_user") else 0
    if record.get("created_function"):
        later["created_function"] = True
    return True


def remove_applied_detailed(
    bv: Any, source: Optional[str] = None, *, progress: Optional[Callable[[int, int], None]] = None
) -> RemoveOutcome:
    """Undo the names, comments, tags and functions this plugin applied (see :func:`_remove_applied`)."""
    with _records_lock(bv):
        return _remove_applied(bv, source, progress)


def _remove_applied(
    bv: Any, source: Optional[str], progress: Optional[Callable[[int, int], None]]
) -> RemoveOutcome:
    """Undo the names, comments, tags and functions this plugin applied (only those of ``source`` if given).

    A name is only reverted while the symbol still carries the name the
    plugin gave it, so later manual renames are kept.  ``progress(done,
    total)`` is called before the first record and every
    :data:`REMOVE_PROGRESS_INTERVAL` records (comments, tags and names
    together) inside the undo transaction: when it raises, the whole removal
    is reverted.  Undo records written by a newer version are left alone.
    """
    if _records_are_newer(bv):
        return RemoveOutcome()
    records = load_records(bv)
    outcome = RemoveOutcome()
    remaining: List[Dict[str, Any]] = []
    total = len(records["comments"]) + len(records["tags"]) + len(records["renames"])
    done = 0

    def advance() -> None:
        nonlocal done
        if progress is not None and done % max(1, REMOVE_PROGRESS_INTERVAL) == 0:
            progress(done, total)
        done += 1

    with bv.undoable_transaction():
        # comments and tags first: removing a function created by the plugin takes them with it
        kept_comments: List[int] = []
        for address in records["comments"]:
            advance()
            func = bv.get_function_at(address)
            if func is None:
                continue
            current_comment = func.comment or ""
            stripped = strip_comment(current_comment, source)
            if stripped != current_comment:
                func.comment = stripped
                outcome.cleaned += 1
            if any(line.startswith(COMMENT_PREFIX) for line in comment_lines(stripped)):
                kept_comments.append(address)
        kept_tags: List[int] = []
        for address in records["tags"]:
            advance()
            func = bv.get_function_at(address)
            if func is None:
                continue
            left = False
            for tag in _our_tags(func):
                data = str(getattr(tag, "data", ""))
                if source is None or names_source(data, source):
                    func.remove_user_function_tag(tag)
                    outcome.tags += 1
                else:
                    left = True
            if left:
                kept_tags.append(address)
        # the oldest kept record at each address that is newer than the record being looked at
        next_kept: Dict[Any, Dict[str, Any]] = {}
        for record in reversed(records["renames"]):
            advance()
            if source is not None and record.get("source") != source:
                remaining.append(record)
                next_kept[record.get("address")] = record
                continue
            address = record["address"]
            current = bv.get_symbol_at(address)
            if current is None or current.auto or record["name"] not in _symbol_names(current):
                if source is not None and _splice_superseded(bv, record, next_kept.get(address)):
                    continue
                if current is not None and not current.auto:
                    outcome.kept += 1
                continue
            bv.undefine_user_symbol(current)
            previous = record.get("previous")
            if record.get("previous_user") and isinstance(previous, str) and previous:
                try:
                    previous_type = SymbolType(int(record.get("previous_type", 0)))
                except (TypeError, ValueError, OverflowError):  # unknown value, not a number, or infinite
                    previous_type = SymbolType.FunctionSymbol
                bv.define_user_symbol(Symbol(previous_type, address, previous))
            if record.get("created_function"):
                func = bv.get_function_at(address)
                if func is not None:
                    bv.remove_user_function(func)
                    outcome.functions += 1
            outcome.restored += 1
        if source is None or not (remaining or kept_comments or kept_tags):
            _remove_records(bv)
        else:
            _store_records(bv, {"renames": list(reversed(remaining)), "comments": kept_comments, "tags": kept_tags})
    return outcome


def remove_applied(bv: Any, source: Optional[str] = None) -> Tuple[int, int]:
    """Undo every name and comment this plugin applied; returns (names restored, comments cleaned)."""
    return remove_applied_detailed(bv, source).pair
