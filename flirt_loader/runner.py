"""One signature run, start to finish, without any user interface.

:func:`run` loads one or more signature files, checks them against the view,
matches the functions, plans the names (resolving references to functions
the same run names, see below), and applies the plan unless it is a preview.
The commands in :mod:`plugin` and the scripting entry point
:func:`plugin.apply_signatures` both go through it.

References to functions that this run names itself cannot be checked in a
first pass (the callee is still ``sub_XXXX``).  After planning, the planned
names are offered to the reference resolver and every function whose result
depended on references is matched again; this repeats until the plan stops
changing (at most :data:`MAX_REFERENCE_PASSES` passes).
"""

from __future__ import annotations

import dataclasses
import os
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from . import bn_adapter as adapter
from .core.arch import ida_arch_for
from .core.compat import check_compatibility
from .core.errors import Cancelled, ParseError
from .core.loader import SignatureSet, load_signatures
from .core.matcher import MAX_COLLISION_NAMES, MatchResult
from .core.planner import Plan, PlannedRename, merge_file_matches, plan_renames
from .core.report import FileRow
from .fileio import read_file_capped

__all__ = [
    "Options",
    "FileResult",
    "RunResult",
    "MAX_REFERENCE_PASSES",
    "SIGNATURE_EXTENSIONS",
    "load_signature_file",
    "signature_files_in",
    "signature_subfolders",
    "empty_folder_message",
    "run",
]

#: Matching passes that use the names planned by earlier passes to verify references.
MAX_REFERENCE_PASSES = 4
#: File name extensions picked up from a folder.
SIGNATURE_EXTENSIONS = (".sig", ".pat")
#: Subfolders named in the message for a folder without signature files.
MAX_LISTED_SUBFOLDERS = 8
#: Files named in the warning about functions that could not be matched (the log names every one).
MAX_FAILED_FILES_LISTED = 20
# IDA keeps its signatures in one subfolder of ``sig`` per processor module: PLFM id -> folder name.
_IDA_SIG_FOLDERS: Mapping[int, str] = MappingProxyType({0: "pc", 12: "mips", 13: "arm", 15: "ppc"})


@dataclass(frozen=True)
class Options:
    min_confidence: float = 0.5
    rename_named: bool = False
    verify_references: bool = True
    apply_module_names: bool = True
    add_comments: bool = True
    create_functions: bool = True
    add_tags: bool = True
    demangle_names: bool = True
    apply_prototypes: bool = False


@dataclass
class FileResult:
    path: str
    source: str
    signatures: Optional[SignatureSet] = None
    error: Optional[str] = None
    skipped: Optional[str] = None  # why the file was not used
    mismatches: Tuple[str, ...] = ()
    warnings: List[str] = field(default_factory=list)
    scanned: int = 0
    matched: int = 0
    failed: int = 0  # functions that could not be matched (an error while reading or matching them)

    @property
    def used(self) -> bool:
        return self.signatures is not None and self.error is None and self.skipped is None


@dataclass
class RunResult:
    plan: Plan = field(default_factory=Plan)
    applied: List[PlannedRename] = field(default_factory=list)
    scanned: int = 0
    failed: int = 0  # functions that could not be matched, summed over the files
    cancelled: bool = False
    declined: bool = False  # the user chose not to apply mismatching signatures
    preview: bool = False
    single_function: bool = False  # only the one selected function was matched and could be changed
    failures: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    problems: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    files: List[FileResult] = field(default_factory=list)
    passes: int = 0
    unscanned_reason: Optional[str] = None

    @property
    def title(self) -> str:
        used = [item.source for item in self.files]
        if len(used) == 1:
            return used[0]
        return f"{len(used)} signature files"

    def file_rows(self) -> List[FileRow]:
        rows: List[FileRow] = []
        for item in self.files:
            applied = sum(1 for rename in self.applied if (rename.source or item.source) == item.source)
            if item.error:
                status = f"error: {item.error}"
            elif item.skipped:
                status = f"skipped: {item.skipped}"
            else:
                status = "used"
            signatures = item.signatures
            rows.append(FileRow(
                item.source,
                signatures.arch if signatures is not None else "",
                signatures.module_count if signatures is not None else 0,
                item.matched,
                applied if item.used else 0,
                status,
            ))
        return rows


def load_signature_file(path: str, *, should_cancel: Optional[Callable[[], bool]] = None) -> SignatureSet:
    """Read (size-capped) and parse a ``.sig`` or ``.pat`` file.

    ``should_cancel()`` is polled while parsing; when it returns true,
    :class:`~.core.errors.Cancelled` is raised.
    """
    return load_signatures(read_file_capped(path), source=os.path.basename(path), should_cancel=should_cancel)


def _by_name(name: str) -> Tuple[str, str]:
    """Sort key: case-insensitive name, then the exact name, so the order never depends on ``os.listdir``."""
    return name.lower(), name


def signature_files_in(directory: str) -> List[str]:
    """``.sig`` and ``.pat`` files directly inside ``directory``, sorted by name."""
    found = []
    for name in sorted(os.listdir(directory), key=_by_name):
        path = os.path.join(directory, name)
        if name.lower().endswith(SIGNATURE_EXTENSIONS) and os.path.isfile(path):
            found.append(path)
    return found


def signature_subfolders(directory: str) -> List[Tuple[str, int]]:
    """Folders directly inside ``directory`` that directly contain signature files, with their file counts.

    Sorted by name; subfolders that cannot be read are left out.  Raises
    ``OSError`` only when ``directory`` itself cannot be read.
    """
    found: List[Tuple[str, int]] = []
    for name in sorted(os.listdir(directory), key=_by_name):
        path = os.path.join(directory, name)
        if not os.path.isdir(path):
            continue
        try:
            count = len(signature_files_in(path))
        except OSError:
            continue
        if count:
            found.append((path, count))
    return found


def empty_folder_message(directory: str, arch: Optional[str] = None) -> str:
    """What to tell a user whose folder has no signature files directly inside it.

    The folder command does not search subfolders.  When subfolders hold
    signature files (as IDA's ``sig`` folder, with one subfolder per
    processor such as ``pc`` or ``arm``), they are named, and the one for the
    view's Binary Ninja architecture ``arch`` is suggested when it is known.
    """
    text = f"{directory} contains no .sig or .pat files. Subfolders are not searched"
    try:
        subfolders = signature_subfolders(directory)
    except OSError:
        subfolders = []
    if not subfolders:
        return text + "."
    listed = ", ".join(f"{os.path.basename(path)} ({count} file{'' if count == 1 else 's'})"
                       for path, count in subfolders[:MAX_LISTED_SUBFOLDERS])
    if len(subfolders) > MAX_LISTED_SUBFOLDERS:
        listed += f" and {len(subfolders) - MAX_LISTED_SUBFOLDERS} more"
    plfm = ida_arch_for(arch)
    wanted = _IDA_SIG_FOLDERS.get(plfm) if plfm is not None else None
    preferred = next((path for path, _ in subfolders if os.path.basename(path).lower() == wanted), None)
    if preferred is not None:
        advice = f"choose the folder for this binary's processor: {preferred}"
    else:
        advice = f"choose one of them, for example {subfolders[0][0]}"
    return f"{text}, but these subfolders contain signature files: {listed}. To use them, {advice}."


Progress = Callable[[str], None]


def run(
    bv: Any,
    paths: Sequence[str],
    options: Options,
    *,
    functions: Optional[Sequence[Any]] = None,
    single_function: bool = False,
    preview: bool = False,
    progress: Optional[Progress] = None,
    scan_progress: Optional[Callable[[str, int, int], None]] = None,
    should_cancel: Optional[Callable[[], bool]] = None,
    confirm_mismatch: Optional[Callable[[str, Sequence[str]], bool]] = None,
    skip_mismatched: bool = False,
    wait_for_analysis: bool = True,
) -> RunResult:
    """Match ``functions`` (default: every function of ``bv``) against the files in ``paths``.

    With one file, a file that cannot be read raises ``OSError`` or
    :class:`ParseError`; with several, the error is recorded and the other
    files are used.  A file whose processor or bitness clearly differs from
    the view is skipped when ``skip_mismatched`` is set; otherwise
    ``confirm_mismatch(source, mismatches)`` decides (no callback: it is used,
    with a warning).  ``single_function`` limits all changes to the one
    function in ``functions``.  Nothing is changed when ``preview`` is set or
    the run is cancelled.

    ``progress(message)`` is called at every step (it may raise to abort the
    run before anything is applied); ``scan_progress(file, done, total)``
    while functions are matched, and ``should_cancel()`` is polled.
    """
    report = progress or (lambda message: None)
    cancelled = should_cancel or (lambda: False)
    result = RunResult(preview=preview, single_function=single_function)
    facts = adapter.view_facts(bv)
    loaded: List[FileResult] = []
    for path in paths:
        if cancelled():
            result.cancelled = True
            return result
        item = FileResult(path, _unique_source(path, {other.source for other in result.files}))
        result.files.append(item)
        report(f"reading {item.source}")
        try:
            item.signatures = load_signature_file(path, should_cancel=cancelled)
        except Cancelled:
            result.cancelled = True
            return result
        except (OSError, ParseError) as exc:
            if len(paths) == 1:
                raise
            item.error = str(exc)
            result.warnings.append(f"{item.source}: {exc}")
            continue
        signatures = item.signatures
        compatibility = check_compatibility(signatures, facts)
        item.mismatches = compatibility.mismatches
        item.warnings = list(signatures.warnings) + list(compatibility.warnings)
        for warning in item.warnings:
            adapter.log("warn", f"{item.source}: {warning}")
        if compatibility.mismatch:
            for mismatch in compatibility.mismatches:
                adapter.log("warn", f"{item.source}: {mismatch}")
            if skip_mismatched:
                item.skipped = "; ".join(compatibility.mismatches)
                continue
            if confirm_mismatch is not None and not confirm_mismatch(item.source, compatibility.mismatches):
                item.skipped = "not applied: " + "; ".join(compatibility.mismatches)
                result.declined = True
                continue
            result.problems += [f"{item.source}: {text}" if len(paths) > 1 else text
                                for text in compatibility.mismatches]
        result.warnings += [f"{item.source}: {text}" if len(paths) > 1 else text for text in item.warnings]
        loaded.append(item)
    if not loaded:
        if not result.declined and len(paths) != 1:
            result.unscanned_reason = "No usable signature file was found in the folder."
        elif result.declined:
            result.unscanned_reason = "The signatures were not applied because they do not fit this binary."
        return result

    if wait_for_analysis and not single_function:
        note = adapter.wait_for_analysis(bv, lambda: report("waiting for the analysis to finish"), cancelled)
        if note:
            result.notes.append(note)
        if cancelled():
            result.cancelled = True
            return result
    requested = list(bv.functions if functions is None else functions)
    if single_function:
        states = adapter.collect_states(bv, requested)
    else:
        states = adapter.collect_states(bv)
    starts = sorted(_starts_of(bv) | set(states))
    targets_for: Dict[str, List[Any]] = {}
    entries: Optional[List[Any]] = None
    for item in loaded:
        signatures = item.signatures
        assert signatures is not None
        if signatures.startup:
            if entries is None:
                entries = adapter.entry_functions(bv)
            entry_starts = {_start_of(func) for func in entries}
            chosen = [func for func in requested if _start_of(func) in entry_starts]
            targets_for[item.source] = chosen
            result.notes.append(
                f"{item.source} is a startup signature file: only the program's entry functions were matched "
                f"({len(chosen)} function(s))."
            )
        else:
            targets_for[item.source] = requested

    scans: Dict[str, adapter.ScanResult] = {}
    failed_at: Dict[str, Set[Any]] = {}
    for item in loaded:
        signatures = item.signatures
        assert signatures is not None
        scan = adapter.scan_functions(
            bv,
            signatures,
            targets_for[item.source],
            verify_references=options.verify_references,
            progress=(None if scan_progress is None
                      else lambda done, total, name=item.source: scan_progress(name, done, total)),
            should_cancel=cancelled,
            starts=starts,
        )
        if scan.cancelled:
            adapter.log("info", f"cancelled after {scan.scanned} function(s); no names applied")
            result.cancelled = True
            result.scanned = scan.scanned
            return result
        scans[item.source] = scan
        failed_at[item.source] = set(scan.failed_at)
        item.scanned = scan.scanned
    result.scanned = max(scan.scanned for scan in scans.values())
    if result.scanned == 0:
        result.unscanned_reason = _unscanned_reason(requested, single_function, loaded, len(_distinct(failed_at)))

    def make_plan() -> Plan:
        merged = merge_file_matches([(item.source, scans[item.source].matches) for item in loaded])
        if len(loaded) == 1:  # one file: keep the results untagged so names carry the run's source
            merged = {address: [_untag(found) for found in results] for address, results in merged.items()}
        allow_module_names = options.apply_module_names and not single_function
        return plan_renames(
            states,
            merged,
            min_confidence=options.min_confidence,
            rename_named=options.rename_named,
            apply_module_names=allow_module_names,
            create_functions=options.create_functions and allow_module_names,
            state_at=lambda address: adapter.state_at(bv, address),
            should_cancel=cancelled,
        )

    def planning_cancelled(plan: Plan) -> bool:
        if plan.cancelled:
            adapter.log("info", "cancelled while planning the names; no names applied")
            result.cancelled = True
        return plan.cancelled

    plan = make_plan()
    if planning_cancelled(plan):
        return result
    result.passes = 1
    if options.verify_references:
        overlay: Dict[int, str] = {}
        while result.passes < MAX_REFERENCE_PASSES:
            planned = {rename.address: rename.new_name for rename in plan.renames}
            changed = {address for address in set(planned) | set(overlay)
                       if planned.get(address) != overlay.get(address)}
            consulted: Set[int] = set().union(*(scan.ref_targets for scan in scans.values()))
            if not changed & consulted:
                break  # no reference check looked at a name that changed: matching again changes nothing
            overlay = planned
            report(f"checking references against the planned names (pass {result.passes + 1})")
            for item in loaded:
                signatures = item.signatures
                assert signatures is not None
                scan = scans[item.source]
                again = [func for func in targets_for[item.source] if _start_of(func) in scan.ref_sensitive]
                if not again:
                    continue
                rescan = adapter.scan_functions(
                    bv, signatures, again, verify_references=True, should_cancel=cancelled, overlay=overlay,
                    starts=starts,
                )
                if rescan.cancelled:
                    result.cancelled = True
                    return result
                scan.ref_targets |= rescan.ref_targets
                # a function scanned in the first pass that fails now leaves the scanned count: failed
                # functions are counted only as failed
                item.scanned -= len(rescan.failed_at - failed_at[item.source])
                failed_at[item.source] |= rescan.failed_at
                for func in again:
                    address = _start_of(func)
                    if address in rescan.matches:
                        scan.matches[address] = rescan.matches[address]
                    else:
                        scan.matches.pop(address, None)
            plan = make_plan()
            if planning_cancelled(plan):
                return result
            result.passes += 1
        if result.passes > 1:
            result.notes.append(
                f"References to functions named by this run were checked in {result.passes} matching passes."
            )
    for item in loaded:
        item.matched = len(scans[item.source].matches)
    _report_failed(result, loaded, failed_at)
    result.plan = plan
    _log_plan_limits(plan)
    if preview:
        result.applied = list(plan.renames)
        return result
    if cancelled():
        result.cancelled = True
        return result
    report("applying names")
    source = loaded[0].source if len(loaded) == 1 else ", ".join(item.source for item in loaded)
    outcome = adapter.apply_plan(
        bv,
        plan,
        source=source,
        add_comments=options.add_comments,
        add_tags=options.add_tags,
        demangle=options.demangle_names,
        apply_types=options.apply_prototypes,
        should_cancel=cancelled,
    )
    if outcome.cancelled:  # Binary Ninja reverted the whole run (one undo transaction)
        adapter.log("info", "cancelled while applying the names; every change of this run was reverted")
        result.cancelled = True
        return result
    result.applied = outcome.applied
    result.failures = outcome.failures
    result.warnings += outcome.warnings + [f"could not apply {failure}" for failure in outcome.failures[:20]]
    if len(outcome.failures) > 20:
        result.warnings.append(f"... and {len(outcome.failures) - 20} more failure(s); see the log")
    for failure in outcome.failures[:20]:
        adapter.log("warn", f"could not apply {failure}")
    if outcome.typed:
        result.notes.append(f"Applied {outcome.typed} prototype(s) from demangled names.")
    return result


def _unique_source(path: str, taken: Set[str]) -> str:
    """The label of ``path`` in this run: its file name, unless an earlier file of the run already uses it.

    Two files of the same name (from different folders) are told apart by
    their path, then by their absolute path; when even that is taken (the
    same file given twice), a counter is appended.
    """
    for candidate in (os.path.basename(path), path, os.path.abspath(path)):
        if candidate and candidate not in taken:
            return candidate
    base = os.path.abspath(path)
    number = 2
    while f"{base} ({number})" in taken:
        number += 1
    return f"{base} ({number})"


def _distinct(failed_at: Mapping[str, Set[Any]]) -> Set[Any]:
    """The functions that failed for at least one file (one function failing for several files counts once)."""
    return set().union(*failed_at.values())


def _report_failed(result: RunResult, loaded: Sequence[FileResult], failed_at: Mapping[str, Set[Any]]) -> None:
    """Count, log at warn level and report the functions whose matching raised (they are in no other count).

    ``result.failed`` counts distinct functions, in the same units as
    ``result.scanned``; each file's own count stays in ``item.failed``.
    """
    for item in loaded:
        item.failed = len(failed_at.get(item.source, ()))
    if loaded:  # rescan failures may have lowered the files' scanned counts
        result.scanned = max(item.scanned for item in loaded)
    result.failed = len(_distinct(failed_at))
    if not result.failed:
        return
    if result.scanned == 0 and result.unscanned_reason is None:
        result.unscanned_reason = _unscanned_reason((), False, loaded, result.failed)
    several = len(loaded) > 1
    for item in loaded:
        if item.failed:
            prefix = f"{item.source}: " if several else ""
            adapter.log("warn", f"{prefix}{item.failed} function(s) could not be matched (an error while reading or "
                                "matching them); they are not in the counts")
    detail = ""
    if several:
        failing = [item for item in loaded if item.failed]
        parts = [f"{item.source}: {item.failed}" for item in failing[:MAX_FAILED_FILES_LISTED]]
        if len(failing) > MAX_FAILED_FILES_LISTED:
            parts.append(f"... and {len(failing) - MAX_FAILED_FILES_LISTED} more")
        detail = f"in {len(failing)} file(s): " + ", ".join(parts)
    result.warnings.append(
        f"{result.failed} function(s) could not be matched because reading or matching them failed"
        + (f" ({detail})" if detail else "") + "; see the log"
    )


def _log_plan_limits(plan: Plan) -> None:
    """Log at warn level what the plan leaves out (the report shows the same under "Limits")."""
    truncated = [item for item in list(plan.collisions) + list(plan.near_misses) if item.truncated]
    if truncated:
        count = max(item.total for item in truncated)
        bound = "at least " if any(item.at_least for item in truncated) else ""
        adapter.log(
            "warn",
            f"{len(truncated)} function(s) matched more names than are kept (at most {MAX_COLLISION_NAMES} are "
            f"listed; the most for one function: {bound}{count})",
        )
    if plan.outside_module:
        adapter.log(
            "warn",
            f"{plan.outside_module} name(s) of matched modules lie outside the module's length and were not applied",
        )


def _untag(found: MatchResult) -> MatchResult:
    return dataclasses.replace(found, source="") if found.source else found


def _start_of(func: Any) -> Optional[int]:
    try:
        return int(func.start)
    except Exception:
        return None


def _starts_of(bv: Any) -> Set[int]:
    starts: Set[int] = set()
    for func in list(bv.functions):
        start = _start_of(func)
        if start is not None:
            starts.add(start)
    return starts


def _unscanned_reason(
    requested: Sequence[Any], single_function: bool, loaded: Sequence[FileResult], failed: int = 0
) -> str:
    if failed:
        return f"No function was scanned: matching failed for every function ({failed}); see the log."
    if single_function and requested:
        return ("No function was scanned: the selected function is an import or external stub, which has no code "
                "in this binary.")
    if any(item.signatures is not None and item.signatures.startup for item in loaded):
        return ("No function was scanned: the signatures are startup signatures, which are matched only against the "
                "program's entry functions, and none was found.")
    return "No function was scanned: the view has no functions with code yet. Wait for the analysis to finish."
