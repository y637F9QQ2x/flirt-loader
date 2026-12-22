"""Markdown reports, comment texts and tag texts (pure string building)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from .arch import arch_name
from .constants import APP_TYPES, FEATURES, FILE_TYPES, OS_TYPES, describe_flags
from .loader import SignatureSet
from .matcher import MAX_COLLISION_NAMES
from .planner import (
    MAX_CREATED_FUNCTIONS,
    MAX_DROPPED,
    MAX_MODULE_NAMES_PER_MATCH,
    MAX_MODULE_PROPOSALS,
    CollisionNote,
    Plan,
    PlannedRename,
)
from .sig_model import iter_modules

__all__ = [
    "COMMENT_PREFIX",
    "FileRow",
    "escape_markdown",
    "address_cell",
    "rename_comment",
    "rename_tag",
    "collision_comment",
    "collision_tag",
    "merge_comment",
    "strip_comment",
    "comment_lines",
    "names_source",
    "dropped_names_reason",
    "nothing_applied_hints",
    "limits_hint",
    "apply_report",
    "info_report",
    "MAX_REPORT_ROWS",
    "MAX_NAME_SHOWN",
    "MAX_TABLE_CHARS",
    "MAX_REPORT_BULLETS",
    "MAX_BULLET_CHARS",
]

#: Every comment line written by the plugin starts with this marker.
COMMENT_PREFIX = "[FLIRT]"
#: Longest table in a report.
MAX_REPORT_ROWS = 2000
#: Characters of one name (or file name) shown in a report cell, collision comment or tag.
MAX_NAME_SHOWN = 256
#: Characters of the row lines of one report table; the rest of the rows are counted, not shown.
MAX_TABLE_CHARS = 2 * 1024 * 1024
#: Items of one bullet list (warnings, notes) shown in a report; the rest are counted.
MAX_REPORT_BULLETS = 200
#: Characters of the item lines of one bullet list; the rest of the items are counted, not shown.
MAX_BULLET_CHARS = 64 * 1024
#: Candidate names shown in one report cell (the rest are counted).
_CANDIDATES_SHOWN = 12

_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]<>()#+\-.!|~])")
_WHITESPACE = re.compile(r"\s+")
#: The line breaks comments are split on.  Names may contain U+0085, U+2028 or U+2029, which
#: ``str.splitlines`` would also split on, cutting one plugin line in two.
_LINE_BREAK = re.compile(r"\r\n|[\r\n]")
#: The parenthesised part of a rename tag: ``how, confidence, file`` (see :func:`rename_tag`).
_RENAME_DETAILS = re.compile(
    r"(?:signature match|from module matched at 0x[0-9a-f]+), \d+%, (?P<source>.+)\Z", re.DOTALL
)


@dataclass(frozen=True)
class FileRow:
    """One signature file of a run, for the per-file table."""

    file: str
    processor: str = ""
    modules: int = 0
    matched: int = 0
    applied: int = 0
    status: str = "used"


def escape_markdown(text: object) -> str:
    """Escape Markdown syntax and collapse whitespace so ``text`` renders literally in one table cell."""
    return _MARKDOWN_SPECIAL.sub(r"\\\1", _WHITESPACE.sub(" ", str(text)).strip())


def address_cell(address: int, links: bool = True) -> str:
    """``0x401000``, as a link Binary Ninja's report view navigates to when ``links`` is set."""
    text = f"0x{address:x}"
    return f"[{text}](binaryninja://?expr={text})" if links else text


def _percent(confidence: float) -> str:
    return f"{round(confidence * 100)}%"


def _how(rename: PlannedRename) -> str:
    if rename.via_module:
        return f"from module matched at 0x{rename.source_address:x}"
    return "signature match"


def rename_tag(rename: PlannedRename, source: str) -> str:
    """Tag text for an applied name: ``name (how, confidence, file)``."""
    return f"{rename.new_name} ({_how(rename)}, {_percent(rename.confidence)}, {rename.source or source})"


def rename_comment(rename: PlannedRename, source: str) -> str:
    return f"{COMMENT_PREFIX} {rename_tag(rename, source)}"


def _clip(text: object, limit: int = MAX_NAME_SHOWN) -> str:
    """``text``, cut to ``limit`` characters and marked as such when longer.

    Cut before :func:`escape_markdown`, never after: cutting an escaped text
    could leave a lone backslash that escapes the next character.
    """
    text = str(text)
    return text if len(text) <= limit else f"{text[:limit]}... ({len(text)} characters)"


def _name_list(candidates: Sequence[str], limit: int, total: int = 0, at_least: bool = False) -> str:
    """At most ``limit`` names; ``total`` is the full number of names (when more than ``candidates`` hold),
    ``at_least`` marks it as a lower bound."""
    names = [_clip(name) for name in candidates[:limit]]
    total = max(total, len(candidates))
    shown = min(limit, len(candidates))
    if at_least:
        names.append(f"... at least {total - shown} more")
    elif total > shown:
        names.append(f"... {total - shown} more")
    return ", ".join(names)


def _collision_names(note: CollisionNote, limit: int) -> str:
    return _name_list(note.candidates, limit, note.total, note.at_least)


def collision_tag(note: CollisionNote, source: str, limit: int = 12) -> str:
    kind = "collision" if note.reason == "collision" else "conflicting module names"
    return f"{kind}: {_collision_names(note, limit)} ({note.source or source})"


def collision_comment(note: CollisionNote, source: str, limit: int = 12) -> str:
    return f"{COMMENT_PREFIX} {collision_tag(note, source, limit)}"


def _trailing_group(text: str) -> Optional[str]:
    """Contents of the parenthesised group that ends ``text`` (``"a (b (c))"`` -> ``"b (c)"``), or ``None``.

    The group is found by balancing parentheses from the end, so names with
    parentheses before it, and file names with balanced parentheses inside
    it, are handled.  The group must follow a space, as the tag texts write it.
    """
    if not text.endswith(")"):
        return None
    depth = 0
    for index in range(len(text) - 1, -1, -1):
        char = text[index]
        if char == ")":
            depth += 1
        elif char == "(":
            depth -= 1
            if depth == 0:
                return text[index + 1:-1] if index > 0 and text[index - 1] == " " else None
    return None


def names_source(text: str, source: str) -> bool:
    """Whether a comment line or tag text written by this plugin names the signature file ``source``.

    A rename names exactly one file (``_f (signature match, 100%, a.sig)``);
    a collision names every file whose matches collided, joined by ``", "``
    (``collision: _a, _b (a.sig, b.sig)``), so any one of them is a match.
    Texts whose file part cannot be located fall back to comparing the end
    of the text.
    """
    if not source:
        return False
    group = _trailing_group(text)
    if group is None:
        return text.endswith(f"({source})") or text.endswith(f", {source})")
    rename = _RENAME_DETAILS.match(group)
    if rename is not None:
        return rename.group("source") == source
    if group == source:
        return True
    # a ", "-joined list: compare whole items only (a file name may itself contain ", ")
    return group.startswith(f"{source}, ") or group.endswith(f", {source}") or f", {source}, " in group


def _ours(line: str, source: Optional[str]) -> bool:
    if not line.startswith(COMMENT_PREFIX):
        return False
    return source is None or names_source(line, source)


def comment_lines(text: str) -> List[str]:
    """The lines of a comment, split only at ``\\r\\n``, ``\\r`` and ``\\n`` (never inside a name)."""
    return _LINE_BREAK.split(text)


def strip_comment(comment: str, source: Optional[str] = None) -> str:
    """``comment`` without the lines this plugin wrote (only those naming ``source`` when given)."""
    lines = [line for line in comment_lines(comment or "") if not _ours(line, source)]
    return "\n".join(lines).strip("\n")


def merge_comment(existing: str, line: str) -> str:
    """Replace earlier plugin lines of ``existing`` by ``line``, keeping the user's text."""
    kept = strip_comment(existing)
    return f"{kept}\n{line}" if kept else line


def _table(header: Sequence[str], rows: Iterable[Sequence[str]], total: int) -> List[str]:
    """A Markdown table of at most MAX_REPORT_ROWS rows and about MAX_TABLE_CHARS characters of rows."""
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    size = 0
    for count, row in enumerate(rows):
        if count >= MAX_REPORT_ROWS or size > MAX_TABLE_CHARS:
            lines.append("")
            lines.append(f"... {total - count} more row(s) not shown")
            break
        line = "| " + " | ".join(row) + " |"
        size += len(line)
        lines.append(line)
    return lines


def _bullets(title: str, items: Sequence[str], escape: bool = True) -> List[str]:
    """A bullet list of at most MAX_REPORT_BULLETS items and about MAX_BULLET_CHARS characters."""
    if not items:
        return []
    lines = [f"## {title}", ""]
    size = 0
    for count, item in enumerate(items):
        if count >= MAX_REPORT_BULLETS or size > MAX_BULLET_CHARS:
            lines.append(f"- ... {len(items) - count} more not shown")
            break
        line = f"- {escape_markdown(item) if escape else item}"
        size += len(line)
        lines.append(line)
    return lines + [""]


_CREATE_FUNCTIONS = "\"Create functions for module names\" (`flirt_loader.createFunctions`)"
_MODULE_NAMES = "\"Apply other names of a matched module\" (`flirt_loader.applyModuleNames`)"


def dropped_names_reason(plan: Plan, *, create_functions: Optional[bool] = None, single_function: bool = False) -> str:
    """Why the names in :attr:`Plan.dropped` got no function, and what would change that (Markdown sentences).

    ``create_functions`` is the user's ``flirt_loader.createFunctions``
    setting (``None``: unknown); the plan itself records whether functions
    could be created in this run.
    """
    if plan.create_functions:
        return ("No function could be created at their addresses: the address is not executable code of this "
                "binary, lies inside an instruction of an existing function, or holds an import or external symbol.")
    if single_function:
        return ("\"Apply signature file to current function\" changes only the selected function; use \"Apply "
                "signature file...\" to name and create the functions at these addresses.")
    needed: List[str] = []
    if create_functions is not True:
        needed.append(_CREATE_FUNCTIONS)
    if not plan.apply_module_names:
        needed.append(_MODULE_NAMES)
    if not needed:
        return "No function starts at their addresses, and this run did not create functions."
    return f"No function starts at their addresses: enable {' and '.join(needed)} to create functions there."


def nothing_applied_hints(
    plan: Plan,
    *,
    scanned: int,
    min_confidence: Optional[float] = None,
    unscanned_reason: Optional[str] = None,
    create_functions: Optional[bool] = None,
    single_function: bool = False,
) -> List[str]:
    """Likely reasons why a run applied no name, most likely first (Markdown; ``unscanned_reason`` is escaped).

    ``create_functions`` (the ``flirt_loader.createFunctions`` setting) and
    ``single_function`` (the run matched one selected function) explain the
    module names that got no function, see :func:`dropped_names_reason`.
    """
    hints: List[str] = []
    if scanned == 0:
        hints.append(escape_markdown(unscanned_reason) if unscanned_reason else
                     "No function was scanned: the view has no functions with code yet.")
        return hints
    if plan.matched == 0:
        hints.append(
            "No function matched the signatures. Check that the file is for this processor, compiler and library "
            "version, and that the analysis has finished creating functions."
        )
    if plan.below_threshold:
        threshold = f"the {_percent(min_confidence)} " if min_confidence is not None else "the "
        hints.append(
            f"{plan.below_threshold} match(es) scored below {threshold}minimum confidence: lower \"Minimum "
            "confidence\" (`flirt_loader.minimumConfidence`) to apply them (see \"Below the confidence threshold\")."
        )
    if plan.skipped_named:
        hints.append(
            f"{plan.skipped_named} function(s) already have a name: enable \"Rename named functions\" "
            "(`flirt_loader.renameNamedFunctions`) to replace them (see \"Kept existing names\")."
        )
    if plan.collisions:
        hints.append(
            f"{len(plan.collisions)} function(s) matched several names equally well and were not renamed; review "
            "them under \"Collisions and conflicts\"."
        )
    if plan.unchanged:
        hints.append(f"{plan.unchanged} function(s) already carry the name from the signatures.")
    if plan.dropped:
        reason = dropped_names_reason(plan, create_functions=create_functions, single_function=single_function)
        hints.append(f"{len(plan.dropped) + plan.dropped_over_limit} module name(s) were not applied (see \"Module "
                     f"names without a function\"). {reason}")
    if plan.outside_module:
        hints.append(f"{plan.outside_module} {_OUTSIDE_MODULE}")
    return hints


_OUTSIDE_MODULE = ("name(s) of matched modules were not applied: their offset lies outside the module's length, "
                   "so they would land in unrelated code (the signature file is probably malformed).")


def _truncated_collisions(plan: Plan) -> Tuple[int, bool]:
    """How many collisions and near misses list only some of their names, and whether a count is a lower bound."""
    items = [item for item in list(plan.collisions) + list(plan.near_misses) if item.truncated]
    return len(items), any(item.at_least for item in items)


def limits_hint(plan: Plan) -> Optional[str]:
    """Why module names of the signature file were left out of ``plan`` (Markdown), or ``None`` if none were."""
    parts: List[str] = []
    if plan.over_limit:
        parts.append(
            f"{plan.over_limit} module name(s) were not planned: the signature file defines more names than FLIRT "
            f"Loader applies in one run (at most {MAX_MODULE_NAMES_PER_MATCH} names per matched module, "
            f"{MAX_MODULE_PROPOSALS} per run and {MAX_CREATED_FUNCTIONS} new functions per run)."
        )
    if plan.dropped_over_limit:
        parts.append(
            f"{plan.dropped_over_limit} more module name(s) without a function are not listed (at most "
            f"{MAX_DROPPED} are)."
        )
    truncated, at_least = _truncated_collisions(plan)
    if truncated:
        parts.append(
            f"{truncated} function(s) matched more names than are kept (at most {MAX_COLLISION_NAMES} candidates "
            "per function, the strongest); their candidate lists are incomplete"
            + (" and their counts are lower bounds (\"at least\")." if at_least else ".")
        )
    return " ".join(parts) if parts else None


def apply_report(
    source: str,
    plan: Plan,
    applied: Sequence[PlannedRename],
    *,
    scanned: int,
    cancelled: bool = False,
    warnings: Sequence[str] = (),
    problems: Sequence[str] = (),
    notes: Sequence[str] = (),
    preview: bool = False,
    files: Sequence[FileRow] = (),
    links: bool = True,
    min_confidence: Optional[float] = None,
    unscanned_reason: Optional[str] = None,
    create_functions: Optional[bool] = None,
    single_function: bool = False,
) -> str:
    """Summary of one "apply signatures" run (or of a preview, which applies nothing).

    ``problems`` (clear mismatches) are shown in bold at the top; with
    ``links`` addresses are links Binary Ninja's report view navigates to.
    ``create_functions`` (the ``flirt_loader.createFunctions`` setting) and
    ``single_function`` explain the module names that got no function.
    """
    heading = "FLIRT Loader preview" if preview else "FLIRT Loader"
    lines = [f"# {heading}: {escape_markdown(source)}", ""]
    for problem in problems:
        lines += [f"**Warning: {escape_markdown(problem)}**", ""]
    if cancelled:
        lines += ["**Cancelled** - nothing was applied.", ""]
    elif preview:
        lines += ["**Preview** - nothing was changed. These are the names \"Apply\" would set with the current "
                  "settings.", ""]
    applied_label = "names that would be applied" if preview else "names applied"
    lines += [
        f"- functions scanned: {scanned}",
        f"- functions with a match: {plan.matched}",
        f"- {applied_label}: {len(applied)}",
    ]
    created = sum(1 for item in applied if item.create_function)
    if created:
        lines.append(f"- functions {'to be ' if preview else ''}created for module names: {created}")
    lines += [
        f"- collisions / conflicts (not renamed): {len(plan.collisions)}",
        f"- already named this way: {plan.unchanged}",
        f"- kept existing names: {plan.skipped_named}",
        f"- matches below the confidence threshold: {plan.below_threshold}",
    ]
    if plan.dropped:
        lines.append(f"- module names without a function (not applied): {len(plan.dropped) + plan.dropped_over_limit}")
    if plan.outside_module:
        lines.append(f"- module names outside the matched module (not applied): {plan.outside_module}")
    lines.append("")
    limits = limits_hint(plan)
    if limits:
        lines += [f"**Limits:** {limits}", ""]
    lines += _bullets("Notes", notes)
    lines += _bullets("Warnings", warnings)
    if not applied and not cancelled:
        hints = nothing_applied_hints(
            plan, scanned=scanned, min_confidence=min_confidence, unscanned_reason=unscanned_reason,
            create_functions=create_functions, single_function=single_function,
        )
        lines += _bullets("Why nothing would be applied" if preview else "Why nothing was applied", hints, escape=False)
    if files:
        lines += ["## Signature files", ""]
        lines += _table(
            ("File", "Processor", "Modules", "Functions matched", "Names applied" if not preview else "Names",
             "Status"),
            (
                (escape_markdown(_clip(row.file)), escape_markdown(row.processor) or "-", str(row.modules),
                 str(row.matched), str(row.applied), escape_markdown(_clip(row.status)))
                for row in files
            ),
            len(files),
        )
        lines.append("")
    several = len(files) > 1

    def file_of(item_source: str) -> Tuple[str, ...]:
        return (escape_markdown(_clip(item_source or source)),) if several else ()

    if applied:
        lines += ["## Names that would be applied" if preview else "## Applied names", ""]
        lines += _table(
            ("Address", "Previous name", "New name", "Confidence", "Kind", "Matched at") + (("File",) if several else ()),
            (
                (
                    address_cell(item.address, links),
                    escape_markdown(_clip(item.old_name)),
                    escape_markdown(_clip(item.new_name)),
                    _percent(item.confidence),
                    ("module name" if item.via_module else "signature match")
                    + (" (new function)" if item.create_function else ""),
                    address_cell(item.source_address, links),
                ) + file_of(item.source)
                for item in applied
            ),
            len(applied),
        )
        lines.append("")
    if plan.collisions:
        lines += ["## Collisions and conflicts", "",
                  "These functions were not renamed: several names fit equally well. The confidence is the best "
                  "candidate's before the collision penalty.", ""]
        lines += _table(
            ("Address", "Current name", "Candidates", "Best confidence", "Reason") + (("File",) if several else ()),
            (
                (
                    address_cell(note.address, links),
                    escape_markdown(_clip(note.current_name)),
                    escape_markdown(_name_list(note.candidates, _CANDIDATES_SHOWN, note.total, note.at_least)),
                    _percent(note.confidence),
                    note.reason,
                ) + file_of(note.source)
                for note in plan.collisions
            ),
            len(plan.collisions),
        )
        lines.append("")
    if plan.near_misses:
        lines += ["## Below the confidence threshold", ""]
        lines += _table(
            ("Address", "Current name", "Signature name(s)", "Confidence") + (("File",) if several else ()),
            (
                (
                    address_cell(item.address, links),
                    escape_markdown(_clip(item.current_name)),
                    escape_markdown(_name_list(item.candidates, _CANDIDATES_SHOWN, item.total, item.at_least)),
                    _percent(item.confidence),
                ) + file_of(item.source)
                for item in plan.near_misses
            ),
            len(plan.near_misses),
        )
        lines.append("")
    if plan.kept:
        lines += ["## Kept existing names", ""]
        lines += _table(
            ("Address", "Current name", "Signature name", "Confidence") + (("File",) if several else ()),
            (
                (
                    address_cell(item.address, links),
                    escape_markdown(_clip(item.current_name)),
                    escape_markdown(_clip(item.proposed_name)),
                    _percent(item.confidence),
                ) + file_of(item.source)
                for item in plan.kept
            ),
            len(plan.kept),
        )
        lines.append("")
    if plan.dropped:
        reason = dropped_names_reason(plan, create_functions=create_functions, single_function=single_function)
        lines += ["## Module names without a function", "",
                  reason, ""]
        lines += _table(
            ("Address", "Name", "From module matched at") + (("File",) if several else ()),
            (
                (
                    address_cell(item.address, links),
                    escape_markdown(_clip(item.name)),
                    address_cell(item.source_address, links),
                ) + file_of(item.source)
                for item in plan.dropped
            ),
            len(plan.dropped) + plan.dropped_over_limit,
        )
        lines.append("")
    return "\n".join(lines)


def _name_rows(signatures: SignatureSet) -> Tuple[List[Tuple[str, str, str, str, str]], int]:
    """Table rows of the names a file defines (at most MAX_REPORT_ROWS + 1) and the total number of names."""
    rows: List[Tuple[str, str, str, str, str]] = []
    total = 0

    def add(name: str, offset: int, length: int, crc_len: int, notes: str) -> None:
        nonlocal total
        total += 1
        if len(rows) <= MAX_REPORT_ROWS:
            rows.append((name, f"0x{offset:x}", f"0x{length:x}", str(crc_len), notes))

    if signatures.sig is not None:
        for module, _ in iter_modules(signatures.sig.tree):
            for public in module.publics:
                if public.name:
                    notes = ", ".join(text for flag, text in ((public.local, "local"),
                                                              (public.collision, "unresolved collision")) if flag)
                    add(public.name, public.offset, module.length, module.crc_len, notes)
    else:
        for entry in signatures.patterns or ():
            for item in entry.publics:
                add(item.name, item.offset, entry.total_len, entry.crc_len, "local" if item.local else "")
    return rows, total


def info_report(signatures: SignatureSet) -> str:
    """Description of a signature file: header fields, counts and the names it defines."""
    lines = [f"# FLIRT signature file: {escape_markdown(signatures.source or 'unnamed')}", ""]
    rows = [("Format", ".sig" if signatures.kind == "sig" else ".pat")]
    sig = signatures.sig
    if sig is not None and sig.header is not None:
        header = sig.header
        rows += [
            ("Version", str(sig.version)),
            ("Library", escape_markdown(sig.library_name) or "-"),
            ("Processor", f"{escape_markdown(arch_name(header.arch_id))} ({header.arch_id})"),
            ("File types", escape_markdown(", ".join(describe_flags(header.file_types, FILE_TYPES))) or "-"),
            ("OS types", escape_markdown(", ".join(describe_flags(header.os_types, OS_TYPES))) or "-"),
            ("Application types", escape_markdown(", ".join(describe_flags(header.app_types, APP_TYPES))) or "-"),
            ("Features", escape_markdown(", ".join(describe_flags(header.features, FEATURES))) or "-"),
        ]
    else:
        rows.append(("Processor", "any (.pat files do not name one)"))
    rows.append(("Modules", str(signatures.module_count)))
    announced = signatures.header_module_count
    if announced is not None and announced != signatures.module_count:
        rows.append(("Modules announced by the header", f"{announced} (the file contains {signatures.module_count})"))
    rows.append(("Longest signature (bytes)", str(signatures.needed_length)))
    lines += _table(("Field", "Value"), rows, len(rows))
    lines.append("")
    if signatures.startup:
        lines += ["This is a startup signature file: it is matched only against the program's entry functions.", ""]
    lines += _bullets("Warnings", signatures.warnings)
    names, total = _name_rows(signatures)
    lines += [f"## Names ({total})", ""]
    lines += _table(
        ("Name", "Offset", "Module length", "CRC bytes", "Notes"),
        ((escape_markdown(_clip(name)), offset, length, crc, notes) for name, offset, length, crc, notes in names),
        total,
    )
    lines.append("")
    return "\n".join(lines)
