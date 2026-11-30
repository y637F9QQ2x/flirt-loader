"""Writer for ``.pat`` files (inverse of :func:`~.pat_parser.parse_pat`)."""

from __future__ import annotations

from typing import Iterable, List

from .errors import EncodeError
from .pat_parser import MAX_NAMES_PER_LINE, MAX_TAIL_LENGTH, PatternEntry, check_pat_name, layout_problem
from .patterns import format_hex_pattern

__all__ = ["format_pat_line", "format_pat"]


def _name(name: str) -> str:
    problem = check_pat_name(name)
    if problem:
        raise EncodeError(f"cannot write name {name[:40]!r}: {problem}")
    return name


def format_pat_line(entry: PatternEntry) -> str:
    """One ``.pat`` line (without newline) for ``entry``."""
    if not entry.publics:
        raise EncodeError("a pattern line needs at least one public name")
    if len(entry.publics) + len(entry.ref_names) > MAX_NAMES_PER_LINE:
        raise EncodeError(f"more than {MAX_NAMES_PER_LINE} names in one module")
    if len(entry.tail) > MAX_TAIL_LENGTH:
        raise EncodeError(f"tail longer than {MAX_TAIL_LENGTH} bytes")
    problem = layout_problem(entry.crc_len, entry.crc16, entry.total_len, len(entry.tail))
    if problem:
        raise EncodeError(problem)
    parts: List[str] = [
        format_hex_pattern(entry.leading_bytes, entry.mask),
        f"{entry.crc_len:02X}",
        f"{entry.crc16:04X}",
        f"{entry.total_len:04X}",
    ]
    for public in entry.publics:
        marker = f":{public.offset:04X}@" if public.local else f":{public.offset:04X}"
        parts.extend((marker, _name(public.name)))
    for offset, name in entry.ref_names:
        marker = f"^-{-offset:04X}" if offset < 0 else f"^{offset:04X}"
        parts.extend((marker, _name(name)))
    if entry.tail:
        parts.append(format_hex_pattern(entry.tail, entry.tail_mask))
    return " ".join(parts)


def format_pat(entries: Iterable[PatternEntry], *, terminator: bool = True) -> str:
    """A complete ``.pat`` file: one line per entry and the ``---`` terminator."""
    lines = [format_pat_line(entry) for entry in entries]
    if terminator:
        lines.append("---")
    return "\n".join(lines) + "\n" if lines else ""
