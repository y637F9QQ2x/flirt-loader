"""Parser for IDA FLIRT ``.pat`` pattern files.

One module per line, the file ends with a ``---`` line::

    558BEC83EC10A1........33C58945FC8B4508..........8B4D0C8B5510.... 1E 3F7A 0055 :0000 _foo :0040@ _bar ^0011 _baz ........83C410

1. leading pattern: the first 32 bytes as hex, ``..`` for variant
   (relocated) bytes; shorter patterns are padded with wildcards;
2. CRC length (hex, 0..FF): number of bytes after the pattern covered by
3. the CRC-16 (hex, see :func:`~.crc16.flirt_crc16`);
4. module length (hex);
5. names: ``:OFFSET name`` public names (``:OFFSET@ name`` for local ones)
   and ``^OFFSET name`` / ``^-OFFSET name`` referenced names; offsets are hex
   and relative to the module start;
6. optional tail: the module bytes that follow the CRC block (hex/``..``).

Lines are bounds- and consistency-checked; problems raise
:class:`~.errors.ParseError` carrying the line number (or, with
``strict=False``, the line is skipped and the message collected).
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field
from typing import Callable, Iterator, List, NamedTuple, Optional, Tuple

from .constants import MAX_CRC_LENGTH, PATTERN_LENGTH
from .errors import ParseError, poll_cancel
from .names import MAX_NAME_LENGTH, has_control_characters
from .patterns import fixed_count, normalize_pattern, parse_hex_pattern

__all__ = [
    "PublicName",
    "PatternEntry",
    "parse_pat",
    "check_pat_name",
    "layout_problem",
    "MAX_PAT_TEXT_LENGTH",
    "MAX_PAT_ENTRIES",
    "MAX_NAMES_PER_LINE",
    "MAX_PAT_NAMES_TOTAL",
    "MAX_PAT_LINE_LENGTH",
    "MAX_TAIL_LENGTH",
]

MAX_PAT_TEXT_LENGTH = 256 * 1024 * 1024
MAX_PAT_ENTRIES = 2_000_000
MAX_NAMES_PER_LINE = 65_535
#: Public and referenced names in the whole file.
MAX_PAT_NAMES_TOTAL = 4_000_000
#: Longest line (in characters) that is parsed; longer lines are malformed.
MAX_PAT_LINE_LENGTH = 16 * 1024 * 1024
MAX_TAIL_LENGTH = 1024 * 1024
MAX_MODULE_LENGTH = 0xFFFFFFFF
MAX_OFFSET = 0xFFFFFFFF
MAX_COLLECTED_ERRORS = 1000

_TOKEN = re.compile(r"[^ \t]+")
_HEX_RE = re.compile(r"[0-9A-Fa-f]+")


class PublicName(NamedTuple):
    """A name defined by a module: ``offset`` from the module start, ``local`` for static functions."""

    offset: int
    name: str
    local: bool = False


@dataclass
class PatternEntry:
    """One ``.pat`` line.

    ``leading_bytes``/``mask`` always hold exactly 32 bytes (shorter input is
    padded with wildcards); ``mask`` is 0xFF for fixed and 0x00 for wildcard
    bytes.  ``names`` lists the public names in file order and ``publics``
    the same names with their offsets and local flags; ``ref_names`` holds
    ``(offset, name)`` pairs.  ``tail``/``tail_mask`` are the bytes after the
    CRC block.  ``line`` is informational and ignored by ``==``.
    """

    leading_bytes: bytes
    mask: bytes
    crc16: int
    crc_len: int
    total_len: int
    names: List[str] = field(default_factory=list)
    ref_names: List[Tuple[int, str]] = field(default_factory=list)
    publics: List[PublicName] = field(default_factory=list)
    tail: bytes = b""
    tail_mask: bytes = b""
    line: int = field(default=0, compare=False)

    def __post_init__(self) -> None:
        self.leading_bytes, self.mask = normalize_pattern(self.leading_bytes, self.mask, PATTERN_LENGTH)
        for value, limit, what in (
            (self.crc16, 0xFFFF, "crc16"),
            (self.crc_len, MAX_CRC_LENGTH, "crc_len"),
            (self.total_len, MAX_MODULE_LENGTH, "total_len"),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= limit:
                raise ValueError(f"{what} must be an integer in 0..0x{limit:X}, not {value!r}")
        publics = [item if isinstance(item, PublicName) else PublicName(*item) for item in self.publics]
        names = list(self.names)
        if publics:
            derived = [public.name for public in publics]
            if names and names != derived:
                raise ValueError("names and publics describe different names")
            names = derived
        else:
            publics = [PublicName(0, name, False) for name in names]
        for public in publics:
            if not isinstance(public.name, str) or not public.name:
                raise ValueError("public names must be non-empty strings")
            if not isinstance(public.offset, int) or isinstance(public.offset, bool):
                raise ValueError(f"public name offset {public.offset!r} is not an integer")
            if not 0 <= public.offset <= MAX_OFFSET:
                raise ValueError(f"public name offset {public.offset} out of range")
            if not isinstance(public.local, bool):
                raise ValueError("the local flag of a public name must be a bool")
        self.publics = publics
        self.names = names
        refs = []
        for offset, name in self.ref_names:
            if not isinstance(offset, int) or isinstance(offset, bool) or abs(offset) > MAX_OFFSET:
                raise ValueError(f"reference offset {offset!r} out of range")
            if not isinstance(name, str) or not name:
                raise ValueError("referenced names must be non-empty strings")
            refs.append((offset, name))
        self.ref_names = refs
        if len(self.tail) != len(self.tail_mask):
            raise ValueError("tail and tail_mask differ in length")
        self.tail, self.tail_mask = normalize_pattern(self.tail, self.tail_mask, len(self.tail))

    @property
    def fixed_count(self) -> int:
        """Number of fixed bytes in the leading pattern."""
        return fixed_count(self.mask)

    @property
    def crc_end(self) -> int:
        """Offset of the first byte after the CRC block (where the tail starts)."""
        return PATTERN_LENGTH + self.crc_len


def check_pat_name(name: str) -> Optional[str]:
    """Why ``name`` cannot appear in a ``.pat`` line, or None if it can."""
    if not name:
        return "empty name"
    if len(name) > MAX_NAME_LENGTH:
        return f"name longer than {MAX_NAME_LENGTH} characters"
    if any(ch in " \t" for ch in name) or has_control_characters(name):
        return "name contains whitespace or control characters"
    if name[0] in ":^":
        return "name starts with ':' or '^'"
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return "name is not valid Unicode"
    return None


def layout_problem(crc_len: int, crc16: int, total_len: int, tail_length: int) -> Optional[str]:
    """Why the CRC block / tail of a module are inconsistent with its length, or None."""
    if crc_len == 0 and crc16 != 0:
        return f"CRC16 {crc16:04X} given for an empty CRC block"
    if crc_len and PATTERN_LENGTH + crc_len > total_len:
        return f"CRC block (32+{crc_len} bytes) extends past the module length {total_len:#x}"
    if tail_length and PATTERN_LENGTH + crc_len + tail_length > total_len:
        return f"tail bytes extend past the module length {total_len:#x}"
    return None


def _hex_field(token: str, max_digits: int, what: str) -> int:
    if not 1 <= len(token) <= max_digits or _HEX_RE.fullmatch(token) is None:
        raise ParseError(f"invalid {what} {token[:20]!r} (expected 1-{max_digits} hex digits)")
    return int(token, 16)


def _line_spans(text: str) -> Iterator[Tuple[int, int]]:
    """``(start, end)`` of every line, exactly the pieces of ``text.split("\\n")`` without building them."""
    start = 0
    while True:
        end = text.find("\n", start)
        if end < 0:
            yield start, len(text)
            return
        yield start, end
        start = end + 1


def _parse_line(text: str) -> PatternEntry:
    # tokens are produced lazily, so an over-long tail stops the tokenizing early (no whole-line split)
    tokens = (match.group() for match in _TOKEN.finditer(text))
    head = list(itertools.islice(tokens, 6))
    if len(head) < 6:
        raise ParseError("expected a pattern, CRC length, CRC16, module length and at least one public name")
    leading, mask = parse_hex_pattern(head[0], max_bytes=PATTERN_LENGTH, what="leading pattern")
    crc_len = _hex_field(head[1], 2, "CRC length")
    crc16 = _hex_field(head[2], 4, "CRC16")
    total_len = _hex_field(head[3], 8, "module length")
    publics: List[PublicName] = []
    refs: List[Tuple[int, str]] = []
    tail_tokens: List[str] = []
    tail_chars = 0
    rest = itertools.chain(head[4:], tokens)
    for token in rest:
        if token[0] not in ":^":
            tail_tokens.append(token)
            tail_chars += len(token)
            if tail_chars > 2 * MAX_TAIL_LENGTH:
                # too long whatever follows: raises the same error the complete tail would
                parse_hex_pattern("".join(tail_tokens), max_bytes=MAX_TAIL_LENGTH, what="tail")
            continue
        if tail_tokens:
            raise ParseError(f"name marker {token[:20]!r} after the tail bytes")
        name = next(rest, None)
        if name is None:
            raise ParseError(f"missing name after {token[:20]!r}")
        problem = check_pat_name(name)
        if problem:
            raise ParseError(f"invalid name {name[:40]!r}: {problem}")
        if token[0] == ":":
            local = token.endswith("@")
            digits = token[1:-1] if local else token[1:]
            publics.append(PublicName(_hex_field(digits, 8, "public name offset"), name, local))
        else:
            digits = token[1:]
            negative = digits.startswith("-")
            offset = _hex_field(digits[1:] if negative else digits, 8, "reference offset")
            refs.append((-offset if negative else offset, name))
        if len(publics) + len(refs) > MAX_NAMES_PER_LINE:
            raise ParseError(f"more than {MAX_NAMES_PER_LINE} names on one line")
    if not publics:
        raise ParseError("no public name (':OFFSET name')")
    tail, tail_mask = b"", b""
    if tail_tokens:
        tail, tail_mask = parse_hex_pattern("".join(tail_tokens), max_bytes=MAX_TAIL_LENGTH, what="tail")
    problem = layout_problem(crc_len, crc16, total_len, len(tail))
    if problem:
        raise ParseError(problem)
    return PatternEntry(
        leading_bytes=leading,
        mask=mask,
        crc16=crc16,
        crc_len=crc_len,
        total_len=total_len,
        names=[public.name for public in publics],
        ref_names=refs,
        publics=publics,
        tail=tail,
        tail_mask=tail_mask,
    )


def parse_pat(
    text: str,
    *,
    strict: bool = True,
    errors: Optional[List[str]] = None,
    require_terminator: bool = False,
    max_entries: int = MAX_PAT_ENTRIES,
    should_cancel: Optional[Callable[[], bool]] = None,
) -> List[PatternEntry]:
    """Parse the text of a ``.pat`` file.

    With ``strict=True`` (default) the first malformed line raises
    :class:`ParseError`.  With ``strict=False`` malformed lines are skipped and
    their messages appended to ``errors`` (at most 1000 are kept).  Parsing
    stops at the ``---`` terminator; a missing terminator is accepted unless
    ``require_terminator`` is set.  Size limits (file length, number of
    patterns, names in the file) always raise; a line longer than
    :data:`MAX_PAT_LINE_LENGTH` characters is a malformed line.  ``should_cancel()`` is polled every few
    thousand lines (raises :class:`~.errors.Cancelled`).
    """
    if not isinstance(text, str):
        raise TypeError(f"parse_pat needs str, not {type(text).__name__}")
    if len(text) > MAX_PAT_TEXT_LENGTH:
        raise ParseError(f"pattern text is {len(text)} characters; the limit is {MAX_PAT_TEXT_LENGTH}")
    entries: List[PatternEntry] = []
    terminated = False
    names = 0
    for number, (start, end) in enumerate(_line_spans(text), 1):
        poll_cancel(should_cancel, number - 1)
        if end - start > MAX_PAT_LINE_LENGTH:
            problem = f"line longer than {MAX_PAT_LINE_LENGTH} characters"  # not even sliced out
        else:
            line = text[start:end].strip(" \t\r")
            if number == 1 and line.startswith("\ufeff"):
                line = line[1:].strip(" \t\r")
            if not line:
                continue
            if line == "---":
                terminated = True
                break
            try:
                entry = _parse_line(line)
            except ParseError as exc:
                problem = exc.message
            except ValueError as exc:  # model validation; defensive, the line checks come first
                problem = str(exc)
            else:
                entry.line = number
                entries.append(entry)
                if len(entries) > max_entries:
                    raise ParseError(f"more than {max_entries} patterns", line=number)
                names += len(entry.publics) + len(entry.ref_names)
                if names > MAX_PAT_NAMES_TOTAL:
                    raise ParseError(f"more than {MAX_PAT_NAMES_TOTAL} names in the file", line=number)
                continue
        located = ParseError(problem, line=number)
        if strict:
            raise located
        if errors is not None and len(errors) < MAX_COLLECTED_ERRORS:
            errors.append(str(located))
    if require_terminator and not terminated:
        raise ParseError("missing '---' terminator line")
    return entries
