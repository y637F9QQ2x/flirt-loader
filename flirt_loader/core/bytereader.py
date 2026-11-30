"""Bounds-checked sequential reader for binary formats.

Every read checks the remaining length first and raises
:class:`~.errors.ParseError` (with the offset) instead of ``IndexError`` or
``struct.error``.  Besides fixed-width integers it decodes the two variable
length integer encodings used by IDA FLIRT ``.sig`` files (as documented by
radare2's ``libr/anal/flirt.c``):

``max_2_bytes``
    one byte ``0xxxxxxx`` (0..0x7F) or two bytes ``1xxxxxxx yyyyyyyy`` that
    form a 15-bit big-endian value (0..0x7FFF).

``multiple_bytes``
    ``0xxxxxxx``                  -> 7-bit value
    ``10xxxxxx b``                -> 14-bit value ``(x << 8) | b``
    ``110xxxxx b c d``            -> 29-bit value ``(x << 24) | (b << 16) | (c << 8) | d``
    ``111xxxxx b c d e``          -> 32-bit big-endian value ``b c d e`` (x ignored)
"""

from __future__ import annotations

import re
from typing import Union

from .errors import ParseError

__all__ = ["ByteReader", "BytesLike"]

BytesLike = Union[bytes, bytearray, memoryview]

# A run of "name" bytes: everything except the control bytes 0x00-0x1F.
_NAME_RUN = re.compile(rb"[\x20-\xff]*")


class ByteReader:
    """Sequential reader over an immutable copy of ``data``."""

    __slots__ = ("_data", "_pos", "_what")

    def __init__(self, data: BytesLike, *, what: str = "data") -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"ByteReader needs a bytes-like object, not {type(data).__name__}")
        self._data = bytes(data)
        self._pos = 0
        self._what = what

    # -- state ---------------------------------------------------------------

    @property
    def pos(self) -> int:
        """Offset of the next byte to be read."""
        return self._pos

    @property
    def size(self) -> int:
        return len(self._data)

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def at_end(self) -> bool:
        return self._pos >= len(self._data)

    def _truncated(self, needed: int) -> ParseError:
        return ParseError(
            f"truncated {self._what}: {needed} byte(s) needed, {self.remaining} left", offset=self._pos
        )

    # -- fixed width ---------------------------------------------------------

    def u8(self) -> int:
        pos = self._pos
        if pos >= len(self._data):
            raise self._truncated(1)
        self._pos = pos + 1
        return self._data[pos]

    def peek_u8(self) -> int:
        """The next byte, without consuming it."""
        if self._pos >= len(self._data):
            raise self._truncated(1)
        return self._data[self._pos]

    def read(self, count: int) -> bytes:
        if count < 0:
            raise ParseError(f"negative length {count}", offset=self._pos)
        pos = self._pos
        if count > len(self._data) - pos:
            raise self._truncated(count)
        self._pos = pos + count
        return self._data[pos:pos + count]

    def skip(self, count: int) -> None:
        self.read(count)

    def _uint(self, width: int, order: str) -> int:
        pos = self._pos
        if width > len(self._data) - pos:
            raise self._truncated(width)
        self._pos = pos + width
        return int.from_bytes(self._data[pos:pos + width], order)  # type: ignore[arg-type]

    def u16le(self) -> int:
        return self._uint(2, "little")

    def u16be(self) -> int:
        return self._uint(2, "big")

    def u32le(self) -> int:
        return self._uint(4, "little")

    def u32be(self) -> int:
        return self._uint(4, "big")

    # -- FLIRT variable length integers -------------------------------------

    def max_2_bytes(self) -> int:
        first = self.u8()
        if first & 0x80:
            return ((first & 0x7F) << 8) | self.u8()
        return first

    def multiple_bytes(self) -> int:
        first = self.u8()
        if first & 0x80 == 0:
            return first
        if first & 0xC0 == 0x80:
            return ((first & 0x7F) << 8) | self.u8()
        if first & 0xE0 == 0xC0:
            high = (first & 0x3F) << 24
            return high | (self.u8() << 16) | self.u16be()
        return self.u32be()

    # -- names ---------------------------------------------------------------

    def name_run(self, limit: int) -> bytes:
        """Read the bytes >= 0x20 that follow, stopping at (not consuming) a control byte.

        The terminating control byte must exist; a name running into the end
        of the data, or longer than ``limit`` bytes, raises ``ParseError``.
        """
        start = self._pos
        stop = min(len(self._data), start + limit + 1)
        match = _NAME_RUN.match(self._data, start, stop)
        run = match.group() if match else b""
        if len(run) > limit:
            raise ParseError(f"name longer than {limit} bytes", offset=start)
        end = start + len(run)
        if end >= len(self._data):
            raise ParseError(f"truncated {self._what}: unterminated name", offset=start)
        self._pos = end
        return run
