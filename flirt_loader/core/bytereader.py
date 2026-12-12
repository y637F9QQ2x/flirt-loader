"""Bounds-checked sequential reader for binary formats.

Every read checks the remaining length first and raises
:class:`~.errors.ParseError` (with the offset) instead of ``IndexError`` or
``struct.error``.  Besides fixed-width integers it decodes the two
prefix-coded unsigned integers of FLIRT ``.sig`` trees, in which the leading
one bits of the first byte tell how many bytes follow (big-endian):

``packed15`` (one or two bytes, 0..0x7FFF)
    ``0xxxxxxx``                  -> the 7 bits ``x``
    ``1xxxxxxx b``                -> the 15 bits ``x b``

``packed32`` (one, two, four or five bytes, 0..0xFFFFFFFF)
    ``0xxxxxxx``                  -> the 7 bits ``x``
    ``10xxxxxx b``                -> the 14 bits ``x b``
    ``110xxxxx b c d``            -> the 29 bits ``x b c d``
    ``111xxxxx b c d e``          -> the 32 bits ``b c d e`` (``x`` carries no value)

Non-canonical (longer than necessary) forms are accepted.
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

    # -- prefix-coded integers of .sig trees (see the module docstring) ------

    def packed15(self) -> int:
        first = self.u8()
        if first < 0x80:
            return first
        return (first & 0x7F) << 8 | self.u8()

    def packed32(self) -> int:
        first = self.u8()
        if first < 0x80:
            return first
        if first < 0xC0:
            return (first & 0x3F) << 8 | self.u8()
        if first < 0xE0:
            return (first & 0x1F) << 24 | self._uint(3, "big")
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
