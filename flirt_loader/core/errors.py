"""Exceptions raised on purpose by the FLIRT core.

Every parser in this package converts malformed, truncated, oversized or
unsupported input into :class:`ParseError`; callers never see ``IndexError``,
``struct.error``, ``zlib.error``, ``RecursionError`` or ``MemoryError`` from
bad data.  Writers raise :class:`EncodeError` when a model cannot be
represented in the requested format.
"""

from __future__ import annotations

from typing import Optional

__all__ = ["FlirtError", "ParseError", "EncodeError"]


class FlirtError(Exception):
    """Base class of every error the core raises deliberately."""


class ParseError(FlirtError, ValueError):
    """Input that is malformed, truncated, oversized or unsupported.

    ``offset`` is the byte offset (binary formats) and ``line`` the 1-based
    line number (text formats) where the problem was detected, when known.
    """

    def __init__(self, message: str, *, offset: Optional[int] = None, line: Optional[int] = None) -> None:
        self.message = message
        self.offset = offset
        self.line = line
        if line is not None:
            text = f"line {line}: {message}"
        elif offset is not None:
            text = f"offset 0x{offset:x}: {message}"
        else:
            text = message
        super().__init__(text)


class EncodeError(FlirtError, ValueError):
    """A model that cannot be written in the requested format."""
