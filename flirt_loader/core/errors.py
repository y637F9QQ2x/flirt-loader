"""Exceptions raised on purpose by the FLIRT core.

Every parser in this package converts malformed, truncated, oversized or
unsupported input into :class:`ParseError`; callers never see ``IndexError``,
``struct.error``, ``zlib.error``, ``RecursionError`` or ``MemoryError`` from
bad data.  Writers raise :class:`EncodeError` when a model cannot be
represented in the requested format.
"""

from __future__ import annotations

from typing import Callable, Optional

__all__ = ["FlirtError", "ParseError", "EncodeError", "Cancelled", "CANCEL_POLL_INTERVAL", "poll_cancel"]

#: Loop iterations (lines, nodes, modules, candidates) between two ``should_cancel()`` polls.
CANCEL_POLL_INTERVAL = 4096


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


class Cancelled(FlirtError):
    """Long work (loading or matching) stopped because the caller's ``should_cancel()`` returned true."""


def poll_cancel(should_cancel: Optional[Callable[[], bool]], count: int) -> None:
    """Raise :class:`Cancelled` when ``count`` (> 0) is a multiple of the poll interval and ``should_cancel()`` is true.

    Short work never polls, so it calls ``should_cancel`` exactly as often as without this check.
    """
    if should_cancel is not None and count > 0 and count % CANCEL_POLL_INTERVAL == 0 and should_cancel():
        raise Cancelled("cancelled")
