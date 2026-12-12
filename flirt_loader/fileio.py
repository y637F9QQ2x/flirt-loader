"""Size-capped file reading (kept out of the pure ``core`` package, which does no file I/O)."""

from __future__ import annotations

import os

from .core.errors import ParseError
from .core.fileio import MAX_SIGNATURE_FILE_BYTES

__all__ = ["read_file_capped", "MAX_SIGNATURE_FILE_BYTES"]


def read_file_capped(path: str, max_bytes: int = MAX_SIGNATURE_FILE_BYTES) -> bytes:
    """Read ``path`` completely, refusing files larger than ``max_bytes``.

    ``OSError`` (missing file, permissions) propagates; an oversized file
    raises :class:`ParseError` without being read.  The first read asks for
    the file's size plus one byte, not for ``max_bytes``: a buffered read
    allocates the size it is asked for up front.  A file that turns out
    longer than its reported size (a growing or special file) is read on, up
    to the limit.
    """
    with open(path, "rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        if size > max_bytes:
            raise ParseError(f"{os.path.basename(path)} is {size} bytes; the limit is {max_bytes}")
        want = min(size, max_bytes) + 1
        data = handle.read(want)
        if len(data) == want and want <= max_bytes:
            data += handle.read(max_bytes + 1 - len(data))
    if len(data) > max_bytes:
        raise ParseError(f"{os.path.basename(path)} grew beyond the {max_bytes}-byte limit while being read")
    return data
