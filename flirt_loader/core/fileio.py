"""Size-capped file reading."""

from __future__ import annotations

import os

from .errors import ParseError

__all__ = ["read_file_capped", "MAX_SIGNATURE_FILE_BYTES"]

#: Largest signature file the plugin reads.
MAX_SIGNATURE_FILE_BYTES = 128 * 1024 * 1024


def read_file_capped(path: str, max_bytes: int = MAX_SIGNATURE_FILE_BYTES) -> bytes:
    """Read ``path`` completely, refusing files larger than ``max_bytes``.

    ``OSError`` (missing file, permissions) propagates; an oversized file
    raises :class:`ParseError` without being read.
    """
    with open(path, "rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        if size > max_bytes:
            raise ParseError(f"{os.path.basename(path)} is {size} bytes; the limit is {max_bytes}")
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ParseError(f"{os.path.basename(path)} grew beyond the {max_bytes}-byte limit while being read")
    return data
