"""The signature file size limit.

The core does no file I/O: :func:`flirt_loader.fileio.read_file_capped`
(outside the core) reads files with this limit.
"""

from __future__ import annotations

__all__ = ["MAX_SIGNATURE_FILE_BYTES"]

#: Largest signature file the plugin reads.
MAX_SIGNATURE_FILE_BYTES = 128 * 1024 * 1024
