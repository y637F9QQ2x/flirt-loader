"""Size-capped reading of signature files (``flirt_loader.fileio``, outside the pure core)."""

from __future__ import annotations

import builtins
import os
import types

import pytest

from flirt_loader import fileio
from flirt_loader.core import fileio as core_fileio
from flirt_loader.core.errors import ParseError
from flirt_loader.fileio import read_file_capped


def test_read_file_capped(tmp_path):
    path = tmp_path / "x.sig"
    path.write_bytes(b"12345")
    assert read_file_capped(str(path)) == b"12345"
    assert read_file_capped(str(path), 5) == b"12345"
    with pytest.raises(ParseError, match="limit"):
        read_file_capped(str(path), 4)
    with pytest.raises(OSError):
        read_file_capped(str(tmp_path / "missing.sig"))


def test_read_file_capped_detects_growth(tmp_path, monkeypatch):
    path = tmp_path / "grow.sig"
    path.write_bytes(b"123456")
    stale = types.SimpleNamespace(st_size=1)  # the size reported before the file grew
    monkeypatch.setattr(fileio, "os", types.SimpleNamespace(fstat=lambda fd: stale, path=os.path))
    with pytest.raises(ParseError, match="grew"):
        read_file_capped(str(path), 3)


def test_a_file_whose_size_is_under_reported_is_read_up_to_the_limit(tmp_path, monkeypatch):
    path = tmp_path / "special.sig"
    path.write_bytes(b"123456")
    stale = types.SimpleNamespace(st_size=0)  # special files often report no size
    monkeypatch.setattr(fileio, "os", types.SimpleNamespace(fstat=lambda fd: stale, path=os.path))
    assert read_file_capped(str(path), 10) == b"123456"


class _RecordingFile:
    """A real file that records the sizes ``read`` is asked for."""

    def __init__(self, handle, sizes):
        self._handle = handle
        self._sizes = sizes

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self._handle.close()

    def fileno(self):
        return self._handle.fileno()

    def read(self, size=-1):
        self._sizes.append(size)
        return self._handle.read(size)


def test_the_first_read_asks_for_the_file_size_not_the_limit(tmp_path, monkeypatch):
    """A buffered read allocates what it is asked for: asking for the 128 MiB limit would reserve 128 MiB."""
    path = tmp_path / "small.sig"
    path.write_bytes(b"12345")
    sizes = []
    monkeypatch.setattr(fileio, "open", lambda name, mode: _RecordingFile(builtins.open(name, mode), sizes),
                        raising=False)
    assert read_file_capped(str(path)) == b"12345"
    assert sizes == [6]
    assert core_fileio.MAX_SIGNATURE_FILE_BYTES == 128 * 1024 * 1024 == fileio.MAX_SIGNATURE_FILE_BYTES
