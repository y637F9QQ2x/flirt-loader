from __future__ import annotations

import pytest

from _flirt_helpers import known_pat_text
from test_core_sig_parser import KAT_V10, KAT_V5, SIMPLE_TREE, simple_file
from flirt_loader.core.errors import ParseError
from flirt_loader.core.fileio import read_file_capped
from flirt_loader.core.loader import MAX_REPORTED_LINE_ERRORS, SignatureSet, decode_text, load_signatures
from flirt_loader.core.pat_parser import MAX_COLLECTED_ERRORS


def test_sig_detection_by_content():
    signatures = load_signatures(KAT_V10, source="file.pat")  # the name does not decide the format
    assert isinstance(signatures, SignatureSet)
    assert signatures.kind == "sig" and signatures.module_count == 4
    assert signatures.library_name == "testlib" and signatures.arch == "386" and signatures.arch_id == 0
    assert signatures.warnings == []
    assert signatures.needed_length == 41
    assert signatures.display_name == "testlib (file.pat)"
    assert signatures.sig is not None and signatures.patterns is None


def test_sig_header_count_mismatch_and_empty_files_warn():
    data = bytearray(KAT_V10)
    data[37] = 9  # low byte of n_functions (header offset 37)
    warnings = load_signatures(bytes(data)).warnings
    assert warnings == ["header announces 9 modules but the tree holds 4"]
    empty = load_signatures(simple_file(10, b"\x00"))
    assert any("no modules" in warning for warning in empty.warnings)
    assert load_signatures(KAT_V5).arch == "ARM"


def test_pat_loading():
    signatures = load_signatures(known_pat_text().encode("ascii"), source="known.pat")
    assert signatures.kind == "pat" and signatures.module_count == 3
    assert signatures.arch == "any" and signatures.arch_id is None
    assert signatures.patterns is not None and signatures.sig is None
    assert signatures.display_name == "known.pat"
    assert load_signatures(b"").display_name == "signatures"


def test_pat_with_bad_lines_keeps_the_good_ones():
    text = known_pat_text().replace("---\n", "") + "garbage line here x y\n---\n"
    signatures = load_signatures(text.encode())
    assert signatures.module_count == 3
    assert signatures.warnings[0] == "skipped 1 malformed pattern line(s)"
    assert signatures.warnings[1].startswith("line 4: ")


def test_pat_error_lists_are_capped():
    text = ("garbage line here x y\n" * (MAX_COLLECTED_ERRORS + 5)) + known_pat_text()
    signatures = load_signatures(text.encode())
    assert signatures.warnings[0] == f"skipped at least {MAX_COLLECTED_ERRORS} malformed pattern line(s)"
    assert len(signatures.warnings) == 1 + MAX_REPORTED_LINE_ERRORS


def test_rejections():
    with pytest.raises(ParseError, match="no valid pattern line"):
        load_signatures(b"this is not a pattern file at all\n")
    with pytest.raises(ParseError, match="neither"):
        load_signatures(b"\x7fELF\x00\x00\x00")
    with pytest.raises(ParseError):
        load_signatures(KAT_V10[:-3])
    with pytest.raises(TypeError):
        load_signatures("text")  # type: ignore[arg-type]


def test_empty_pattern_file_warns():
    signatures = load_signatures(b"---\n")
    assert signatures.module_count == 0 and "no patterns" in signatures.warnings[0]


def test_decode_text():
    assert decode_text(b"\xef\xbb\xbfabc") == "abc"
    assert decode_text("é".encode()) == "é"
    assert decode_text(b"\xe9") == "é"  # Latin-1 fallback


def test_compressed_sig_loads():
    signatures = load_signatures(simple_file(10, __import__("zlib").compress(SIMPLE_TREE), features=0x10))
    assert signatures.module_count == 1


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
    import os
    import types

    from flirt_loader.core import fileio

    path = tmp_path / "grow.sig"
    path.write_bytes(b"123456")
    stale = types.SimpleNamespace(st_size=1)  # the size reported before the file grew
    monkeypatch.setattr(fileio, "os", types.SimpleNamespace(fstat=lambda fd: stale, path=os.path))
    with pytest.raises(ParseError, match="grew"):
        read_file_capped(str(path), 3)
