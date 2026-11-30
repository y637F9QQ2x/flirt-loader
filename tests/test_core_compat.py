"""Header compatibility checks, trailing-byte detection, startup files and the new name normalisations."""

from __future__ import annotations

import pytest

from _flirt_helpers import known_pat_text
from test_core_sig_parser import KAT_V10, SIMPLE_TREE, simple_file
from flirt_loader.core.compat import BITNESS_FLAGS, Compatibility, ViewFacts, check_compatibility
from flirt_loader.core.constants import Feature
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.names import names_equivalent, normalize_reference_name
from flirt_loader.core.pat_parser import parse_pat
from flirt_loader.core.sig_parser import parse_sig
from flirt_loader.core.sig_writer import sig_from_patterns, write_sig

ENTRIES = parse_pat(known_pat_text())


def _sig(**header):
    features = header.pop("features", 0)
    sig = sig_from_patterns(ENTRIES, **header)
    sig.header.features |= features
    return load_signatures(write_sig(sig), source="lib.sig")


X86_PE = ViewFacts("x86", 4, "PE", "windows-x86")


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("strlen@GLIBC_2.2.5", "strlen"),
        ("memcpy@@GLIBC_2.14", "memcpy"),
        ("_Unwind_Resume@GCC_3.0", "Unwind_Resume"),
        (".printf", "printf"),
        ("..dotted", "dotted"),
        ("_objc_msgSend$stub", "objc_msgSend"),
        ("_malloc$lazy_ptr", "malloc"),
        ("_free$non_lazy_ptr", "free"),
        ("?foo@@YAHH@Z", "?foo@@YAHH@Z"),  # MSVC mangling keeps its @ parts
        ("?bar@Widget@@QAEXXZ", "?bar@Widget@@QAEXXZ"),
        ("puts@plt", "puts"),
        ("@fastcall@12", "fastcall"),
    ],
)
def test_more_decorations_are_ignored(raw, expected):
    assert normalize_reference_name(raw) == expected


def test_versioned_and_dotted_names_are_equivalent():
    assert names_equivalent("_strlen", "strlen@GLIBC_2.2.5")
    assert names_equivalent("memcpy", "memcpy@@GLIBC_2.14")
    assert names_equivalent("printf", ".printf")
    assert names_equivalent("_objc_msgSend", "_objc_msgSend$stub")
    assert not names_equivalent("?foo@@YAHH@Z", "?foo@@YAHH@X")  # different manglings stay different
    assert not names_equivalent("strlen", "strnlen@GLIBC_2.2.5")


def test_trailing_bytes_after_the_tree_are_counted_and_reported():
    sig = parse_sig(simple_file(10, SIMPLE_TREE))
    assert sig.trailing_bytes == 0
    padded = parse_sig(simple_file(10, SIMPLE_TREE + b"\x00\x11\x22"))
    assert padded.trailing_bytes == 3
    assert padded == sig  # parse metadata, not content
    loaded = load_signatures(simple_file(10, SIMPLE_TREE + b"\x00\x11\x22"))
    assert any("3 byte(s) after the end of the signature tree" in warning for warning in loaded.warnings)
    assert not any("after the end" in warning for warning in load_signatures(KAT_V10).warnings)


def test_startup_flag_and_header_count():
    plain = _sig()
    assert not plain.startup and plain.header_module_count == 3
    startup = _sig(features=int(Feature.STARTUP))
    assert startup.startup
    pat = load_signatures(known_pat_text().encode())
    assert not pat.startup and pat.header_module_count is None
    old = load_signatures(write_sig(sig_from_patterns(ENTRIES, version=5)))
    assert old.header_module_count == 3  # version 5 only has the 16-bit count


def test_pat_files_have_nothing_to_compare():
    assert check_compatibility(load_signatures(known_pat_text().encode()), X86_PE) == Compatibility()


def test_matching_header_passes():
    signatures = _sig(file_types=0x800, os_types=0x02, app_types=0x0104)
    result = check_compatibility(signatures, X86_PE)
    assert result == Compatibility() and not result.mismatch


def test_processor_mismatch():
    result = check_compatibility(_sig(arch_id=13), X86_PE)
    assert result.mismatch
    assert result.mismatches == ("the signatures are for processor ARM but the view's architecture is x86",)
    assert check_compatibility(_sig(arch_id=13), ViewFacts("unknown-arch", 4)).mismatches == ()


@pytest.mark.parametrize(
    "app_types, address_size, mismatch",
    [(0x0100, 8, True), (0x0100, 4, False), (0x0200, 8, False), (0x0300, 8, False), (0x0080, 2, False),
     (0x0080, 4, True), (0x0004, 8, False), (0x0100, None, False), (0x0100, 16, False)],
)
def test_bitness(app_types, address_size, mismatch):
    facts = ViewFacts("x86_64", address_size, "PE", "windows-x86_64")
    result = check_compatibility(_sig(app_types=app_types), facts)
    assert result.mismatch is mismatch
    if mismatch:
        assert "-bit code but the view is" in result.mismatches[0]


def test_bitness_message():
    result = check_compatibility(_sig(app_types=0x0100), ViewFacts("x86_64", 8, "PE", "windows-x86_64"))
    assert result.mismatches == ("the signatures are for 32-bit code but the view is 64-bit",)
    assert dict(BITNESS_FLAGS) == {2: 0x80, 4: 0x100, 8: 0x200}


@pytest.mark.parametrize(
    "file_types, view_type, warned",
    [(0x40000, "PE", True), (0x800, "PE", False), (0x400, "PE", False), (0x800, "ELF", True),
     (0x10000, "ELF", False), (0x800, "Mach-O", False), (0, "ELF", False), (0x800, None, False),
     (0x800, "COFF", True), (0x400, "COFF", False)],
)
def test_file_types_only_warn(file_types, view_type, warned):
    result = check_compatibility(_sig(file_types=file_types), ViewFacts("x86", 4, view_type, None))
    assert not result.mismatch
    assert bool(result.warnings) is warned
    if warned:
        assert result.warnings[0].endswith(f"files but the view is {view_type}")


@pytest.mark.parametrize(
    "os_types, platform, warned",
    [(0x02, "linux-x86", True), (0x10, "linux-x86", False), (0x10, "windows-x86", True),
     (0x12, "windows-x86_64", False), (0x10, "mac-aarch64", False), (0x02, "efi-x86", False),
     (0, "linux-x86", False), (0x02, None, False)],
)
def test_os_types_only_warn(os_types, platform, warned):
    result = check_compatibility(_sig(os_types=os_types), ViewFacts("x86", 4, None, platform))
    assert not result.mismatch and bool(result.warnings) is warned
    if warned:
        assert f"the view's platform is {platform}" in result.warnings[0]
