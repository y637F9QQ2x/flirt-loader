from __future__ import annotations

import pytest

from flirt_loader.core.names import has_control_characters, is_default_name, names_equivalent, normalize_reference_name


@pytest.mark.parametrize(
    "name", ["sub_401000", "sub_DEADBEEF", "j_sub_1000", "data_8048000", "nullsub_1", "byte_40", "unk_1", "loc_10"]
)
def test_default_names(name):
    assert is_default_name(name)


@pytest.mark.parametrize("name", ["_strlen", "sub_", "sub_xyz", "my_sub_401000", "main", "", "sub_401000_extra", None])
def test_non_default_names(name):
    assert not is_default_name(name)  # type: ignore[arg-type]


def test_control_characters():
    assert has_control_characters("a\x00b") and has_control_characters("\x7f") and has_control_characters("\x85")
    assert not has_control_characters("?foo@@YAXXZ") and not has_control_characters("é\u540d")
    # the Unicode line and paragraph separators would split a comment line
    assert has_control_characters("a\u2028b") and has_control_characters("a\u2029b")


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("_strlen", "strlen"),
        ("__imp__GetProcAddress@8", "GetProcAddress"),
        ("__imp_GetProcAddress", "GetProcAddress"),
        ("j__memcpy", "memcpy"),
        ("GetProcAddress@IAT", "GetProcAddress"),
        ("printf@PLT", "printf"),
        ("@fastcall@12", "fastcall"),
        ("  _spaced  ", "spaced"),
        ("?foo@@YAXXZ", "?foo@@YAXXZ"),
        ("___", ""),
    ],
)
def test_normalize_reference_name(raw, expected):
    assert normalize_reference_name(raw) == expected


def test_names_equivalent():
    assert names_equivalent("_helper", "_helper")
    assert names_equivalent("_GetProcAddress@8", "GetProcAddress")
    assert names_equivalent("__imp__malloc", "j_malloc")
    assert not names_equivalent("_malloc", "_free")
    assert not names_equivalent("___", "__")  # names that normalise to nothing only match exactly
    assert names_equivalent("___", "___")
    assert not names_equivalent("Foo", "foo")  # case-sensitive
