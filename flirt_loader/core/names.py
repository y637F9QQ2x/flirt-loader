"""Symbol-name helpers: default-name detection, name validation and reference-name comparison."""

from __future__ import annotations

import re

__all__ = [
    "MAX_NAME_LENGTH",
    "is_default_name",
    "has_control_characters",
    "normalize_reference_name",
    "names_equivalent",
]

#: Longest symbol name (in characters/bytes) accepted from or written to a signature file.
MAX_NAME_LENGTH = 16384

# Names Binary Ninja (and IDA) generate for unnamed locations.
_DEFAULT_NAME_RE = re.compile(
    r"(?:sub|j_sub|nullsub|data|byte|word|dword|qword|unk|off|loc|lab|label|fcn|func|function)_[0-9A-Fa-f]+"
)
# C0/C1 controls, DEL and the Unicode line/paragraph separators (they would split a comment line)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_STDCALL_SUFFIX_RE = re.compile(r"@\d+$")
# ELF symbol versions: name@GLIBC_2.2.5 (reference) or name@@GLIBC_2.2.5 (default version)
_ELF_VERSION_RE = re.compile(r"@@?[A-Za-z_][A-Za-z0-9_.]*$")
_PREFIXES = ("__imp__", "__imp_", "_imp__", "_imp_", "imp_", "j_")
_SUFFIXES = ("@IAT", "@PLT", "@plt", "@GOT", "@got", "$stub", "$lazy_ptr", "$non_lazy_ptr")


def is_default_name(name: str) -> bool:
    """True for auto-generated names such as ``sub_401000`` or ``data_8048000``."""
    return isinstance(name, str) and _DEFAULT_NAME_RE.fullmatch(name) is not None


def has_control_characters(name: str) -> bool:
    """True if ``name`` contains C0/C1 control characters, DEL, or U+2028/U+2029 (line/paragraph separators)."""
    return _CONTROL_RE.search(name) is not None


def normalize_reference_name(name: str) -> str:
    """Strip decorations that differ between FLIRT names and Binary Ninja symbols.

    Removes import/thunk prefixes (``__imp_``, ``j_``), linker suffixes
    (``@IAT``, ``@PLT``, Mach-O ``$stub``/``$lazy_ptr``/``$non_lazy_ptr``),
    ELF symbol versions (``@GLIBC_2.2.5``, ``@@VER``), the PPC64 ELF ``.``
    prefix, leading ``_``/``@`` and a trailing ``@<digits>`` stdcall/fastcall
    argument size.  MSVC mangled names (starting with ``?``) keep their ``@``
    parts, which belong to the mangling.  The comparison stays case-sensitive.
    """
    text = name.strip()
    for _ in range(8):  # bounded: every pass removes at least one decoration or stops
        before = text
        for suffix in _SUFFIXES:
            if text.endswith(suffix):
                text = text[: -len(suffix)]
        if not text.startswith("?"):
            text = _ELF_VERSION_RE.sub("", text)
        for prefix in _PREFIXES:
            if text.startswith(prefix):
                text = text[len(prefix):]
                break
        text = _STDCALL_SUFFIX_RE.sub("", text)
        text = text.lstrip("_@.")
        if text == before:
            break
    return text


def names_equivalent(expected: str, actual: str) -> bool:
    """True if a FLIRT reference name and a symbol name denote the same thing."""
    if expected == actual:
        return True
    left = normalize_reference_name(expected)
    return bool(left) and left == normalize_reference_name(actual)
