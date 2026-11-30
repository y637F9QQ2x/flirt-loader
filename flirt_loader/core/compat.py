"""Does a signature file fit a binary?  Checks the ``.sig`` header against facts about the view.

A *mismatch* is a clear contradiction that makes wrong names likely
(processor or bitness); a *warning* is a weaker hint (file format, operating
system) that is reported but never blocks anything.  Unknown facts (no
header, an unmapped architecture, flags left at 0) are never reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import List, Mapping, Optional, Tuple

from .arch import arch_compatible
from .constants import APP_TYPES, FILE_TYPES, OS_TYPES, describe_flags
from .loader import SignatureSet

__all__ = ["ViewFacts", "Compatibility", "check_compatibility", "BITNESS_FLAGS"]

#: ``app_types`` bits that state the code's bitness, by address size in bytes.
BITNESS_FLAGS: Mapping[int, int] = MappingProxyType({2: 0x0080, 4: 0x0100, 8: 0x0200})
_BITNESS_MASK = 0x0380

# Binary Ninja view type -> FLIRT file_types bits that fit it.
_FILE_TYPE_FLAGS: Mapping[str, int] = MappingProxyType({
    "PE": 0x00000800 | 0x00000400 | 0x00080000,  # PE, COFF (objects of the libraries), W32RUN
    "COFF": 0x00000400,
    "ELF": 0x00040000 | 0x00010000,  # ELF, AR (archives of ELF objects)
})

# Platform name prefix -> FLIRT os_types bit.
_OS_FLAGS: Tuple[Tuple[str, int], ...] = (
    ("windows", 0x02),
    ("linux", 0x10),
    ("freebsd", 0x10),
    ("openbsd", 0x10),
    ("netbsd", 0x10),
    ("mac", 0x10),
    ("ios", 0x10),
    ("android", 0x10),
    ("solaris", 0x10),
    ("qnx", 0x10),
)


@dataclass(frozen=True)
class ViewFacts:
    """What is known about the binary (``None`` = unknown)."""

    arch: Optional[str] = None  # Binary Ninja architecture name
    address_size: Optional[int] = None  # bytes
    view_type: Optional[str] = None  # "PE", "ELF", "Mach-O", "Raw", ...
    platform: Optional[str] = None  # "windows-x86", "linux-x86_64", ...


@dataclass(frozen=True)
class Compatibility:
    mismatches: Tuple[str, ...] = ()
    warnings: Tuple[str, ...] = ()

    @property
    def mismatch(self) -> bool:
        return bool(self.mismatches)


def _flag_names(value: int, table: Mapping[int, str]) -> str:
    return ", ".join(describe_flags(value, table))


def check_compatibility(signatures: SignatureSet, view: ViewFacts) -> Compatibility:
    """Compare the header of ``signatures`` with the view; ``.pat`` files carry nothing to compare."""
    sig = signatures.sig
    if sig is None or sig.header is None:
        return Compatibility()
    header = sig.header
    mismatches: List[str] = []
    warnings: List[str] = []
    if arch_compatible(header.arch_id, view.arch) is False:
        mismatches.append(
            f"the signatures are for processor {signatures.arch} but the view's architecture is {view.arch}"
        )
    bitness = header.app_types & _BITNESS_MASK
    view_bit = BITNESS_FLAGS.get(view.address_size or 0)
    if bitness and view_bit is not None and not bitness & view_bit:
        mismatches.append(
            f"the signatures are for {_flag_names(bitness, APP_TYPES)} code but the view is "
            f"{8 * (view.address_size or 0)}-bit"
        )
    fitting_files = _FILE_TYPE_FLAGS.get(view.view_type or "")
    if header.file_types and fitting_files is not None and not header.file_types & fitting_files:
        warnings.append(
            f"the signatures are for {_flag_names(header.file_types, FILE_TYPES)} files but the view is "
            f"{view.view_type}"
        )
    platform = (view.platform or "").lower()
    os_bit = next((bit for prefix, bit in _OS_FLAGS if platform.startswith(prefix)), None)
    if header.os_types and os_bit is not None and not header.os_types & os_bit:
        warnings.append(
            f"the signatures are for {_flag_names(header.os_types, OS_TYPES)} but the view's platform is "
            f"{view.platform}"
        )
    return Compatibility(tuple(mismatches), tuple(warnings))
