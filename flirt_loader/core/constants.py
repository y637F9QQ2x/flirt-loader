"""FLIRT format constants and flag tables.

The numeric values are facts of the ``.sig`` format as it is publicly
described (see the README's "Prior art" section for the sources that are
gratefully credited); the identifiers and the descriptive texts are this
package's own.  No code from any other implementation is used.
"""

from __future__ import annotations

import enum
from types import MappingProxyType
from typing import List, Mapping

__all__ = [
    "SIG_MAGIC",
    "MIN_SIG_VERSION",
    "MAX_SIG_VERSION",
    "PATTERN_LENGTH",
    "MAX_CRC_LENGTH",
    "MAX_NODE_LENGTH",
    "Feature",
    "ModuleFlag",
    "NameFlag",
    "FILE_TYPES",
    "OS_TYPES",
    "APP_TYPES",
    "FEATURES",
    "describe_flags",
]

SIG_MAGIC = b"IDASGN"
MIN_SIG_VERSION = 5
MAX_SIG_VERSION = 10

#: Length of the leading byte pattern of every FLIRT module.
PATTERN_LENGTH = 32
#: The CRC block is described by one byte.
MAX_CRC_LENGTH = 0xFF
#: A tree node's variant mask can describe at most 64 bytes.
MAX_NODE_LENGTH = 0x40


class Feature(enum.IntFlag):
    """``features`` field of the ``.sig`` header."""

    STARTUP = 0x01
    CTYPE_CHECKSUM = 0x02
    WIDE_CTYPE = 0x04
    ALT_CTYPE_CHECKSUM = 0x08
    COMPRESSED = 0x10


class ModuleFlag(enum.IntFlag):
    """Control byte after every public name inside a ``.sig`` leaf (what follows it)."""

    MORE_NAMES = 0x01  # another public name of the same module follows
    HAS_TAIL_BYTES = 0x02  # the module's tail bytes follow its last name
    HAS_REFERENCES = 0x04  # the module's referenced names follow
    MORE_SAME_CRC = 0x08  # another module with the same CRC length and value follows
    MORE_CRC_GROUPS = 0x10  # another CRC group of the same leaf follows


class NameFlag(enum.IntFlag):
    """Optional flag byte in front of a public name."""

    LOCAL = 0x02  # a file-local (static) name
    COLLISION = 0x08  # the signature tools could not tell this module apart from another one


FILE_TYPES: Mapping[int, str] = MappingProxyType({
    0x00000001: "DOS EXE (old)",
    0x00000002: "DOS COM (old)",
    0x00000004: "BIN",
    0x00000008: "DOS driver",
    0x00000010: "NE",
    0x00000020: "Intel HEX",
    0x00000040: "MOS HEX",
    0x00000080: "LX",
    0x00000100: "LE",
    0x00000200: "NLM",
    0x00000400: "COFF",
    0x00000800: "PE",
    0x00001000: "OMF",
    0x00002000: "S-record",
    0x00004000: "ZIP",
    0x00008000: "OMF library",
    0x00010000: "AR",
    0x00020000: "loader",
    0x00040000: "ELF",
    0x00080000: "W32RUN",
    0x00100000: "a.out",
    0x00200000: "PalmPilot",
    0x00400000: "DOS EXE",
    0x00800000: "DOS COM",
    0x01000000: "AIX AR",
})

OS_TYPES: Mapping[int, str] = MappingProxyType({
    0x01: "MS-DOS",
    0x02: "Windows",
    0x04: "OS/2",
    0x08: "NetWare",
    0x10: "Unix",
    0x20: "other",
})

APP_TYPES: Mapping[int, str] = MappingProxyType({
    0x0001: "console",
    0x0002: "graphics",
    0x0004: "EXE",
    0x0008: "DLL",
    0x0010: "driver",
    0x0020: "single-threaded",
    0x0040: "multi-threaded",
    0x0080: "16-bit",
    0x0100: "32-bit",
    0x0200: "64-bit",
})

FEATURES: Mapping[int, str] = MappingProxyType({
    int(Feature.STARTUP): "startup",
    int(Feature.CTYPE_CHECKSUM): "ctype CRC",
    int(Feature.WIDE_CTYPE): "2-byte ctype",
    int(Feature.ALT_CTYPE_CHECKSUM): "alternative ctype CRC",
    int(Feature.COMPRESSED): "compressed",
})


def describe_flags(value: int, table: Mapping[int, str]) -> List[str]:
    """Names of the bits set in ``value`` (unknown bits as hex), lowest bit first."""
    names: List[str] = []
    remaining = int(value)
    bit = 1
    while remaining and bit <= remaining:
        if remaining & bit:
            names.append(table.get(bit, f"0x{bit:x}"))
            remaining &= ~bit
        bit <<= 1
    return names
