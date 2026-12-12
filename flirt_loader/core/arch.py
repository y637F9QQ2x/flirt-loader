"""IDA processor identifiers (``PLFM_*``) used in ``.sig`` headers, and their Binary Ninja counterparts."""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping, Optional

__all__ = ["IDA_ARCHITECTURES", "arch_name", "ida_arch_for", "arch_compatible"]

# The processor ids and names below are the values and names of the PLFM_* constants in
# src/include/idp.hpp of the public IDA SDK (https://github.com/HexRaysSA/ida-sdk), used under its
# license, which is reproduced here:
#
#   MIT License
#
#   Copyright (c) 2025  Hex-Rays SA
#
#   Permission is hereby granted, free of charge, to any person obtaining a copy
#   of this software and associated documentation files (the "Software"), to deal
#   in the Software without restriction, including without limitation the rights
#   to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
#   copies of the Software, and to permit persons to whom the Software is
#   furnished to do so, subject to the following conditions:
#
#   The above copyright notice and this permission notice shall be included in all
#   copies or substantial portions of the Software.
#
#   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
#   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
#   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
#   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
#   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
#   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
#   SOFTWARE.

#: ``PLFM_*`` processor ids as stored in the ``arch`` byte of a ``.sig`` header, with their short names.
IDA_ARCHITECTURES: Mapping[int, str] = MappingProxyType({
    0: "386",
    1: "Z80",
    2: "I860",
    3: "8051",
    4: "TMS",
    5: "6502",
    6: "PDP",
    7: "68K",
    8: "JAVA",
    9: "6800",
    10: "ST7",
    11: "MC6812",
    12: "MIPS",
    13: "ARM",
    14: "TMSC6",
    15: "PPC",
    16: "80196",
    17: "Z8",
    18: "SH",
    19: "NET",
    20: "AVR",
    21: "H8",
    22: "PIC",
    23: "SPARC",
    24: "ALPHA",
    25: "HPPA",
    26: "H8500",
    27: "TRICORE",
    28: "DSP56K",
    29: "C166",
    30: "ST20",
    31: "IA64",
    32: "I960",
    33: "F2MC",
    34: "TMS320C54",
    35: "TMS320C55",
    36: "TRIMEDIA",
    37: "M32R",
    38: "NEC_78K0",
    39: "NEC_78K0S",
    40: "M740",
    41: "M7700",
    42: "ST9",
    43: "FR",
    44: "MC6816",
    45: "M7900",
    46: "TMS320C3",
    47: "KR1878",
    48: "AD218X",
    49: "OAKDSP",
    50: "TLCS900",
    51: "C39",
    52: "CR16",
    53: "MN102L00",
    54: "TMS320C1X",
    55: "NEC_V850X",
    56: "SCR_ADPT",
    57: "EBC",
    58: "MSP430",
    59: "SPU",
    60: "DALVIK",
    61: "65C816",
    62: "M16C",
    63: "ARC",
    64: "UNSP",
    65: "TMS320C28",
    66: "DSP96K",
    67: "SPC700",
    68: "AD2106X",
    69: "PIC16",
    70: "S390",
    71: "XTENSA",
    72: "RISCV",
    73: "RL78",
    74: "RX",
    75: "WASM",
})

# Binary Ninja architecture names (``bv.arch.name``) -> PLFM id.  IDA's "ARM",
# "MIPS" and "PPC" processor modules cover every width and endianness.
_BN_TO_IDA: Mapping[str, int] = MappingProxyType({
    "x86": 0,
    "x86_16": 0,
    "x86_64": 0,
    "armv7": 13,
    "armv7eb": 13,
    "thumb2": 13,
    "thumb2eb": 13,
    "aarch64": 13,
    "arm64": 13,
    "mips32": 12,
    "mipsel32": 12,
    "mips64": 12,
    "mipsel64": 12,
    "cnmips64": 12,
    "nanomips": 12,
    "ppc": 15,
    "ppc_le": 15,
    "ppc64": 15,
    "ppc64_le": 15,
    "ppcvle": 15,
    "sh4": 18,
    "m68k": 7,
    "6502": 5,
    "msp430": 58,
    "sparc": 23,
    "sparc64": 23,
    "tricore": 27,
    "avr": 20,
    "rv32gc": 72,
    "rv64gc": 72,
    "riscv32": 72,
    "riscv64": 72,
    "xtensa": 71,
})


def arch_name(arch_id: int) -> str:
    """Short IDA name for a ``PLFM_*`` id (``"unknown(N)"`` if unlisted)."""
    return IDA_ARCHITECTURES.get(arch_id, f"unknown({arch_id})")


def ida_arch_for(bn_arch_name: Optional[str]) -> Optional[int]:
    """The ``PLFM_*`` id matching a Binary Ninja architecture name, if known."""
    if not bn_arch_name:
        return None
    return _BN_TO_IDA.get(bn_arch_name.lower())


def arch_compatible(sig_arch_id: Optional[int], bn_arch_name: Optional[str]) -> Optional[bool]:
    """True/False when the signature's processor can/cannot apply to the view; None when unknown."""
    if sig_arch_id is None:
        return None
    expected = ida_arch_for(bn_arch_name)
    if expected is None:
        return None
    return expected == sig_arch_id
