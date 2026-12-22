"""The CRC-16 used by IDA FLIRT, plus a parametrised CRC-16 engine for cross-checks.

FLIRT modules carry a CRC-16 of the ``crc_len`` bytes that follow the 32-byte
leading pattern.  IDA's FLAIR tools compute it as **CRC-16/X-25** (catalogued
by RevEng as CRC-16/IBM-SDLC: polynomial 0x1021 processed LSB-first, i.e. the
reflected polynomial 0x8408, initial value 0xFFFF, final XOR 0xFFFF) and then
**swap the two bytes of the result**; the CRC of zero bytes is 0.  The other
open-source FLIRT tools credited in the README (radare2, NAMPA, idb2pat)
compute the same value.  This module is written from the published CRC
parameters (Greg Cook's catalogue, cited below), not from any of their code.

Note: the FLIRT CRC is neither CRC-16/IBM-3740 (poly 0x1021, MSB-first, init
0xFFFF) nor CRC-16/CMS (poly 0x8005, MSB-first, init 0xFFFF); neither of those
reproduces the CRCs stored in FLIRT files, so :func:`flirt_crc16` implements
the FLIRT algorithm above.  Both catalogue algorithms are available through
:func:`crc16` / :data:`CATALOGUE`; the tests check them against their
published check values and confirm that they differ from :func:`flirt_crc16`.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping, Tuple, Union

__all__ = [
    "flirt_crc16",
    "crc16_x25",
    "crc16",
    "Crc16Params",
    "CATALOGUE",
    "FLIRT_CRC_INIT",
    "FLIRT_CRC_POLY_REFLECTED",
]

BytesLike = Union[bytes, bytearray, memoryview]

FLIRT_CRC_INIT = 0xFFFF
FLIRT_CRC_POLY_REFLECTED = 0x8408  # 0x1021 bit-reversed


def _reflected_table(poly: int) -> Tuple[int, ...]:
    table = []
    for index in range(256):
        crc = index
        for _ in range(8):
            crc = (crc >> 1) ^ poly if crc & 1 else crc >> 1
        table.append(crc)
    return tuple(table)


_X25_TABLE = _reflected_table(FLIRT_CRC_POLY_REFLECTED)


def _check(data: object) -> None:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"CRC input must be bytes-like, not {type(data).__name__}")


def crc16_x25(data: BytesLike) -> int:
    """CRC-16/X-25 (= CRC-16/IBM-SDLC); check value for ``b"123456789"`` is 0x906E."""
    _check(data)
    crc = FLIRT_CRC_INIT
    table = _X25_TABLE
    for byte in bytes(data):
        crc = (crc >> 8) ^ table[(crc ^ byte) & 0xFF]
    return crc ^ 0xFFFF


def flirt_crc16(data: BytesLike) -> int:
    """The CRC-16 stored in FLIRT ``.pat`` lines and ``.sig`` leaves.

    ``byteswap16(CRC-16/X-25(data))``; 0 for empty input.  For example
    ``flirt_crc16(b"123456789") == 0x6E90``.
    """
    _check(data)
    if len(data) == 0:
        return 0
    value = crc16_x25(data)
    return ((value & 0xFF) << 8) | (value >> 8)


@dataclass(frozen=True)
class Crc16Params:
    """A CRC-16 in the Rocksoft/RevEng parameter model."""

    name: str
    poly: int
    init: int
    refin: bool
    refout: bool
    xorout: int
    check: int  # CRC of b"123456789" as published in the RevEng catalogue


def _reflect(value: int, width: int) -> int:
    result = 0
    for _ in range(width):
        result = (result << 1) | (value & 1)
        value >>= 1
    return result


def crc16(data: BytesLike, params: Crc16Params) -> int:
    """Bit-by-bit reference implementation of any 16-bit CRC (slow, for verification)."""
    _check(data)
    poly = params.poly & 0xFFFF
    crc = params.init & 0xFFFF
    for byte in bytes(data):
        if params.refin:
            byte = _reflect(byte, 8)
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    if params.refout:
        crc = _reflect(crc, 16)
    return (crc ^ params.xorout) & 0xFFFF


# Parameters and check values from Greg Cook's "Catalogue of parametrised CRC
# algorithms" (https://reveng.sourceforge.io/crc-catalogue/16.htm).
CATALOGUE: Mapping[str, Crc16Params] = MappingProxyType({
    params.name: params
    for params in (
        Crc16Params("CRC-16/ARC", 0x8005, 0x0000, True, True, 0x0000, 0xBB3D),
        Crc16Params("CRC-16/CMS", 0x8005, 0xFFFF, False, False, 0x0000, 0xAEE7),
        Crc16Params("CRC-16/GENIBUS", 0x1021, 0xFFFF, False, False, 0xFFFF, 0xD64E),
        Crc16Params("CRC-16/IBM-3740", 0x1021, 0xFFFF, False, False, 0x0000, 0x29B1),
        Crc16Params("CRC-16/IBM-SDLC", 0x1021, 0xFFFF, True, True, 0xFFFF, 0x906E),
        Crc16Params("CRC-16/KERMIT", 0x1021, 0x0000, True, True, 0x0000, 0x2189),
        Crc16Params("CRC-16/MCRF4XX", 0x1021, 0xFFFF, True, True, 0x0000, 0x6F91),
        Crc16Params("CRC-16/MODBUS", 0x8005, 0xFFFF, True, True, 0x0000, 0x4B37),
        Crc16Params("CRC-16/UMTS", 0x8005, 0x0000, False, False, 0x0000, 0xFEE8),
        Crc16Params("CRC-16/USB", 0x8005, 0xFFFF, True, True, 0xFFFF, 0xB4C8),
        Crc16Params("CRC-16/XMODEM", 0x1021, 0x0000, False, False, 0x0000, 0x31C3),
    )
})
