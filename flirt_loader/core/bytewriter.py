"""Append-only byte buffer with range-checked integer encoders (inverse of ByteReader)."""

from __future__ import annotations

from .errors import EncodeError

__all__ = ["ByteWriter", "encode_max_2_bytes", "encode_multiple_bytes"]


def encode_max_2_bytes(value: int) -> bytes:
    """Shortest ``max_2_bytes`` encoding of ``value`` (0..0x7FFF)."""
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0x7FFF:
        raise EncodeError(f"value {value!r} does not fit a FLIRT max_2_bytes field (0..0x7FFF)")
    if value < 0x80:
        return bytes((value,))
    return bytes((0x80 | (value >> 8), value & 0xFF))


def encode_multiple_bytes(value: int) -> bytes:
    """Shortest ``multiple_bytes`` encoding of ``value`` (0..0xFFFFFFFF)."""
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFFFFFF:
        raise EncodeError(f"value {value!r} does not fit a FLIRT multiple_bytes field (0..0xFFFFFFFF)")
    if value < 0x80:
        return bytes((value,))
    if value < 0x4000:
        return bytes((0x80 | (value >> 8), value & 0xFF))
    if value < 0x20000000:
        return bytes((0xC0 | (value >> 24), (value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF))
    return b"\xff" + value.to_bytes(4, "big")


class ByteWriter:
    """Collects encoded output; every method validates its argument's range."""

    __slots__ = ("_out",)

    def __init__(self) -> None:
        self._out = bytearray()

    def __len__(self) -> int:
        return len(self._out)

    def getvalue(self) -> bytes:
        return bytes(self._out)

    def raw(self, data: bytes) -> None:
        self._out += data

    def _uint(self, value: int, width: int, order: str, what: str) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < (1 << (8 * width)):
            raise EncodeError(f"{what} {value!r} does not fit {width} byte(s)")
        self._out += value.to_bytes(width, order)  # type: ignore[arg-type]

    def u8(self, value: int, what: str = "byte") -> None:
        self._uint(value, 1, "little", what)

    def u16le(self, value: int, what: str = "16-bit field") -> None:
        self._uint(value, 2, "little", what)

    def u16be(self, value: int, what: str = "16-bit field") -> None:
        self._uint(value, 2, "big", what)

    def u32le(self, value: int, what: str = "32-bit field") -> None:
        self._uint(value, 4, "little", what)

    def max_2_bytes(self, value: int) -> None:
        self._out += encode_max_2_bytes(value)

    def multiple_bytes(self, value: int) -> None:
        self._out += encode_multiple_bytes(value)
