"""The byte writer and the FLIRT variable-length encoders (checked against the bounds-checked reader)."""

from __future__ import annotations

import pytest

from flirt_loader.core.bytereader import ByteReader
from flirt_loader.core.bytewriter import ByteWriter, encode_packed15, encode_packed32
from flirt_loader.core.errors import EncodeError


@pytest.mark.parametrize("value, encoded", [
    (0, b"\x00"), (0x7F, b"\x7f"), (0x80, b"\x80\x80"), (0x1234, b"\x92\x34"), (0x7FFF, b"\xff\xff"),
])
def test_packed15(value, encoded):
    assert encode_packed15(value) == encoded
    assert ByteReader(encoded).packed15() == value


@pytest.mark.parametrize("value, encoded", [
    (0, b"\x00"), (0x7F, b"\x7f"), (0x80, b"\x80\x80"), (0x3FFF, b"\xbf\xff"), (0x4000, b"\xc0\x00\x40\x00"),
    (0x1FFFFFFF, b"\xdf\xff\xff\xff"), (0x20000000, b"\xff\x20\x00\x00\x00"), (0xFFFFFFFF, b"\xff\xff\xff\xff\xff"),
])
def test_packed32(value, encoded):
    assert encode_packed32(value) == encoded
    assert ByteReader(encoded).packed32() == value


@pytest.mark.parametrize("value", [-1, 0x8000, True, 1.0, "1"])
def test_packed15_range(value):
    with pytest.raises(EncodeError, match="packed15"):
        encode_packed15(value)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [-1, 1 << 32, False, None])
def test_packed32_range(value):
    with pytest.raises(EncodeError, match="packed32"):
        encode_packed32(value)  # type: ignore[arg-type]


def test_writer_round_trip():
    writer = ByteWriter()
    writer.raw(b"IDASGN")
    writer.u8(10)
    writer.u16le(0x1234)
    writer.u16be(0x1234)
    writer.u32le(0xDEADBEEF)
    writer.packed15(0x123)
    writer.packed32(0x123456)
    data = writer.getvalue()
    assert len(writer) == len(data) == 6 + 1 + 2 + 2 + 4 + 2 + 4
    reader = ByteReader(data)
    assert reader.read(6) == b"IDASGN" and reader.u8() == 10
    assert (reader.u16le(), reader.u16be(), reader.u32le()) == (0x1234, 0x1234, 0xDEADBEEF)
    assert (reader.packed15(), reader.packed32()) == (0x123, 0x123456)
    assert reader.at_end()


@pytest.mark.parametrize("method, value", [("u8", 256), ("u8", -1), ("u16le", 1 << 16), ("u16be", True),
                                           ("u32le", 1 << 32), ("u32le", "1")])
def test_writer_rejects_values_that_do_not_fit(method, value):
    writer = ByteWriter()
    with pytest.raises(EncodeError, match="does not fit"):
        getattr(writer, method)(value)
    assert writer.getvalue() == b""  # nothing was written
