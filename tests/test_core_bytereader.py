from __future__ import annotations

import random

import pytest

from flirt_loader.core.bytereader import ByteReader
from flirt_loader.core.bytewriter import ByteWriter, encode_max_2_bytes, encode_multiple_bytes
from flirt_loader.core.errors import EncodeError, ParseError


def test_fixed_width_reads():
    reader = ByteReader(bytes.fromhex("01 0203 0405 06070809 0a0b0c0d ff"))
    assert reader.u8() == 0x01
    assert reader.u16le() == 0x0302
    assert reader.u16be() == 0x0405
    assert reader.u32le() == 0x09080706
    assert reader.u32be() == 0x0A0B0C0D
    assert reader.peek_u8() == 0xFF
    assert reader.remaining == 1
    assert reader.read(1) == b"\xff"
    assert reader.at_end() and reader.remaining == 0 and reader.pos == reader.size == 14


def test_truncation_raises_parse_error_with_offset():
    reader = ByteReader(b"\x01\x02\x03")
    reader.u8()
    with pytest.raises(ParseError) as info:
        reader.u32le()
    assert info.value.offset == 1
    assert "truncated" in str(info.value) and "offset 0x1" in str(info.value)
    assert reader.pos == 1  # a failed read consumes nothing
    with pytest.raises(ParseError):
        reader.u32be()
    reader.read(2)
    for call in (reader.u8, reader.peek_u8, reader.u16le):
        with pytest.raises(ParseError):
            call()
    with pytest.raises(ParseError):
        reader.read(1)
    with pytest.raises(ParseError):
        reader.skip(1)


def test_negative_length():
    with pytest.raises(ParseError):
        ByteReader(b"abc").read(-1)


def test_rejects_non_bytes():
    with pytest.raises(TypeError):
        ByteReader("text")  # type: ignore[arg-type]


def test_accepts_bytes_like_and_copies():
    source = bytearray(b"\x05")
    reader = ByteReader(memoryview(source))
    source[0] = 9
    assert reader.u8() == 5


# Known answers derived from radare2's read_max_2_bytes / read_multiple_bytes.
MAX2 = [
    ("00", 0x00),
    ("7f", 0x7F),
    ("8080", 0x80),
    ("8100", 0x100),
    ("ffff", 0x7FFF),
    ("8005", 0x05),  # non-canonical two-byte form is accepted
]
MULTI = [
    ("00", 0),
    ("7f", 0x7F),
    ("8080", 0x80),
    ("bfff", 0x3FFF),
    ("c0004000", 0x4000),
    ("dfffffff", 0x1FFFFFFF),
    ("ff20000000", 0x20000000),
    ("ffffffffff", 0xFFFFFFFF),
    ("e012345678", 0x12345678),  # the low bits of the 111xxxxx prefix are ignored
]


@pytest.mark.parametrize("hex_text, value", MAX2)
def test_max_2_bytes_known_answers(hex_text, value):
    reader = ByteReader(bytes.fromhex(hex_text))
    assert reader.max_2_bytes() == value
    assert reader.at_end()


@pytest.mark.parametrize("hex_text, value", MULTI)
def test_multiple_bytes_known_answers(hex_text, value):
    reader = ByteReader(bytes.fromhex(hex_text))
    assert reader.multiple_bytes() == value
    assert reader.at_end()


@pytest.mark.parametrize("hex_text", ["", "80", "c0", "c00000", "ff", "ff000000"])
def test_multiple_bytes_truncated(hex_text):
    with pytest.raises(ParseError):
        ByteReader(bytes.fromhex(hex_text)).multiple_bytes()


@pytest.mark.parametrize("hex_text", ["", "80", "ff"])
def test_max_2_bytes_truncated(hex_text):
    with pytest.raises(ParseError):
        ByteReader(bytes.fromhex(hex_text)).max_2_bytes()


@pytest.mark.parametrize(
    "value, encoded",
    [(0, "00"), (0x7F, "7f"), (0x80, "8080"), (0x3FFF, "bfff"), (0x4000, "c0004000"),
     (0x1FFFFFFF, "dfffffff"), (0x20000000, "ff20000000"), (0xFFFFFFFF, "ffffffffff")],
)
def test_multiple_bytes_canonical_encoding(value, encoded):
    assert encode_multiple_bytes(value).hex() == encoded


@pytest.mark.parametrize("value, encoded", [(0, "00"), (0x7F, "7f"), (0x80, "8080"), (0x7FFF, "ffff")])
def test_max_2_bytes_canonical_encoding(value, encoded):
    assert encode_max_2_bytes(value).hex() == encoded


@pytest.mark.parametrize("value", [-1, 0x8000, 1 << 40, True, 1.5])
def test_max_2_bytes_range(value):
    with pytest.raises(EncodeError):
        encode_max_2_bytes(value)


@pytest.mark.parametrize("value", [-1, 1 << 32, False, "1"])
def test_multiple_bytes_range(value):
    with pytest.raises(EncodeError):
        encode_multiple_bytes(value)


def test_writer_fixed_width_and_ranges():
    writer = ByteWriter()
    writer.u8(1)
    writer.u16le(0x0302)
    writer.u16be(0x0405)
    writer.u32le(0x09080706)
    writer.max_2_bytes(0x100)
    writer.multiple_bytes(0x4000)
    writer.raw(b"zz")
    assert writer.getvalue().hex() == "01 0203 0405 06070809 8100 c0004000 7a7a".replace(" ", "")
    assert len(writer) == 17
    for call, value in ((writer.u8, 256), (writer.u16le, -1), (writer.u16be, 1 << 16), (writer.u32le, 1 << 32)):
        with pytest.raises(EncodeError):
            call(value)
    with pytest.raises(EncodeError):
        writer.u8(True)


def test_name_run():
    reader = ByteReader(b"_foo\x01rest")
    assert reader.name_run(16) == b"_foo"
    assert reader.u8() == 1
    reader = ByteReader(b"\x00")
    assert reader.name_run(16) == b""
    with pytest.raises(ParseError, match="unterminated"):
        ByteReader(b"abc").name_run(16)
    with pytest.raises(ParseError, match="longer than 3"):
        ByteReader(b"abcd\x00").name_run(3)
    assert ByteReader(b"abc\x00").name_run(3) == b"abc"


def test_varint_round_trip_random():
    rng = random.Random(42)
    for _ in range(2000):
        multi = rng.choice([rng.randrange(0x80), rng.randrange(0x4000), rng.randrange(1 << 29), rng.randrange(1 << 32)])
        short = rng.randrange(0x8000)
        data = encode_multiple_bytes(multi) + encode_max_2_bytes(short)
        reader = ByteReader(data)
        assert reader.multiple_bytes() == multi
        assert reader.max_2_bytes() == short
        assert reader.at_end()


def test_fuzz_reader_only_raises_parse_error():
    rng = random.Random(42)
    for _ in range(2000):
        reader = ByteReader(bytes(rng.randrange(256) for _ in range(rng.randrange(0, 12))))
        try:
            while True:
                getattr(reader, rng.choice(["u8", "u16le", "u16be", "u32le", "u32be", "max_2_bytes", "multiple_bytes"]))()
        except ParseError:
            pass
