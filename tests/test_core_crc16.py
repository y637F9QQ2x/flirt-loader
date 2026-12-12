"""CRC-16 known-answer vectors and cross-checks.

Check values come from the RevEng "Catalogue of parametrised CRC algorithms"
(CRC of the ASCII string "123456789").  The FLIRT CRC is CRC-16/X-25 (=
CRC-16/IBM-SDLC) with its two bytes swapped (the value the open-source FLIRT
tools credited in the README compute as well); the oracle in
``_flirt_helpers`` derives it from ``binascii.crc_hqx`` independently of the
code under test.
"""

from __future__ import annotations

import random

import pytest

from _flirt_helpers import oracle_flirt_crc16, oracle_x25
from flirt_loader.core.crc16 import CATALOGUE, Crc16Params, crc16, crc16_x25, flirt_crc16

CHECK = b"123456789"


@pytest.mark.parametrize("name", sorted(CATALOGUE))
def test_catalogue_check_values(name):
    params = CATALOGUE[name]
    assert crc16(CHECK, params) == params.check


def test_catalogue_is_read_only():
    with pytest.raises(TypeError):
        CATALOGUE["X"] = CATALOGUE["CRC-16/ARC"]  # type: ignore[index]


def test_x25_check_value():
    assert crc16_x25(CHECK) == 0x906E == CATALOGUE["CRC-16/IBM-SDLC"].check


def test_flirt_crc16_check_value_is_byte_swapped_x25():
    assert flirt_crc16(CHECK) == 0x6E90


def test_flirt_crc16_is_not_the_msb_first_variants():
    # MSB-first CRC-16/IBM-3740 (poly 0x1021) and CRC-16/CMS (poly 0x8005) do not reproduce FLIRT CRCs.
    assert flirt_crc16(CHECK) != CATALOGUE["CRC-16/IBM-3740"].check
    assert flirt_crc16(CHECK) != CATALOGUE["CRC-16/CMS"].check


def test_empty_input():
    assert flirt_crc16(b"") == 0
    assert crc16_x25(b"") == 0x0000  # init 0xFFFF xor-out 0xFFFF
    assert crc16(b"", CATALOGUE["CRC-16/IBM-3740"]) == 0xFFFF


@pytest.mark.parametrize("data", [b"\x00", b"\xff", b"A", b"\x55\x8b\xec", bytes(range(256)), b"\x00" * 300])
def test_against_independent_oracle(data):
    assert crc16_x25(data) == oracle_x25(data)
    assert flirt_crc16(data) == oracle_flirt_crc16(data)


def test_oracle_itself_matches_the_catalogue():
    assert oracle_x25(CHECK) == 0x906E


def test_accepts_bytearray_and_memoryview():
    assert flirt_crc16(bytearray(CHECK)) == flirt_crc16(memoryview(CHECK)) == 0x6E90


@pytest.mark.parametrize("bad", ["123456789", None, 5, [1, 2]])
def test_rejects_non_bytes(bad):
    with pytest.raises(TypeError):
        flirt_crc16(bad)
    with pytest.raises(TypeError):
        crc16_x25(bad)
    with pytest.raises(TypeError):
        crc16(bad, CATALOGUE["CRC-16/ARC"])


def test_random_inputs_match_oracle_and_reference_engine():
    rng = random.Random(42)
    sdlc = CATALOGUE["CRC-16/IBM-SDLC"]
    for _ in range(2000):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
        expected = oracle_x25(data)
        assert crc16_x25(data) == expected
        assert crc16(data, sdlc) == expected
        assert flirt_crc16(data) == oracle_flirt_crc16(data)


def test_known_function_crc_block():
    # CRC block of the "_copy_bytes" fixture: bytes 32..41 of the function
    block = bytes.fromhex("45088945FC8B45100105")
    assert flirt_crc16(block) == oracle_flirt_crc16(block)


def test_custom_parameters():
    params = Crc16Params("custom", 0x1021, 0x1D0F, False, False, 0x0000, 0xE5CC)  # CRC-16/SPI-FUJITSU
    assert crc16(CHECK, params) == 0xE5CC
