from __future__ import annotations

import pytest

from flirt_loader.core.arch import IDA_ARCHITECTURES, arch_compatible, arch_name, ida_arch_for
from flirt_loader.core.constants import (
    APP_TYPES,
    FEATURES,
    FILE_TYPES,
    OS_TYPES,
    Feature,
    FunctionFlag,
    ParseFlag,
    describe_flags,
)


def test_known_processor_ids():
    # PLFM_* values from the IDA SDK
    assert (arch_name(0), arch_name(7), arch_name(12), arch_name(13), arch_name(15)) == ("386", "68K", "MIPS", "ARM", "PPC")
    assert arch_name(60) == "DALVIK"
    assert (arch_name(61), arch_name(70), arch_name(71), arch_name(72), arch_name(75)) == (
        "65C816", "S390", "XTENSA", "RISCV", "WASM"
    )
    assert arch_name(76) == "unknown(76)" and arch_name(200) == "unknown(200)"
    assert sorted(IDA_ARCHITECTURES) == list(range(76))


@pytest.mark.parametrize(
    "bn_name, plfm",
    [("x86", 0), ("x86_64", 0), ("aarch64", 13), ("thumb2", 13), ("armv7", 13), ("mipsel32", 12), ("ppc64", 15),
     ("X86_64", 0), ("rv32gc", 72), ("rv64gc", 72), ("RV64GC", 72), ("xtensa", 71), ("z80", None), ("", None),
     (None, None)],
)
def test_binary_ninja_architectures(bn_name, plfm):
    assert ida_arch_for(bn_name) == plfm


def test_compatibility():
    assert arch_compatible(0, "x86_64") is True
    assert arch_compatible(13, "x86") is False
    assert arch_compatible(None, "x86") is None
    assert arch_compatible(0, "unknown-arch") is None
    assert arch_compatible(0, None) is None
    assert arch_compatible(72, "rv64gc") is True and arch_compatible(72, "aarch64") is False


def test_flag_values():
    assert Feature.COMPRESSED == 0x10 and Feature.STARTUP == 0x01
    assert (ParseFlag.MORE_PUBLIC_NAMES, ParseFlag.READ_TAIL_BYTES, ParseFlag.READ_REFERENCED_FUNCTIONS,
            ParseFlag.MORE_MODULES_WITH_SAME_CRC, ParseFlag.MORE_MODULES) == (1, 2, 4, 8, 0x10)
    assert (FunctionFlag.LOCAL, FunctionFlag.UNRESOLVED_COLLISION) == (2, 8)


def test_describe_flags():
    assert describe_flags(0x800 | 0x40000, FILE_TYPES) == ["PE", "ELF"]
    assert describe_flags(0x02 | 0x10, OS_TYPES) == ["Windows", "Unix"]
    assert describe_flags(0x0104, APP_TYPES) == ["EXE", "32-bit"]
    assert describe_flags(0x10, FEATURES) == ["compressed"]
    assert describe_flags(0x80000000, FILE_TYPES) == ["0x80000000"]
    assert describe_flags(0, FILE_TYPES) == []
    assert describe_flags(-1, FILE_TYPES) == []
