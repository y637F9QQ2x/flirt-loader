"""A fake Binary Ninja view holding the known functions, shared by the adapter and plugin tests."""

from __future__ import annotations

import binaryninja as bn

from _flirt_helpers import KNOWN_FUNCTIONS

BASE = 0x401000
STRLEN_AT = 0x401000
WRAPPER_AT = 0x401020
COPY_AT = 0x401040
NOISE_AT = 0x401100
NAMED_AT = 0x401200
HELPER_AT = 0x401300
IMPORT_AT = 0x401400
COUNTER_AT = 0x402000
SIZE = 0x1100

STRLEN, WRAPPER, COPY = (item["code"] for item in KNOWN_FUNCTIONS)

# instruction boundaries (start, length) of the wrapper, used to resolve its call reference
WRAPPER_INSTRUCTIONS = [(WRAPPER_AT + offset, length) for offset, length in
                        ((0, 1), (1, 2), (3, 3), (6, 5), (11, 3), (14, 1), (15, 1))]
COPY_INSTRUCTIONS = [(COPY_AT + 40, 6)]


def build_view(helper_name: str = "_helper", counter_name: str = "_total_copied") -> bn.BinaryView:
    data = bytearray(b"\xcc" * SIZE)

    def put(address: int, code: bytes) -> None:
        data[address - BASE:address - BASE + len(code)] = code

    put(STRLEN_AT, STRLEN)
    wrapper = bytearray(WRAPPER)
    wrapper[7:11] = (HELPER_AT - (WRAPPER_AT + 11)).to_bytes(4, "little", signed=True)  # real call target
    put(WRAPPER_AT, bytes(wrapper))
    copy = bytearray(COPY)
    copy[42:46] = COUNTER_AT.to_bytes(4, "little")
    put(COPY_AT, bytes(copy))
    put(NOISE_AT, bytes(range(64)))
    put(NAMED_AT, STRLEN)  # same code as strlen, but the user already named it
    put(HELPER_AT, b"\x33\xc0\xc3")
    bv = bn.BinaryView(bytes(data), start=BASE, filename="sample.exe", arch="x86")
    bv.add_function(STRLEN_AT)
    bv.add_function(WRAPPER_AT, instructions=WRAPPER_INSTRUCTIONS)
    bv.add_function(COPY_AT, instructions=COPY_INSTRUCTIONS)
    bv.add_function(NOISE_AT)
    bv.add_function(NAMED_AT, "main", auto=False)
    bv.add_function(HELPER_AT, helper_name if helper_name else None)
    bv.add_function(IMPORT_AT)
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.ImportedFunctionSymbol, IMPORT_AT, "ExitProcess"))
    if counter_name:
        bv.define_auto_symbol(bn.Symbol(bn.SymbolType.DataSymbol, COUNTER_AT, counter_name))
    bv.add_code_ref(WRAPPER_AT + 6, HELPER_AT)
    bv.add_data_ref(COPY_AT + 40, COUNTER_AT)
    return bv
