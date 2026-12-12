"""``.sig`` parser tests built on hand-assembled files.

The byte strings below are synthetic: assembled by hand from the publicly
described layout (summarised in ``flirt_loader/core/sig_parser.py``), with
made-up names, and not produced by this package's writer.
"""

from __future__ import annotations

import struct
import zlib

import pytest

from _flirt_helpers import oracle_flirt_crc16
from flirt_loader.core.errors import ParseError
from flirt_loader.core.sig_parser import (
    SigFile,
    SigHeader,
    SigLimits,
    SigModule,
    SigNode,
    SigPublic,
    SigReference,
    TailByte,
    decode_name,
    is_sig,
    iter_modules,
    iter_nodes,
    parse_sig,
    parse_sig_header,
)


def hexbytes(text: str) -> bytes:
    return bytes.fromhex("".join(text.split()))


KAT_V10_HEADER = hexbytes("""
    49 44 41 53 47 4E   0A   00   00 08 00 00   02 00   04 01   00 00   04 00   34 12
    01 01 01 01 01 01 01 01 01 01 01 01   07   CD AB   04 00 00 00   20 00   07 00
    74 65 73 74 6C 69 62
""")

KAT_V10_TREE = hexbytes("""
    02
    04 01 55 8B EC
    01
    1C C3 00 00 00 10 11 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F 20 21 22 23 24 25 26 27 28 29 2A 2B
    00
    05 EC 22
    40 00 5F 61 6C 70 68 61 0A 01 03 90
    81 23 00 02 5F 62 65 74 61 01 10 5F 62 65 74 61 32 14
        02 07 07 5F 68 65 6C 70 65 72 0C 05 5F 6E 65 67 00
    00 00 00
    20 00 08 5F 67 61 6D 6D 61 00
    20 00 60 61 62 63 64 65 66 67 68 69 6A 6B 6C 6D 6E 6F 70 71 72 73 74 75 76 77 78 79 7A 7B 7C 7D 7E 7F
    00
    02 90 56
    C0 00 7F FF 00 5F 64 65 6C 74 61 04 01 C0 00 40 00 00 03 5F 78 79
""")

KAT_V10 = KAT_V10_HEADER + KAT_V10_TREE

A1_PATTERN = bytes([0x10, 0x11, 0, 0] + list(range(0x14, 0x2C)))
A1_MASK = b"\xff\xff\x00\x00" + b"\xff" * 24


def expected_v10_tree() -> SigNode:
    alpha = SigModule(5, 0xEC22, 0x40, [SigPublic(0, "_alpha")], [TailByte(3, 0x90)], [])
    beta = SigModule(
        5, 0xEC22, 0x123, [SigPublic(0, "_beta", 0x02), SigPublic(0x10, "_beta2")], [],
        [SigReference(7, "_helper"), SigReference(-12, "_neg")],
    )
    gamma = SigModule(0, 0, 0x20, [SigPublic(0, "_gamma", 0x08)], [], [])
    delta = SigModule(2, 0x9056, 0x7FFF, [SigPublic(0, "_delta")], [], [SigReference(0x4000, "_xy")])
    a1 = SigNode(A1_PATTERN, A1_MASK, [], [alpha, beta, gamma])
    a = SigNode(b"\x55\x8b\xec\x00", b"\xff\xff\xff\x00", [a1], [])
    b = SigNode(bytes(range(0x60, 0x80)), b"\xff" * 32, [], [delta])
    return SigNode(b"", b"", [a, b], [])


def test_crc_values_in_the_vector():
    assert oracle_flirt_crc16(bytes.fromhex("0102030405")) == 0xEC22
    assert oracle_flirt_crc16(bytes.fromhex("AABB")) == 0x9056


def test_v10_header():
    header, name, offset = parse_sig_header(KAT_V10)
    assert offset == len(KAT_V10_HEADER)
    assert name == "testlib"
    assert header == SigHeader(
        version=10, arch_id=0, file_types=0x800, os_types=2, app_types=0x104, features=0,
        short_module_count=4, header_crc=0x1234, ctype=b"\x01" * 12, ctype_checksum=0xABCD,
        module_count=4, pattern_length=32, reserved=7,
    )
    assert not header.compressed


def test_v10_tree():
    sig = parse_sig(KAT_V10)
    assert isinstance(sig, SigFile)
    assert (sig.version, sig.arch, sig.arch_id, sig.library_name) == (10, "386", 0, "testlib")
    assert sig.tree == expected_v10_tree()
    assert sig.module_count() == 4
    assert [module.publics[0].name for module in sig.modules()] == ["_alpha", "_beta", "_gamma", "_delta"]
    beta = sig.tree.children[0].children[0].modules[1]
    assert beta.publics[0].local and not beta.publics[0].collision
    gamma = sig.tree.children[0].children[0].modules[2]
    assert gamma.publics[0].collision and not gamma.publics[0].local


def test_iterators_report_depths():
    sig = parse_sig(KAT_V10)
    depths = [(len(node.pattern), depth) for node, depth in iter_nodes(sig.tree)]
    assert depths == [(0, 0), (4, 4), (28, 32), (32, 32)]
    assert [(module.publics[0].name, depth) for module, depth in iter_modules(sig.tree)] == [
        ("_alpha", 32), ("_beta", 32), ("_gamma", 32), ("_delta", 32)
    ]
    assert sig.tree.children[0].children[0].is_leaf and not sig.tree.is_leaf
    assert sig.tree.children[1].length == 32


KAT_V5 = hexbytes("""
    49 44 41 53 47 4E   05   0D   00 00 04 00   10 00   00 02   00 00   01 00   00 00
    00 00 00 00 00 00 00 00 00 00 00 00   00   00 00
    01
    08 00 FD 7B BF A9 FD 03 00 91
    00
    00 00 00
    81 00   00 5F 61 72 6D 06   04 C3   82 00 04 5F 72 65 66
""")


def test_v5_uses_short_offsets_and_single_tail_and_reference():
    sig = parse_sig(KAT_V5)
    assert (sig.version, sig.arch, sig.library_name) == (5, "ARM", "")
    header = sig.header
    assert (header.file_types, header.os_types, header.app_types) == (0x40000, 0x10, 0x200)
    assert (header.module_count, header.pattern_length, header.reserved) == (0, 0, 0)
    (node,) = sig.tree.children
    assert node.pattern == bytes.fromhex("FD7BBFA9FD030091") and node.mask == b"\xff" * 8
    assert node.modules == [
        SigModule(0, 0, 0x100, [SigPublic(0, "_arm")], [TailByte(4, 0xC3)], [SigReference(0x200, "_ref")])
    ]


KAT_WIDE_NODE = hexbytes("""
    49 44 41 53 47 4E   09   00   00 00 00 00   00 00   00 00   00 00   01 00   00 00
    00 00 00 00 00 00 00 00 00 00 00 00   00   00 00   01 00 00 00   20 00
    01
    28 80 80 01
    01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F 20
    21 22 23 24 25 26
    00
    00 00 00
    28 00 5F 77 69 64 65 00
""")


def test_node_longer_than_32_bytes_uses_a_split_mask():
    sig = parse_sig(KAT_WIDE_NODE)
    (node,) = sig.tree.children
    assert node.pattern == b"\x00" + bytes(range(1, 0x27)) + b"\x00"
    assert node.mask == b"\x00" + b"\xff" * 38 + b"\x00"
    assert node.modules[0].publics == [SigPublic(0, "_wide")]


SIMPLE_TREE = hexbytes("""
    01
    20 00 40 41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F 50 51 52 53 54 55 56 57 58 59 5A 5B 5C 5D 5E 5F
    00
    00 00 00
    20 00 5F 73 69 6D 70 6C 65 00
""")


def simple_file(version: int, body: bytes, features: int = 0) -> bytes:
    header = b"IDASGN" + struct.pack("<BBIHHHHH", version, 0, 0, 0, 0, features, 1, 0) + bytes(12)
    header += struct.pack("<BH", 0, 0)
    if version >= 6:
        header += struct.pack("<I", 1)
    if version >= 8:
        header += struct.pack("<H", 32)
    if version >= 10:
        header += struct.pack("<H", 0)
    return header + body


def raw_deflate(data: bytes) -> bytes:
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


@pytest.mark.parametrize("version", range(5, 11))
@pytest.mark.parametrize("compression", ["none", "zlib", "raw"])
def test_every_version_and_compression(version, compression):
    if compression == "none":
        data = simple_file(version, SIMPLE_TREE)
    elif compression == "zlib":
        data = simple_file(version, zlib.compress(SIMPLE_TREE), features=0x10)
    else:
        data = simple_file(version, raw_deflate(SIMPLE_TREE), features=0x10)
    sig = parse_sig(data)
    assert sig.version == version
    assert sig.compressed == (compression != "none")
    (node,) = sig.tree.children
    assert node.pattern == bytes(range(0x40, 0x60))
    assert node.modules == [SigModule(0, 0, 0x20, [SigPublic(0, "_simple")], [], [])]


def test_compressed_data_with_trailing_garbage_after_the_stream():
    parse_sig(simple_file(10, zlib.compress(SIMPLE_TREE) + b"trailing", features=0x10))


def test_empty_and_root_leaf_trees():
    empty = parse_sig(simple_file(10, b"\x00"))
    assert empty.tree == SigNode() and empty.module_count() == 0
    root_leaf = parse_sig(simple_file(10, hexbytes("00 00 00 00 05 00 5F 72 00")))
    assert root_leaf.tree.modules == [SigModule(0, 0, 5, [SigPublic(0, "_r")], [], [])]


def test_trailing_data_after_the_tree_is_ignored():
    sig = parse_sig(KAT_V10 + b"\xde\xad")
    assert sig.tree == expected_v10_tree()


def test_is_sig_and_decode_name():
    assert is_sig(KAT_V10) and not is_sig(b"IDASG") and not is_sig(b"")
    assert decode_name(b"_caf\xc3\xa9") == "_café"
    assert decode_name(b"_caf\xe9") == "_café"  # Latin-1 fallback


@pytest.mark.parametrize("data", [b"", b"IDASG", b"XDASGN" + KAT_V10[6:], b"idasgn" + KAT_V10[6:]])
def test_bad_magic(data):
    with pytest.raises(ParseError, match="IDASGN"):
        parse_sig(data)


@pytest.mark.parametrize("version", [0, 4, 11, 255])
def test_unsupported_versions(version):
    data = bytearray(KAT_V10)
    data[6] = version
    with pytest.raises(ParseError, match="unsupported signature version"):
        parse_sig(bytes(data))


def test_every_truncation_is_rejected():
    for length in range(len(KAT_V10)):
        with pytest.raises(ParseError):
            parse_sig(KAT_V10[:length])
    for length in range(len(KAT_V5)):
        with pytest.raises(ParseError):
            parse_sig(KAT_V5[:length])


@pytest.mark.parametrize("node_length", [0x00, 0x41, 0xFF])
def test_invalid_node_lengths(node_length):
    with pytest.raises(ParseError, match="invalid node length"):
        parse_sig(simple_file(10, bytes([0x01, node_length]) + SIMPLE_TREE[2:]))


def test_absurd_child_counts():
    with pytest.raises(ParseError, match="children"):
        parse_sig(simple_file(10, hexbytes("FF FF FF FF FF") + SIMPLE_TREE[1:]))
    with pytest.raises(ParseError, match="children"):
        parse_sig(simple_file(10, b"\x40" + SIMPLE_TREE[1:]))


def test_variant_mask_bits_beyond_the_node_are_ignored():
    sig = parse_sig(simple_file(10, hexbytes("01 02 7C AA BB 00 00 00 00 02 00 5F 66 00")))
    (node,) = sig.tree.children
    assert node.pattern == b"\xaa\xbb" and node.mask == b"\xff\xff"


def test_bad_compressed_streams():
    with pytest.raises(ParseError, match="cannot decompress"):
        parse_sig(simple_file(10, b"\x78\x9c" + b"\xff" * 20, features=0x10))
    with pytest.raises(ParseError, match="truncated"):
        parse_sig(simple_file(10, zlib.compress(SIMPLE_TREE)[:-6], features=0x10))
    with pytest.raises(ParseError, match="cannot decompress"):
        parse_sig(simple_file(10, b"", features=0x10))


def test_decompression_limit():
    bomb = zlib.compress(b"\x00" * 100_000)
    with pytest.raises(ParseError, match="exceeds 1000 bytes"):
        parse_sig(simple_file(10, bomb, features=0x10), limits=SigLimits(max_decompressed=1000))


def test_input_limit():
    with pytest.raises(ParseError, match="limit"):
        parse_sig(KAT_V10, limits=SigLimits(max_input=10))


def test_node_and_module_limits():
    with pytest.raises(ParseError, match="tree nodes"):
        parse_sig(KAT_V10, limits=SigLimits(max_nodes=2))
    with pytest.raises(ParseError, match="modules"):
        parse_sig(KAT_V10, limits=SigLimits(max_modules=3))
    with pytest.raises(ParseError, match="deeper"):
        parse_sig(KAT_V10, limits=SigLimits(max_depth=31))
    with pytest.raises(ParseError, match="names in one module"):
        parse_sig(KAT_V10, limits=SigLimits(max_publics_per_module=1))
    with pytest.raises(ParseError, match="longer than 5 bytes"):
        parse_sig(KAT_V10, limits=SigLimits(max_name_length=5))


def test_file_wide_limits():
    with pytest.raises(ParseError, match="public names in the file"):
        parse_sig(KAT_V10, limits=SigLimits(max_publics_total=1))
    with pytest.raises(ParseError, match="references in the file"):
        parse_sig(KAT_V10, limits=SigLimits(max_references_total=0))
    with pytest.raises(ParseError, match="tail bytes in the file"):
        parse_sig(KAT_V10, limits=SigLimits(max_tail_bytes_total=0))
    # the KAT file holds 5 public names, 3 references and 1 tail byte: exactly those totals are accepted
    exact = SigLimits(max_publics_total=5, max_references_total=3, max_tail_bytes_total=1)
    assert parse_sig(KAT_V10, limits=exact).tree == expected_v10_tree()
    # versions before 8 count one tail byte and one reference per module (no count byte)
    with pytest.raises(ParseError, match="tail bytes in the file"):
        parse_sig(KAT_V5, limits=SigLimits(max_tail_bytes_total=0))
    with pytest.raises(ParseError, match="references in the file"):
        parse_sig(KAT_V5, limits=SigLimits(max_references_total=0))


def test_compressed_leaf_of_many_tiny_names_hits_the_total_limit():
    """3 bytes per public name: a small compressed tree would expand into millions of names without the cap."""
    publics = bytes.fromhex("00 41 01") * 999 + bytes.fromhex("00 41 00")
    body = bytes.fromhex("00 00 00 00 05") + publics  # root leaf: crc_len 0, crc16 0, module length 5
    data = simple_file(10, zlib.compress(body), features=0x10)
    assert len(parse_sig(data).tree.modules[0].publics) == 1000
    with pytest.raises(ParseError, match="more than 100 public names in the file"):
        parse_sig(data, limits=SigLimits(max_publics_total=100))


def test_reference_name_length_checks():
    base = "01 02 00 AA BB 00 00 00 00 02 00 5F 66 04 01 00"
    with pytest.raises(ParseError, match="referenced-name length"):
        parse_sig(simple_file(10, hexbytes(base + " 00 00")))
    with pytest.raises(ParseError, match="referenced-name length"):
        parse_sig(simple_file(10, hexbytes(base + " 00 FF 00 01 00 00")))
    with pytest.raises(ParseError, match="truncated"):
        parse_sig(simple_file(10, hexbytes(base + " 05 5F 61")))


def test_public_offset_overflow():
    body = hexbytes("01 02 00 AA BB 00 00 00 00 02 FF FF FF FF FF 5F 61 01 FF FF FF FF FF 5F 62 00")
    with pytest.raises(ParseError, match="32 bits"):
        parse_sig(simple_file(10, body))


def test_empty_public_name_is_accepted():
    sig = parse_sig(simple_file(10, hexbytes("01 02 00 AA BB 00 00 00 00 02 00 02 00")))
    assert sig.tree.children[0].modules[0].publics == [SigPublic(0, "", 2)]


def test_parse_rejects_non_bytes():
    with pytest.raises(TypeError):
        parse_sig("IDASGN")  # type: ignore[arg-type]


def test_sigfile_construction_helpers():
    sig = SigFile(9, "ARM", SigNode())
    assert sig.header.arch_id == 13 and sig.header.version == 9
    sig = SigFile(10, "", SigNode(), SigHeader(version=10, arch_id=12))
    assert sig.arch == "MIPS"
    with pytest.raises(ValueError):
        SigFile(9, "", SigNode(), SigHeader(version=10))
