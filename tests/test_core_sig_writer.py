from __future__ import annotations

import random

import pytest

from test_core_sig_parser import KAT_V5, KAT_V10, KAT_WIDE_NODE, hexbytes
from flirt_loader.core.arch import arch_name
from flirt_loader.core.constants import Feature
from flirt_loader.core.errors import EncodeError
from flirt_loader.core.pat_parser import PatternEntry, PublicName
from flirt_loader.core.sig_parser import parse_sig
from flirt_loader.core.sig_model import SigFile, SigHeader, SigModule, SigNode, SigPublic, SigReference, TailByte
from flirt_loader.core.sig_writer import build_sig, select_tail_bytes, sig_from_patterns, write_sig


@pytest.mark.parametrize("data", [KAT_V5, KAT_WIDE_NODE], ids=["v5", "wide-node"])
def test_hand_made_files_are_rewritten_byte_for_byte(data):
    assert write_sig(parse_sig(data)) == data


def test_v10_vector_is_rewritten_canonically():
    # the vector stores the last referenced-name length in the long form (00 03); the writer uses 03
    assert KAT_V10[-5:] == hexbytes("00 03 5F 78 79")
    rewritten = write_sig(parse_sig(KAT_V10))
    assert rewritten == KAT_V10[:-5] + hexbytes("03 5F 78 79")
    assert parse_sig(rewritten) == parse_sig(KAT_V10)


def _entry(leading, names, crc_len=0, crc16=0, total=0x40, tail=b"", tail_mask=None, refs=()):
    return PatternEntry(
        leading_bytes=leading,
        mask=b"\xff" * len(leading),
        crc16=crc16,
        crc_len=crc_len,
        total_len=total,
        publics=[PublicName(offset, name, local) for offset, name, local in names],
        ref_names=list(refs),
        tail=tail,
        tail_mask=tail_mask if tail_mask is not None else b"\xff" * len(tail),
    )


def sample_entries():
    base = bytes(range(32))
    other = bytes(range(32)[:4]) + bytes(range(100, 128))
    return [
        _entry(base, [(0, "_a", False)], crc_len=4, crc16=0x1111, tail=b"\x01\x02", refs=[(3, "_r1")]),
        _entry(base, [(0, "_b", False)], crc_len=4, crc16=0x1111, tail=b"\x01\x03"),
        _entry(base, [(0, "_c", False), (0x10, "_c2", True)], crc_len=0, crc16=0, total=0x40),
        _entry(other, [(0, "_d", False)], refs=[(-4, "_neg"), (8, "_pos")]),
        _entry(b"\xc3", [(0, "_ret", False)], total=1),
    ]


@pytest.mark.parametrize("version", range(5, 11))
@pytest.mark.parametrize("compress", [False, True])
def test_pattern_files_round_trip_in_every_version(version, compress):
    sig = sig_from_patterns(sample_entries(), version=version, compress=compress, library_name="lib")
    data = write_sig(sig)
    parsed = parse_sig(data)
    assert parsed == sig
    assert write_sig(parsed) == data
    assert parsed.compressed == compress
    assert parsed.module_count() == 5
    assert build_sig(sample_entries(), version=version, compress=compress, library_name="lib") == data


def test_sig_from_patterns_layout():
    sig = sig_from_patterns(sample_entries(), arch_id=13, file_types=0x800, os_types=2, app_types=0x104)
    header = sig.header
    assert sig.arch == "ARM" and header.arch_id == 13
    assert (header.file_types, header.os_types, header.app_types) == (0x800, 2, 0x104)
    assert (header.module_count, header.short_module_count, header.pattern_length, header.features) == (5, 5, 32, 0)
    shared, ret = sig.tree.children[0], sig.tree.children[1]
    assert shared.pattern == bytes(range(4))
    leaf = shared.children[0]
    assert leaf.pattern == bytes(range(4, 32))
    # sorted by CRC: the empty-CRC module first, then the two that share a CRC
    assert [m.publics[0].name for m in leaf.modules] == ["_c", "_a", "_b"]
    a, b = leaf.modules[1], leaf.modules[2]
    assert a.tail_bytes == [TailByte(1, 0x02)] and b.tail_bytes == [TailByte(1, 0x03)]
    assert leaf.modules[0].tail_bytes == []  # alone with its CRC: no tail bytes needed
    assert leaf.modules[0].publics[1] == SigPublic(0x10, "_c2", 0x02)
    assert ret.pattern == b"\xc3" + bytes(31) and ret.mask == b"\xff" + bytes(31)


def test_sig_from_patterns_drops_exact_duplicates():
    entries = sample_entries()
    sig = sig_from_patterns(entries + entries[:2])
    assert sig.module_count() == 5


def test_old_versions_keep_one_tail_byte_and_one_reference():
    sig = sig_from_patterns(sample_entries(), version=7)
    modules = {module.publics[0].name: module for module in sig.modules()}
    assert modules["_d"].references == [SigReference(-4, "_neg")]
    assert len(modules["_a"].tail_bytes) <= 1
    parse_sig(write_sig(sig))


def test_sig_from_patterns_rejects_bad_versions():
    with pytest.raises(EncodeError):
        sig_from_patterns([], version=4)
    with pytest.raises(EncodeError):
        sig_from_patterns([], version=11)


def test_empty_pattern_list():
    sig = sig_from_patterns([])
    assert sig.tree == SigNode() and parse_sig(write_sig(sig)) == sig


def test_select_tail_bytes():
    def entry(tail, mask=None):
        return _entry(b"\x00", [(0, "_x", False)], total=0x100, tail=tail, tail_mask=mask)

    assert select_tail_bytes([entry(b"\x01")], 5) == [[]]
    assert select_tail_bytes([entry(b"\x01"), entry(b"\x02")], 0) == [[], []]
    picked = select_tail_bytes([entry(b"\x00\x01\x05"), entry(b"\x00\x02\x05"), entry(b"\x00\x02\x06")], 5)
    assert picked == [
        [TailByte(1, 1), TailByte(2, 5)],
        [TailByte(1, 2), TailByte(2, 5)],
        [TailByte(1, 2), TailByte(2, 6)],
    ]
    # a wildcard is not a distinguishing value, and the limit caps the positions
    picked = select_tail_bytes([entry(b"\x01\x07", b"\x00\xff"), entry(b"\x02\x08")], 1)
    assert picked == [[TailByte(1, 7)], [TailByte(1, 8)]]
    # identical tails: nothing to pick
    assert select_tail_bytes([entry(b"\x09"), entry(b"\x09")], 3) == [[], []]
    # the scan limit bounds the positions considered
    assert select_tail_bytes([entry(b"\x00\x01"), entry(b"\x00\x02")], 3, scan_limit=1) == [[], []]
    # scanning stops once every module is distinguished, or once the limit is reached
    assert select_tail_bytes([entry(b"\x01\x05\x06"), entry(b"\x02\x07\x08")], 5) == [
        [TailByte(0, 1)], [TailByte(0, 2)]
    ]
    three = [entry(b"\x01\x01\x01"), entry(b"\x02\x02\x02"), entry(b"\x02\x03\x03")]
    assert select_tail_bytes(three, 1) == [[TailByte(0, 1)], [TailByte(0, 2)], [TailByte(0, 2)]]


def test_long_reference_names_use_the_escaped_length():
    name = "_" + "r" * 299
    module = SigModule(0, 0, 4, [SigPublic(0, "_f")], [], [SigReference(-2, name)])
    sig = SigFile(10, "386", SigNode(b"", b"", [SigNode(b"\x90", b"\xff", [], [module])], []))
    data = write_sig(sig)
    assert b"\x00\x81\x2d" + name.encode() + b"\x00" in data  # 0, packed32(301), name, NUL
    assert parse_sig(data) == sig


# ---------------------------------------------------------------------------
# write_sig validation
# ---------------------------------------------------------------------------


def _valid_sig(version=10):
    module = SigModule(1, 2, 3, [SigPublic(0, "_f")], [TailByte(0, 1)], [SigReference(4, "_r")])
    leaf = SigNode(b"\xaa\x00", b"\xff\x00", [], [module])
    return SigFile(version, "386", SigNode(b"", b"", [leaf], []))


def _leaf(sig):
    return sig.tree.children[0]


def _module(sig):
    return _leaf(sig).modules[0]


BREAKERS = [
    ("version", lambda s: setattr(s, "version", 11)),
    ("header version", lambda s: setattr(s.header, "version", 9)),
    ("arch name", lambda s: setattr(s, "arch", "ARM")),
    ("ctype", lambda s: setattr(s.header, "ctype", b"\x00")),
    ("library name", lambda s: setattr(s, "library_name", "x" * 256)),
    ("file types", lambda s: setattr(s.header, "file_types", 1 << 32)),
    ("features", lambda s: setattr(s.header, "features", 1 << 16)),
    ("arch id", lambda s: (setattr(s.header, "arch_id", 300), setattr(s, "arch", arch_name(300)))),
    ("root pattern", lambda s: setattr(s.tree, "pattern", b"\x00")),
    ("root mixed", lambda s: s.tree.modules.append(_module(s))),
    ("node mixed", lambda s: _leaf(s).children.append(SigNode(b"\x01", b"\xff", [], [_module(s)]))),
    ("node length 0", lambda s: (setattr(_leaf(s), "pattern", b""), setattr(_leaf(s), "mask", b""))),
    ("node length 65", lambda s: (setattr(_leaf(s), "pattern", b"\x00" * 65), setattr(_leaf(s), "mask", b"\x00" * 65))),
    ("mask length", lambda s: setattr(_leaf(s), "mask", b"\xff")),
    ("mask value", lambda s: setattr(_leaf(s), "mask", b"\xff\x01")),
    ("byte under wildcard", lambda s: setattr(_leaf(s), "pattern", b"\xaa\x01")),
    ("leaf without modules", lambda s: setattr(_leaf(s), "modules", [])),
    ("no publics", lambda s: setattr(_module(s), "publics", [])),
    ("unsorted publics", lambda s: _module(s).publics.insert(0, SigPublic(5, "_z"))),
    ("public offset 2**32", lambda s: setattr(_module(s), "publics", [SigPublic(1 << 32, "_z")])),
    ("public flags", lambda s: setattr(_module(s).publics[0], "flags", 0x20)),
    ("empty name", lambda s: setattr(_module(s).publics[0], "name", "")),
    ("control name", lambda s: setattr(_module(s).publics[0], "name", "a\nb")),
    ("long name", lambda s: setattr(_module(s).publics[0], "name", "x" * 20000)),
    ("crc_len", lambda s: setattr(_module(s), "crc_len", 256)),
    ("crc16", lambda s: setattr(_module(s), "crc16", 1 << 16)),
    ("module length", lambda s: setattr(_module(s), "length", 1 << 32)),
    ("negative length", lambda s: setattr(_module(s), "length", -1)),
    ("tail value", lambda s: setattr(_module(s), "tail_bytes", [TailByte(0, 256)])),
    ("tail count", lambda s: setattr(_module(s), "tail_bytes", [TailByte(0, 0)] * 256)),
    ("reference count", lambda s: setattr(_module(s), "references", [SigReference(0, "_r")] * 256)),
    ("reference name", lambda s: setattr(_module(s), "references", [SigReference(0, "a\x00b")])),
    ("reference offset", lambda s: setattr(_module(s), "references", [SigReference(1.5, "_r")])),
    ("depth", lambda s: setattr(s, "tree", _deep_tree(_module(s)))),
    ("surrogate name", lambda s: setattr(_module(s).publics[0], "name", "_bad\udcff")),
    ("surrogate library", lambda s: setattr(s, "library_name", "\ud800")),
    ("library type", lambda s: setattr(s, "library_name", b"lib")),
    ("name type", lambda s: setattr(_module(s).publics[0], "name", 5)),
]


def _deep_tree(module):
    node = SigNode(b"\x01" * 64, b"\xff" * 64, [], [module])
    for _ in range(2):
        node = SigNode(b"\x01" * 64, b"\xff" * 64, [node], [])
    return SigNode(b"", b"", [node], [])


@pytest.mark.parametrize("what, breaker", BREAKERS, ids=[item[0] for item in BREAKERS])
def test_write_rejects_unrepresentable_models(what, breaker):
    sig = _valid_sig()
    write_sig(sig)  # valid before the change
    breaker(sig)
    with pytest.raises(EncodeError):
        write_sig(sig)


@pytest.mark.parametrize(
    "what, breaker",
    [
        ("module_count", lambda s: setattr(s.header, "module_count", 1)),
        ("pattern_length", lambda s: setattr(s.header, "pattern_length", 32)),
        ("reserved", lambda s: setattr(s.header, "reserved", 1)),
        ("two tails", lambda s: setattr(_module(s), "tail_bytes", [TailByte(0, 0), TailByte(1, 1)])),
        ("two references", lambda s: setattr(_module(s), "references", [SigReference(0, "_a")] * 2)),
        ("offset beyond 0x7fff", lambda s: setattr(_module(s), "length", 0x8000)),
    ],
)
def test_write_rejects_fields_old_versions_cannot_hold(what, breaker):
    sig = _valid_sig(version=5)
    write_sig(sig)
    breaker(sig)
    with pytest.raises(EncodeError):
        write_sig(sig)


# ---------------------------------------------------------------------------
# random model round trips
# ---------------------------------------------------------------------------

_NAME_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@?$<>:~ \x7fé\u540d😀"


def _name(rng):
    return rng.choice("_?a") + "".join(rng.choice(_NAME_CHARS) for _ in range(rng.randrange(0, 10)))


def _module_for(rng, version):
    wide = version >= 9
    max_value = 0xFFFFFFFF if wide else 0x7FFF
    limit = 255 if version >= 8 else 1
    offset = 0
    publics = []
    for _ in range(rng.randrange(1, 4)):
        offset += rng.choice([0, rng.randrange(0, 0x80), rng.randrange(0, max_value + 1) // 4])
        if offset > 0xFFFFFFFF:
            break
        flags = rng.choice([0, 0, rng.randrange(1, 0x20)])
        publics.append(SigPublic(offset, _name(rng), flags))
    tails = [TailByte(rng.randrange(0, max_value + 1), rng.randrange(256)) for _ in range(rng.randrange(0, min(limit, 3) + 1))]
    refs = [SigReference(rng.randrange(-max_value, max_value + 1), _name(rng)) for _ in range(rng.randrange(0, min(limit, 3) + 1))]
    return SigModule(rng.randrange(256), rng.randrange(0x10000), rng.randrange(0, max_value + 1), publics, tails, refs)


def _node_for(rng, budget, version, depth=0):
    length = rng.randrange(1, min(64, budget) + 1)
    mask = bytes(rng.choice((0, 0xFF)) for _ in range(length))
    pattern = bytes(rng.randrange(256) if keep else 0 for keep in mask)
    remaining = budget - length
    if remaining == 0 or depth > 4 or rng.random() < 0.4:
        return SigNode(pattern, mask, [], [_module_for(rng, version) for _ in range(rng.randrange(1, 4))])
    return SigNode(pattern, mask, [_node_for(rng, remaining, version, depth + 1) for _ in range(rng.randrange(1, 3))], [])


def random_sig(rng):
    version = rng.randrange(5, 11)
    shape = rng.random()
    if shape < 0.05:
        tree = SigNode()
    elif shape < 0.1:
        tree = SigNode(b"", b"", [], [_module_for(rng, version)])
    else:
        tree = SigNode(b"", b"", [_node_for(rng, rng.randrange(1, 129), version) for _ in range(rng.randrange(1, 4))], [])
    arch_id = rng.randrange(256)
    header = SigHeader(
        version=version,
        arch_id=arch_id,
        file_types=rng.randrange(1 << 32),
        os_types=rng.randrange(1 << 16),
        app_types=rng.randrange(1 << 16),
        features=rng.randrange(1 << 16),
        short_module_count=rng.randrange(1 << 16),
        header_crc=rng.randrange(1 << 16),
        ctype=bytes(rng.randrange(256) for _ in range(12)),
        ctype_checksum=rng.randrange(1 << 16),
        module_count=rng.randrange(1 << 32) if version >= 6 else 0,
        pattern_length=rng.randrange(1 << 16) if version >= 8 else 0,
        reserved=rng.randrange(1 << 16) if version >= 10 else 0,
    )
    library = "".join(rng.choice(_NAME_CHARS) for _ in range(rng.randrange(0, 40)))
    return SigFile(version, arch_name(arch_id), tree, header, library)


def test_random_models_round_trip():
    rng = random.Random(42)
    compressed = 0
    for _ in range(2000):
        sig = random_sig(rng)
        data = write_sig(sig)
        parsed = parse_sig(data)
        assert parsed == sig
        assert write_sig(parsed) == data
        compressed += bool(sig.header.features & Feature.COMPRESSED)
    assert 500 < compressed < 1500  # both paths were exercised
