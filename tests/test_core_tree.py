from __future__ import annotations

import pytest

from flirt_loader.core.pat_parser import PatternEntry, PublicName
from flirt_loader.core.sig_model import SigModule, SigNode, SigPublic, SigReference, TailByte, iter_nodes
from flirt_loader.core.tree import build_tree, module_from_pattern


def _module(name):
    return SigModule(0, 0, 1, [SigPublic(0, name)])


def _item(pattern_hex, name, mask=None):
    pattern = bytes.fromhex(pattern_hex.replace("..", "00"))
    if mask is None:
        mask = bytes(0 if pattern_hex[2 * i:2 * i + 2] == ".." else 0xFF for i in range(len(pattern)))
    return pattern, mask, _module(name)


def test_single_pattern_is_one_leaf():
    root = build_tree([_item("55" * 32, "_a")])
    assert root.pattern == b"" and len(root.children) == 1
    leaf = root.children[0]
    assert leaf.pattern == b"\x55" * 32 and leaf.modules[0].publics[0].name == "_a" and leaf.children == []


def test_shared_prefix_branches_and_ordering():
    root = build_tree([
        _item("AABBCCDD" + "02" * 28, "_two"),
        _item("AABBCCDD" + "01" * 28, "_one"),
        _item("AABBCCDD" + ".." + "03" * 27, "_wild"),
        _item("11" * 32, "_other"),
    ])
    assert [child.pattern[:1] for child in root.children] == [b"\x11", b"\xaa"]  # byte order
    shared = root.children[1]
    assert shared.pattern == bytes.fromhex("AABBCCDD")
    names = [child.modules[0].publics[0].name for child in shared.children]
    assert names == ["_one", "_two", "_wild"]  # wildcard branch last
    wild = shared.children[2]
    assert wild.mask[0] == 0 and wild.pattern[0] == 0


def test_identical_patterns_share_a_leaf_in_input_order():
    root = build_tree([_item("90" * 32, "_x"), _item("90" * 32, "_y"), _item("90" * 32, "_z")])
    (leaf,) = root.children
    assert [m.publics[0].name for m in leaf.modules] == ["_x", "_y", "_z"]


def test_wildcard_bytes_are_normalised():
    root = build_tree([(b"\x55\x99", b"\xff\x00", _module("_n"))])
    assert root.children[0].pattern == b"\x55\x00"


def test_long_runs_are_split_by_max_node_length():
    root = build_tree([_item("42" * 32, "_a")], max_node_length=8)
    lengths = [len(node.pattern) for node, _ in iter_nodes(root)]
    assert lengths == [0, 8, 8, 8, 8]
    assert [depth for _, depth in iter_nodes(root)] == [0, 8, 16, 24, 32]


def test_empty_input():
    assert build_tree([]) == SigNode()


@pytest.mark.parametrize(
    "items, options",
    [
        ([_item("55" * 32, "_a"), _item("55" * 31, "_b")], {}),
        ([(b"", b"", _module("_a"))], {}),
        ([(b"\x00" * 129, b"\xff" * 129, _module("_a"))], {}),
        ([(b"\x00", b"\x01", _module("_a"))], {}),
        ([_item("55", "_a")], {"max_node_length": 0}),
        ([_item("55", "_a")], {"max_node_length": 65}),
    ],
)
def test_invalid_input(items, options):
    with pytest.raises(ValueError):
        build_tree(items, **options)


def test_module_from_pattern():
    entry = PatternEntry(
        leading_bytes=b"\x55",
        mask=b"\xff",
        crc16=0x1234,
        crc_len=4,
        total_len=0x40,
        publics=[PublicName(0x10, "_late", True), PublicName(0, "_early")],
        ref_names=[(-4, "_neg"), (9, "_pos")],
        tail=b"\x01\x02\x03",
        tail_mask=b"\xff\x00\xff",
    )
    module = module_from_pattern(entry)
    assert (module.crc_len, module.crc16, module.length) == (4, 0x1234, 0x40)
    assert module.publics == [SigPublic(0, "_early", 0), SigPublic(0x10, "_late", 2)]
    assert module.tail_bytes == [TailByte(0, 1), TailByte(2, 3)]
    assert module.references == [SigReference(-4, "_neg"), SigReference(9, "_pos")]
    assert module_from_pattern(entry, tail_limit=1).tail_bytes == [TailByte(0, 1)]
    assert module_from_pattern(entry, tail_limit=-5).tail_bytes == []
