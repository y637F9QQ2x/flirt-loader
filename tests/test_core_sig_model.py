"""The ``.sig`` data model: flags, tree traversal and header derivation."""

from __future__ import annotations

import pytest

from flirt_loader.core.constants import Feature, NameFlag
from flirt_loader.core.sig_model import (
    SigFile,
    SigHeader,
    SigModule,
    SigNode,
    SigPublic,
    SigReference,
    TailByte,
    iter_modules,
    iter_nodes,
)


def test_public_flags():
    assert not SigPublic(0, "_f").local and not SigPublic(0, "_f").collision
    assert SigPublic(0, "_f", int(NameFlag.LOCAL)).local
    flagged = SigPublic(0, "_f", int(NameFlag.COLLISION) | int(NameFlag.LOCAL))
    assert flagged.collision and flagged.local


def _tree():
    first = SigModule(0, 0, 0x20, [SigPublic(0, "_a")])
    second = SigModule(2, 0x1234, 0x40, [SigPublic(0, "_b")], [TailByte(1, 0x90)], [SigReference(-4, "_r")])
    third = SigModule(0, 0, 0x10, [SigPublic(0, "_c")])
    deep = SigNode(b"\x01\x02", b"\xff\xff", [], [first, second])
    shallow = SigNode(b"\x03", b"\xff", [], [third])
    middle = SigNode(b"\x55\x00", b"\xff\x00", [deep], [])
    return SigNode(b"", b"", [middle, shallow], [])


def test_traversal_order_and_depths():
    root = _tree()
    assert [(node.pattern, depth) for node, depth in iter_nodes(root)] == [
        (b"", 0), (b"\x55\x00", 2), (b"\x01\x02", 4), (b"\x03", 1)
    ]
    assert [(module.publics[0].name, depth) for module, depth in iter_modules(root)] == [("_a", 4), ("_b", 4), ("_c", 1)]
    assert root.length == 0 and not root.is_leaf and root.children[1].is_leaf and root.children[0].length == 2


def test_header_is_derived_from_the_processor_name():
    sig = SigFile(9, "ARM", SigNode())
    assert sig.header == SigHeader(version=9, arch_id=13) and sig.arch_id == 13
    assert SigFile(10, "", SigNode(), SigHeader(version=10, arch_id=12)).arch == "MIPS"
    assert SigFile(10, "no such processor", SigNode()).arch_id == 0
    with pytest.raises(ValueError, match="differs"):
        SigFile(9, "", SigNode(), SigHeader(version=10))


def test_file_helpers():
    sig = SigFile(10, "386", _tree(), SigHeader(version=10, features=int(Feature.COMPRESSED)), "lib")
    assert sig.compressed and sig.header.compressed and not SigHeader().compressed
    assert [module.publics[0].name for module in sig.modules()] == ["_a", "_b", "_c"]
    assert sig.module_count() == 3
    other = SigFile(10, "386", _tree(), SigHeader(version=10, features=int(Feature.COMPRESSED)), "lib")
    other.trailing_bytes = 5
    assert other == sig  # leftover bytes are not part of the file's content
