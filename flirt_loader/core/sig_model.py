"""Data model of a FLIRT ``.sig`` file.

The file holds a prefix tree over the 32-byte leading patterns of library
functions ("modules").  Internal nodes carry a run of pattern bytes (some of
them wildcards); leaves carry the modules whose leading bytes equal the
concatenated node patterns on the path from the root.  Each module adds a
CRC-16 over the bytes after the pattern, optional "tail bytes" (single bytes
at given offsets after the CRC block), its public names and optional
referenced names.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Iterator, List, Mapping, Optional, Tuple

from .arch import IDA_ARCHITECTURES, arch_name
from .constants import Feature, FunctionFlag

__all__ = [
    "SigPublic",
    "SigReference",
    "TailByte",
    "SigModule",
    "SigNode",
    "SigHeader",
    "SigFile",
    "iter_nodes",
    "iter_modules",
]

_ARCH_IDS: Mapping[str, int] = MappingProxyType({name: arch_id for arch_id, name in IDA_ARCHITECTURES.items()})


@dataclass(slots=True)
class SigPublic:
    """A name defined by a module, ``offset`` bytes from the module start."""

    offset: int
    name: str
    flags: int = 0

    @property
    def local(self) -> bool:
        return bool(self.flags & FunctionFlag.LOCAL)

    @property
    def collision(self) -> bool:
        return bool(self.flags & FunctionFlag.UNRESOLVED_COLLISION)


@dataclass(slots=True)
class SigReference:
    """A name the module refers to; ``offset`` (possibly negative) is where the reference is stored."""

    offset: int
    name: str


@dataclass(slots=True)
class TailByte:
    """A byte that must equal ``value`` at ``offset`` bytes after the end of the CRC block."""

    offset: int
    value: int


@dataclass(slots=True)
class SigModule:
    crc_len: int
    crc16: int
    length: int
    publics: List[SigPublic] = field(default_factory=list)
    tail_bytes: List[TailByte] = field(default_factory=list)
    references: List[SigReference] = field(default_factory=list)


@dataclass(slots=True)
class SigNode:
    """A tree node.  The root has an empty pattern; a node has children or modules, never both."""

    pattern: bytes = b""
    mask: bytes = b""
    children: List["SigNode"] = field(default_factory=list)
    modules: List[SigModule] = field(default_factory=list)

    @property
    def length(self) -> int:
        return len(self.pattern)

    @property
    def is_leaf(self) -> bool:
        return not self.children


def iter_nodes(root: SigNode) -> Iterator[Tuple[SigNode, int]]:
    """Every node with the depth (bytes from the function start) at which its pattern ends; pre-order."""
    stack: List[Tuple[SigNode, int]] = [(root, len(root.pattern))]
    while stack:
        node, depth = stack.pop()
        yield node, depth
        for child in reversed(node.children):
            stack.append((child, depth + len(child.pattern)))


def iter_modules(root: SigNode) -> Iterator[Tuple[SigModule, int]]:
    """Every module with the depth of its leaf (where its CRC block starts); tree order."""
    for node, depth in iter_nodes(root):
        for module in node.modules:
            yield module, depth


@dataclass(slots=True)
class SigHeader:
    """Header fields of a ``.sig`` file (little-endian on disk)."""

    version: int = 10
    arch_id: int = 0
    file_types: int = 0
    os_types: int = 0
    app_types: int = 0
    features: int = 0
    old_n_functions: int = 0
    crc16: int = 0
    ctype: bytes = bytes(12)
    ctypes_crc16: int = 0
    n_functions: int = 0  # version >= 6
    pattern_size: int = 0  # version >= 8
    unknown: int = 0  # version >= 10

    @property
    def compressed(self) -> bool:
        return bool(self.features & Feature.COMPRESSED)


@dataclass(slots=True)
class SigFile:
    """A parsed (or to-be-written) ``.sig`` file.

    ``arch`` is the short IDA processor name of ``header.arch_id``; when it is
    left empty it is derived from the header, and a known name given without a
    header selects the matching processor id.
    """

    version: int
    arch: str
    tree: SigNode
    header: Optional[SigHeader] = None
    library_name: str = ""
    #: bytes left over after the tree was read (a parsed file only); more than 0 hints at a layout problem
    trailing_bytes: int = field(default=0, compare=False)

    def __post_init__(self) -> None:
        if self.header is None:
            self.header = SigHeader(version=self.version, arch_id=_ARCH_IDS.get(self.arch, 0))
        if self.header.version != self.version:
            raise ValueError(f"header version {self.header.version} differs from file version {self.version}")
        if not self.arch:
            self.arch = arch_name(self.header.arch_id)

    @property
    def arch_id(self) -> int:
        assert self.header is not None
        return self.header.arch_id

    @property
    def compressed(self) -> bool:
        assert self.header is not None
        return self.header.compressed

    def modules(self) -> Iterator[SigModule]:
        for module, _ in iter_modules(self.tree):
            yield module

    def module_count(self) -> int:
        return sum(len(node.modules) for node, _ in iter_nodes(self.tree))
