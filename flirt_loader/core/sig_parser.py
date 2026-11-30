"""Parser for IDA FLIRT ``.sig`` files, versions 5 to 10.

Layout (as documented by radare2's ``libr/anal/flirt.c``; integers in the
header are little-endian, those in the tree big-endian or variable length):

* header: ``"IDASGN"``, version (u8), arch (u8), file_types (u32),
  os_types (u16), app_types (u16), features (u16), old_n_functions (u16),
  crc16 (u16), ctype (12 bytes), library_name_len (u8), ctypes_crc16 (u16);
  version >= 6 adds n_functions (u32), >= 8 pattern_size (u16), >= 10 one
  more u16; then the library name.
* the rest is the tree, compressed when ``features & 0x10`` (raw deflate for
  versions 5-6, zlib for 7+; the stream type is detected from the zlib header
  and both are tried).
* tree: ``multiple_bytes`` child count; 0 means "leaf".  Every child is
  length (u8), variant mask (``max_2_bytes`` for length < 0x10,
  ``multiple_bytes`` up to 0x20, two of them up to 0x40; MSB = first byte,
  set bit = wildcard), the non-wildcard bytes, then its own subtree.
* leaf: groups of (crc_len u8, crc16 u16be) followed by modules: length,
  public names (delta-coded offsets, optional flag byte < 0x20, name bytes
  >= 0x20, terminated by a parse-flag byte), optional tail bytes and
  referenced names.  Offsets and lengths are ``multiple_bytes`` from version
  9 on and ``max_2_bytes`` before; before version 8 a module has at most one
  tail byte and one reference (no count byte).

Every read is bounds-checked, every count is capped and the tree is walked
iteratively, so malformed input raises :class:`ParseError` and nothing else.
Bytes left over after the tree are counted in :attr:`SigFile.trailing_bytes`
(the loader reports them: they usually mean the layout was misread).
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass
from typing import List, Optional, Tuple, Union

from .arch import arch_name
from .bytereader import ByteReader
from .constants import (
    MAX_NODE_LENGTH,
    MAX_SIG_VERSION,
    MIN_SIG_VERSION,
    SIG_MAGIC,
    Feature,
    ParseFlag,
)
from .errors import ParseError
from .names import MAX_NAME_LENGTH
from .sig_model import (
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

__all__ = [
    "SigLimits",
    "parse_sig",
    "parse_sig_header",
    "is_sig",
    "decode_name",
    # re-exported model
    "SigFile",
    "SigHeader",
    "SigModule",
    "SigNode",
    "SigPublic",
    "SigReference",
    "TailByte",
    "iter_modules",
    "iter_nodes",
]

BytesLike = Union[bytes, bytearray, memoryview]

_MAX_OFFSET = 0xFFFFFFFF


@dataclass(frozen=True)
class SigLimits:
    """Hard caps applied while parsing (all exceeded limits raise ParseError)."""

    max_input: int = 128 * 1024 * 1024
    max_decompressed: int = 128 * 1024 * 1024
    max_nodes: int = 2_000_000
    max_modules: int = 2_000_000
    max_publics_per_module: int = 65_535
    max_name_length: int = MAX_NAME_LENGTH
    max_depth: int = 2 * MAX_NODE_LENGTH


DEFAULT_LIMITS = SigLimits()


def is_sig(data: BytesLike) -> bool:
    """True if ``data`` starts with the ``.sig`` magic."""
    return bytes(data[: len(SIG_MAGIC)]) == SIG_MAGIC


def decode_name(raw: bytes) -> str:
    """UTF-8 if valid, otherwise Latin-1 (never fails, deterministic)."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def parse_sig_header(data: BytesLike) -> Tuple[SigHeader, str, int]:
    """Parse the header; returns ``(header, library_name, offset_of_tree_data)``."""
    reader = ByteReader(data, what="signature header")
    if reader.size < len(SIG_MAGIC) or reader.read(len(SIG_MAGIC)) != SIG_MAGIC:
        raise ParseError("not a FLIRT signature file (missing IDASGN magic)", offset=0)
    version = reader.u8()
    if not MIN_SIG_VERSION <= version <= MAX_SIG_VERSION:
        raise ParseError(
            f"unsupported signature version {version} (supported: {MIN_SIG_VERSION}-{MAX_SIG_VERSION})", offset=6
        )
    header = SigHeader(version=version)
    header.arch_id = reader.u8()
    header.file_types = reader.u32le()
    header.os_types = reader.u16le()
    header.app_types = reader.u16le()
    header.features = reader.u16le()
    header.old_n_functions = reader.u16le()
    header.crc16 = reader.u16le()
    header.ctype = reader.read(12)
    name_length = reader.u8()
    header.ctypes_crc16 = reader.u16le()
    if version >= 6:
        header.n_functions = reader.u32le()
    if version >= 8:
        header.pattern_size = reader.u16le()
    if version >= 10:
        header.unknown = reader.u16le()
    library_name = decode_name(reader.read(name_length))
    return header, library_name, reader.pos


def _looks_like_zlib(data: bytes) -> bool:
    """RFC 1950 header check: deflate method, window <= 32K, FCHECK valid, no preset dictionary."""
    if len(data) < 2:
        return False
    cmf, flg = data[0], data[1]
    return cmf & 0x0F == 8 and cmf >> 4 <= 7 and (cmf << 8 | flg) % 31 == 0 and not flg & 0x20


def _inflate(data: bytes, limit: int) -> bytes:
    """Decompress a zlib or raw-deflate stream, refusing output larger than ``limit``."""
    attempts = ((15, "zlib"), (-15, "raw deflate"))
    if not _looks_like_zlib(data):
        attempts = attempts[::-1]
    failures: List[str] = []
    for wbits, kind in attempts:
        decompressor = zlib.decompressobj(wbits)
        try:
            output = decompressor.decompress(data, limit + 1)
        except zlib.error as exc:
            failures.append(f"{kind}: {exc}")
            continue
        if len(output) > limit:
            raise ParseError(f"decompressed signature data exceeds {limit} bytes")
        if not decompressor.eof:
            failures.append(f"{kind}: stream is truncated")
            continue
        return output
    raise ParseError("cannot decompress signature data (" + "; ".join(failures) + ")")


class _TreeParser:
    """Iterative reader of the node tree (no recursion, every count capped)."""

    def __init__(self, reader: ByteReader, version: int, limits: SigLimits) -> None:
        self.r = reader
        self.version = version
        self.limits = limits
        self.nodes = 0
        self.modules = 0
        self.read_offset = reader.multiple_bytes if version >= 9 else reader.max_2_bytes

    def parse(self) -> SigNode:
        r = self.r
        root = SigNode()
        count = r.multiple_bytes()
        if count == 0:
            if not r.at_end():
                root.modules = self.read_leaf()
            return root
        self.check_child_count(count)
        stack: List[List] = [[root, count, 0]]
        while stack:
            frame = stack[-1]
            if frame[1] == 0:
                stack.pop()
                continue
            frame[1] -= 1
            parent: SigNode = frame[0]
            child = self.read_node()
            parent.children.append(child)
            depth = frame[2] + len(child.pattern)
            if depth > self.limits.max_depth:
                raise ParseError(f"tree deeper than {self.limits.max_depth} pattern bytes", offset=r.pos)
            count = r.multiple_bytes()
            if count == 0:
                child.modules = self.read_leaf()
            else:
                self.check_child_count(count)
                stack.append([child, count, depth])
        return root

    def check_child_count(self, count: int) -> None:
        """Account for ``count`` announced children before reading any of them."""
        # every child needs at least a length byte, a mask byte and its own count byte
        if count * 3 > self.r.remaining:
            raise ParseError(f"node claims {count} children but only {self.r.remaining} bytes remain", offset=self.r.pos)
        self.nodes += count
        if self.nodes > self.limits.max_nodes:
            raise ParseError(f"more than {self.limits.max_nodes} tree nodes", offset=self.r.pos)

    def read_node(self) -> SigNode:
        r = self.r
        start = r.pos
        length = r.u8()
        if length == 0 or length > MAX_NODE_LENGTH:
            raise ParseError(f"invalid node length {length}", offset=start)
        if length < 0x10:
            variant = r.max_2_bytes()
        elif length <= 0x20:
            variant = r.multiple_bytes()
        else:
            high = r.multiple_bytes()
            variant = (high << 32) | r.multiple_bytes()
        pattern = bytearray(length)
        mask = bytearray(length)
        bit = 1 << (length - 1)
        for index in range(length):
            if not variant & bit:
                pattern[index] = r.u8()
                mask[index] = 0xFF
            bit >>= 1
        return SigNode(bytes(pattern), bytes(mask))

    def read_leaf(self) -> List[SigModule]:
        r = self.r
        modules: List[SigModule] = []
        while True:
            crc_len = r.u8()
            crc16 = r.u16be()
            while True:
                length = self.read_offset()
                publics, flags = self.read_publics()
                tails = self.read_tail_bytes() if flags & ParseFlag.READ_TAIL_BYTES else []
                refs = self.read_references() if flags & ParseFlag.READ_REFERENCED_FUNCTIONS else []
                modules.append(SigModule(crc_len, crc16, length, publics, tails, refs))
                self.modules += 1
                if self.modules > self.limits.max_modules:
                    raise ParseError(f"more than {self.limits.max_modules} modules", offset=r.pos)
                if not flags & ParseFlag.MORE_MODULES_WITH_SAME_CRC:
                    break
            if not flags & ParseFlag.MORE_MODULES:
                return modules

    def read_publics(self) -> Tuple[List[SigPublic], int]:
        r = self.r
        publics: List[SigPublic] = []
        offset = 0
        while True:
            offset += self.read_offset()
            if offset > _MAX_OFFSET:
                raise ParseError("public name offset exceeds 32 bits", offset=r.pos)
            function_flags = 0
            if r.peek_u8() < 0x20:
                # optional flag byte in front of the name
                function_flags = r.u8()
            raw = r.name_run(self.limits.max_name_length)
            flags = r.u8()
            publics.append(SigPublic(offset, decode_name(raw), function_flags))
            if len(publics) > self.limits.max_publics_per_module:
                raise ParseError(f"more than {self.limits.max_publics_per_module} names in one module", offset=r.pos)
            if not flags & ParseFlag.MORE_PUBLIC_NAMES:
                return publics, flags

    def read_tail_bytes(self) -> List[TailByte]:
        r = self.r
        count = r.u8() if self.version >= 8 else 1
        return [TailByte(self.read_offset(), r.u8()) for _ in range(count)]

    def read_references(self) -> List[SigReference]:
        r = self.r
        count = r.u8() if self.version >= 8 else 1
        refs: List[SigReference] = []
        for _ in range(count):
            offset = self.read_offset()
            start = r.pos
            name_length = r.u8()
            if name_length == 0:
                name_length = r.multiple_bytes()
            if name_length == 0 or name_length > self.limits.max_name_length + 1:
                raise ParseError(f"invalid referenced-name length {name_length}", offset=start)
            raw = r.read(name_length)
            negative = raw[-1] == 0
            if negative:
                raw = raw[:-1]
            refs.append(SigReference(-offset if negative else offset, decode_name(raw)))
        return refs


def parse_sig(data: BytesLike, *, limits: Optional[SigLimits] = None) -> SigFile:
    """Parse a complete ``.sig`` file."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"parse_sig needs bytes, not {type(data).__name__}")
    limits = limits or DEFAULT_LIMITS
    data = bytes(data)
    if len(data) > limits.max_input:
        raise ParseError(f"signature file is {len(data)} bytes; the limit is {limits.max_input}")
    header, library_name, body_offset = parse_sig_header(data)
    body = data[body_offset:]
    if header.features & Feature.COMPRESSED:
        body = _inflate(body, limits.max_decompressed)
    reader = ByteReader(body, what="signature tree")
    tree = _TreeParser(reader, header.version, limits).parse()
    sig = SigFile(header.version, arch_name(header.arch_id), tree, header, library_name)
    sig.trailing_bytes = reader.remaining
    return sig
