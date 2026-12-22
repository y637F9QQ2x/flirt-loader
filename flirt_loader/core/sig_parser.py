"""Parser for IDA FLIRT ``.sig`` files, versions 5 to 10.

This is an independent implementation of the publicly described ``.sig``
layout (the README's "Prior art" section credits the descriptions it relies
on); no code from another implementation is used.  The layout, in this
package's own terms (header integers little-endian, tree integers big-endian
or prefix-coded, see :mod:`.bytereader`):

* header: the magic ``"IDASGN"``, the version (u8), the processor id (u8),
  file types (u32), operating systems (u16), application types (u16),
  features (u16), a 16-bit module count, a header CRC (u16), 12 ctype bytes,
  the length of the library name (u8) and a ctype CRC (u16); version 6 and
  later add a 32-bit module count, version 8 the pattern length (u16) and
  version 10 one reserved u16; the library name follows.
* the rest is the tree, deflated when the "compressed" feature bit is set
  (raw deflate for versions 5-6 and zlib for 7 and later; the stream type is
  detected from the zlib header and both are tried).
* a node list starts with a ``packed32`` count; 0 means that the node holds
  modules instead of children.  Each child node is: its pattern length (u8),
  a wildcard bit mask (``packed15`` below 16 bytes, ``packed32`` up to 32
  bytes, two ``packed32`` halves up to 64; the first byte's bit is the most
  significant one), the bytes that are not wildcards, then its own node list.
* a module list is a sequence of CRC groups (CRC length u8, CRC-16 u16be),
  each followed by its modules: the module length, the public names
  (offsets as deltas, an optional flag byte below 0x20, name bytes of 0x20
  and above, then a control byte, see :class:`~.constants.ModuleFlag`), the
  tail bytes and the referenced names when the control byte announces them.
  Offsets and lengths are ``packed32`` from version 9 on and ``packed15``
  before; before version 8 a module holds at most one tail byte and one
  referenced name, without a count byte.

Every read is bounds-checked, every count is capped and the tree is walked
iteratively, so malformed input raises :class:`ParseError` and nothing else.
Bytes left over after the tree, and in a compressed file the bytes after the
end of the compressed stream, are counted in :attr:`SigFile.trailing_bytes`
(the loader reports them: they usually mean the layout was misread).
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple, Union

from .arch import arch_name
from .bytereader import ByteReader
from .constants import (
    MAX_NODE_LENGTH,
    MAX_SIG_VERSION,
    MIN_SIG_VERSION,
    SIG_MAGIC,
    Feature,
    ModuleFlag,
)
from .errors import ParseError, poll_cancel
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
    """Hard caps applied while parsing (all exceeded limits raise ParseError).

    The ``*_total`` fields cap the whole file: a public name, a reference or a
    tail byte takes only 2-3 bytes, so a compressed tree could otherwise
    expand into tens of millions of objects.
    """

    max_input: int = 128 * 1024 * 1024
    max_decompressed: int = 128 * 1024 * 1024
    max_nodes: int = 2_000_000
    max_modules: int = 2_000_000
    max_publics_per_module: int = 65_535
    max_name_length: int = MAX_NAME_LENGTH
    max_depth: int = 2 * MAX_NODE_LENGTH
    max_publics_total: int = 4_000_000
    max_references_total: int = 4_000_000
    max_tail_bytes_total: int = 4_000_000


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
    header.short_module_count = reader.u16le()
    header.header_crc = reader.u16le()
    header.ctype = reader.read(12)
    name_length = reader.u8()
    header.ctype_checksum = reader.u16le()
    if version >= 6:
        header.module_count = reader.u32le()
    if version >= 8:
        header.pattern_length = reader.u16le()
    if version >= 10:
        header.reserved = reader.u16le()
    library_name = decode_name(reader.read(name_length))
    return header, library_name, reader.pos


def _looks_like_zlib(data: bytes) -> bool:
    """RFC 1950 header check: deflate method, window <= 32K, FCHECK valid, no preset dictionary."""
    if len(data) < 2:
        return False
    cmf, flg = data[0], data[1]
    return cmf & 0x0F == 8 and cmf >> 4 <= 7 and (cmf << 8 | flg) % 31 == 0 and not flg & 0x20


def _inflate(data: bytes, limit: int) -> Tuple[bytes, int]:
    """Decompress a zlib or raw-deflate stream, refusing output larger than ``limit``.

    Returns the output and the number of bytes after the end of the stream (ignored, but counted).
    """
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
        return output, len(decompressor.unused_data)
    raise ParseError("cannot decompress signature data (" + "; ".join(failures) + ")")


class _TreeParser:
    """Iterative reader of the node tree (no recursion, every count capped)."""

    def __init__(
        self, reader: ByteReader, version: int, limits: SigLimits, should_cancel: Optional[Callable[[], bool]] = None
    ) -> None:
        self.r = reader
        self.should_cancel = should_cancel
        self.steps = 0
        self.version = version
        self.limits = limits
        self.nodes = 0
        self.modules = 0
        self.publics = self.references = self.tail_bytes = 0
        self.read_offset = reader.packed32 if version >= 9 else reader.packed15

    def parse(self) -> SigNode:
        r = self.r
        root = SigNode()
        count = r.packed32()
        if count == 0:
            if not r.at_end():
                root.modules = self.read_leaf()
            return root
        self.check_child_count(count)
        stack: List[List] = [[root, count, 0]]
        while stack:
            poll_cancel(self.should_cancel, self.steps)
            self.steps += 1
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
            count = r.packed32()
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
            variant = r.packed15()
        elif length <= 0x20:
            variant = r.packed32()
        else:
            high = r.packed32()
            variant = (high << 32) | r.packed32()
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
                poll_cancel(self.should_cancel, self.steps)
                self.steps += 1
                length = self.read_offset()
                publics, flags = self.read_publics()
                tails = self.read_tail_bytes() if flags & ModuleFlag.HAS_TAIL_BYTES else []
                refs = self.read_references() if flags & ModuleFlag.HAS_REFERENCES else []
                modules.append(SigModule(crc_len, crc16, length, publics, tails, refs))
                self.modules += 1
                if self.modules > self.limits.max_modules:
                    raise ParseError(f"more than {self.limits.max_modules} modules", offset=r.pos)
                if not flags & ModuleFlag.MORE_SAME_CRC:
                    break
            if not flags & ModuleFlag.MORE_CRC_GROUPS:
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
            self.publics += 1
            if self.publics > self.limits.max_publics_total:
                raise ParseError(f"more than {self.limits.max_publics_total} public names in the file", offset=r.pos)
            if len(publics) > self.limits.max_publics_per_module:
                raise ParseError(f"more than {self.limits.max_publics_per_module} names in one module", offset=r.pos)
            if not flags & ModuleFlag.MORE_NAMES:
                return publics, flags

    def read_tail_bytes(self) -> List[TailByte]:
        r = self.r
        count = r.u8() if self.version >= 8 else 1
        self.tail_bytes += count
        if self.tail_bytes > self.limits.max_tail_bytes_total:
            raise ParseError(f"more than {self.limits.max_tail_bytes_total} tail bytes in the file", offset=r.pos)
        return [TailByte(self.read_offset(), r.u8()) for _ in range(count)]

    def read_references(self) -> List[SigReference]:
        r = self.r
        count = r.u8() if self.version >= 8 else 1
        self.references += count
        if self.references > self.limits.max_references_total:
            raise ParseError(f"more than {self.limits.max_references_total} references in the file", offset=r.pos)
        refs: List[SigReference] = []
        for _ in range(count):
            offset = self.read_offset()
            start = r.pos
            name_length = r.u8()
            if name_length == 0:
                name_length = r.packed32()
            if name_length == 0 or name_length > self.limits.max_name_length + 1:
                raise ParseError(f"invalid referenced-name length {name_length}", offset=start)
            raw = r.read(name_length)
            negative = raw[-1] == 0
            if negative:
                raw = raw[:-1]
            refs.append(SigReference(-offset if negative else offset, decode_name(raw)))
        return refs


def parse_sig(
    data: BytesLike, *, limits: Optional[SigLimits] = None, should_cancel: Optional[Callable[[], bool]] = None
) -> SigFile:
    """Parse a complete ``.sig`` file; ``should_cancel()`` is polled while reading the tree (raises Cancelled)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"parse_sig needs bytes, not {type(data).__name__}")
    limits = limits or DEFAULT_LIMITS
    data = bytes(data)
    if len(data) > limits.max_input:
        raise ParseError(f"signature file is {len(data)} bytes; the limit is {limits.max_input}")
    header, library_name, body_offset = parse_sig_header(data)
    body = data[body_offset:]
    after_stream = 0
    if header.features & Feature.COMPRESSED:
        body, after_stream = _inflate(body, limits.max_decompressed)
    reader = ByteReader(body, what="signature tree")
    tree = _TreeParser(reader, header.version, limits, should_cancel).parse()
    sig = SigFile(header.version, arch_name(header.arch_id), tree, header, library_name)
    sig.trailing_bytes = reader.remaining + after_stream
    return sig
