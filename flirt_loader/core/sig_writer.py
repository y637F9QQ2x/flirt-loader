"""Writer for FLIRT ``.sig`` files (inverse of :func:`~.sig_parser.parse_sig`).

:func:`write_sig` serialises a :class:`~.sig_model.SigFile` exactly as
given.  It rejects every model it cannot represent, so any model it accepts
parses back to an equal model.  :func:`sig_from_patterns` builds a
``SigFile`` from ``.pat`` entries the way ``sigmake`` does conceptually:
modules sharing a leading pattern and CRC are told apart by tail bytes.

The output follows the layout this package's parser reads (see
:mod:`.sig_parser`); it is not verified against IDA's own tools.
"""

from __future__ import annotations

import zlib
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .arch import arch_name
from .bytewriter import ByteWriter
from .constants import (
    MAX_CRC_LENGTH,
    MAX_NODE_LENGTH,
    MAX_SIG_VERSION,
    MIN_SIG_VERSION,
    PATTERN_LENGTH,
    SIG_MAGIC,
    Feature,
    ParseFlag,
)
from .errors import EncodeError
from .names import MAX_NAME_LENGTH
from .pat_parser import PatternEntry
from .sig_model import SigFile, SigHeader, SigModule, SigNode, TailByte
from .tree import build_tree, module_from_pattern

__all__ = ["write_sig", "sig_from_patterns", "build_sig", "select_tail_bytes"]

_MAX_DEPTH = 2 * MAX_NODE_LENGTH
_MAX_U32 = 0xFFFFFFFF


def _utf8(text: str, what: str) -> bytes:
    if not isinstance(text, str):
        raise EncodeError(f"{what} must be a string, not {type(text).__name__}")
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        raise EncodeError(f"{what} {text[:40]!r} is not valid Unicode") from None


def _encode_name(name: str, what: str) -> bytes:
    if not isinstance(name, str) or not name:
        raise EncodeError(f"{what} must be a non-empty string")
    raw = _utf8(name, what)
    if len(raw) > MAX_NAME_LENGTH:
        raise EncodeError(f"{what} {name[:40]!r} is longer than {MAX_NAME_LENGTH} bytes")
    if min(raw) < 0x20:
        raise EncodeError(f"{what} {name[:40]!r} contains control characters")
    return raw


class _Encoder:
    def __init__(self, version: int) -> None:
        self.version = version
        self.out = ByteWriter()

    def offset(self, value: int, what: str) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise EncodeError(f"{what} {value!r} must be a non-negative integer")
        if self.version >= 9:
            self.out.multiple_bytes(value)
        else:
            if value > 0x7FFF:
                raise EncodeError(f"{what} {value:#x} needs signature version 9 or later (limit 0x7fff)")
            self.out.max_2_bytes(value)

    def node_header(self, node: SigNode) -> None:
        length = len(node.pattern)
        if not 1 <= length <= MAX_NODE_LENGTH:
            raise EncodeError(f"node length {length} outside 1..{MAX_NODE_LENGTH}")
        if len(node.mask) != length:
            raise EncodeError("node pattern and mask differ in length")
        variant = 0
        fixed = bytearray()
        for index, (value, keep) in enumerate(zip(node.pattern, node.mask)):
            if keep == 0xFF:
                fixed.append(value)
            elif keep == 0:
                if value:
                    raise EncodeError("pattern bytes under wildcards must be 0")
                variant |= 1 << (length - 1 - index)
            else:
                raise EncodeError("mask bytes must be 0x00 or 0xFF")
        out = self.out
        out.u8(length)
        if length < 0x10:
            out.max_2_bytes(variant)
        elif length <= 0x20:
            out.multiple_bytes(variant)
        else:
            out.multiple_bytes(variant >> 32)
            out.multiple_bytes(variant & _MAX_U32)
        out.raw(bytes(fixed))

    def leaf(self, modules: Sequence[SigModule]) -> None:
        if not modules:
            raise EncodeError("a leaf node needs at least one module")
        groups: List[List[SigModule]] = []
        for module in modules:
            if groups and (groups[-1][0].crc_len, groups[-1][0].crc16) == (module.crc_len, module.crc16):
                groups[-1].append(module)
            else:
                groups.append([module])
        out = self.out
        for group_index, group in enumerate(groups):
            head = group[0]
            if not isinstance(head.crc_len, int) or not 0 <= head.crc_len <= MAX_CRC_LENGTH:
                raise EncodeError(f"crc_len {head.crc_len!r} outside 0..{MAX_CRC_LENGTH}")
            out.u8(head.crc_len, "crc_len")
            out.u16be(head.crc16, "crc16")
            for module_index, module in enumerate(group):
                last_flags = 0
                if module_index < len(group) - 1:
                    last_flags |= ParseFlag.MORE_MODULES_WITH_SAME_CRC
                elif group_index < len(groups) - 1:
                    last_flags |= ParseFlag.MORE_MODULES
                self.module(module, int(last_flags))

    def module(self, module: SigModule, continuation: int) -> None:
        out = self.out
        self.offset(module.length, "module length")
        if not module.publics:
            raise EncodeError("a module needs at least one public name")
        tails = module.tail_bytes
        refs = module.references
        limit = 255 if self.version >= 8 else 1
        if len(tails) > limit:
            raise EncodeError(f"{len(tails)} tail bytes; version {self.version} allows {limit} per module")
        if len(refs) > limit:
            raise EncodeError(f"{len(refs)} referenced names; version {self.version} allows {limit} per module")
        previous = 0
        for index, public in enumerate(module.publics):
            if not isinstance(public.offset, int) or public.offset < previous:
                raise EncodeError("public names must be ordered by non-decreasing offset")
            if public.offset > _MAX_U32:
                raise EncodeError("public name offset exceeds 32 bits")
            self.offset(public.offset - previous, "public name offset delta")
            previous = public.offset
            if public.flags:
                if not isinstance(public.flags, int) or not 0 < public.flags < 0x20:
                    raise EncodeError(f"public name flags {public.flags!r} outside 0x01..0x1f")
                out.u8(public.flags)
            out.raw(_encode_name(public.name, "public name"))
            if index < len(module.publics) - 1:
                out.u8(int(ParseFlag.MORE_PUBLIC_NAMES))
            else:
                flags = continuation
                if tails:
                    flags |= ParseFlag.READ_TAIL_BYTES
                if refs:
                    flags |= ParseFlag.READ_REFERENCED_FUNCTIONS
                out.u8(int(flags))
        if tails:
            if self.version >= 8:
                out.u8(len(tails))
            for tail in tails:
                self.offset(tail.offset, "tail byte offset")
                out.u8(tail.value, "tail byte value")
        if refs:
            if self.version >= 8:
                out.u8(len(refs))
            for ref in refs:
                if not isinstance(ref.offset, int) or isinstance(ref.offset, bool):
                    raise EncodeError(f"reference offset {ref.offset!r} is not an integer")
                self.offset(abs(ref.offset), "reference offset")
                raw = _encode_name(ref.name, "referenced name")
                if ref.offset < 0:
                    raw += b"\x00"
                if len(raw) <= 0xFF:
                    out.u8(len(raw))
                else:
                    out.u8(0)
                    out.multiple_bytes(len(raw))
                out.raw(raw)

    def tree(self, root: SigNode) -> None:
        if root.pattern or root.mask:
            raise EncodeError("the root node must have an empty pattern")
        if root.children and root.modules:
            raise EncodeError("a node cannot have both children and modules")
        out = self.out
        out.multiple_bytes(len(root.children))
        if not root.children:
            if root.modules:
                self.leaf(root.modules)
            return
        stack: List[Tuple[Iterable[SigNode], int]] = [(iter(root.children), 0)]
        while stack:
            children, depth = stack[-1]
            child = next(children, None)  # type: ignore[call-overload]
            if child is None:
                stack.pop()
                continue
            if child.children and child.modules:
                raise EncodeError("a node cannot have both children and modules")
            self.node_header(child)
            child_depth = depth + len(child.pattern)
            if child_depth > _MAX_DEPTH:
                raise EncodeError(f"tree deeper than {_MAX_DEPTH} pattern bytes")
            out.multiple_bytes(len(child.children))
            if child.children:
                stack.append((iter(child.children), child_depth))
            else:
                self.leaf(child.modules)


def _check_header(sig: SigFile) -> SigHeader:
    header = sig.header
    if header is None:  # pragma: no cover - SigFile always creates one
        raise EncodeError("missing header")
    if not MIN_SIG_VERSION <= sig.version <= MAX_SIG_VERSION or header.version != sig.version:
        raise EncodeError(f"unsupported or inconsistent version {sig.version}")
    if sig.arch != arch_name(header.arch_id):
        raise EncodeError(f"arch {sig.arch!r} does not match the header processor id {header.arch_id}")
    if not isinstance(header.ctype, (bytes, bytearray)) or len(header.ctype) != 12:
        raise EncodeError("ctype must be exactly 12 bytes")
    if sig.version < 6 and header.n_functions:
        raise EncodeError("n_functions needs signature version 6 or later")
    if sig.version < 8 and header.pattern_size:
        raise EncodeError("pattern_size needs signature version 8 or later")
    if sig.version < 10 and header.unknown:
        raise EncodeError("the extra header field needs signature version 10")
    return header


def write_sig(sig: SigFile) -> bytes:
    """Serialise ``sig``; the tree is compressed when ``features`` has the compressed bit."""
    header = _check_header(sig)
    encoder = _Encoder(sig.version)
    encoder.tree(sig.tree)
    body = encoder.out.getvalue()
    if header.features & Feature.COMPRESSED:
        if sig.version >= 7:
            body = zlib.compress(body, 9)
        else:
            packer = zlib.compressobj(9, zlib.DEFLATED, -15)
            body = packer.compress(body) + packer.flush()
    name = _utf8(sig.library_name, "library name")
    if len(name) > 0xFF:
        raise EncodeError("library name longer than 255 bytes")
    out = ByteWriter()
    out.raw(SIG_MAGIC)
    out.u8(sig.version, "version")
    out.u8(header.arch_id, "arch")
    out.u32le(header.file_types, "file_types")
    out.u16le(header.os_types, "os_types")
    out.u16le(header.app_types, "app_types")
    out.u16le(header.features, "features")
    out.u16le(header.old_n_functions, "old_n_functions")
    out.u16le(header.crc16, "crc16")
    out.raw(bytes(header.ctype))
    out.u8(len(name), "library name length")
    out.u16le(header.ctypes_crc16, "ctypes_crc16")
    if sig.version >= 6:
        out.u32le(header.n_functions, "n_functions")
    if sig.version >= 8:
        out.u16le(header.pattern_size, "pattern_size")
    if sig.version >= 10:
        out.u16le(header.unknown, "unknown header field")
    out.raw(name)
    out.raw(body)
    return out.getvalue()


def _tail_value(entry: PatternEntry, position: int) -> Optional[int]:
    if position < len(entry.tail) and entry.tail_mask[position]:
        return entry.tail[position]
    return None


def select_tail_bytes(entries: Sequence[PatternEntry], limit: int, *, scan_limit: int = 0x7FFF) -> List[List[TailByte]]:
    """Tail bytes that tell apart modules with identical leading pattern and CRC.

    Positions (relative to the end of the CRC block, below ``scan_limit``)
    are scanned in order and kept when they split a group of still
    indistinguishable modules on two different fixed byte values; at most
    ``limit`` positions are kept.  Each module gets a tail byte for every kept
    position where its own byte is fixed.  A single module needs none.
    """
    result: List[List[TailByte]] = [[] for _ in entries]
    if len(entries) < 2 or limit <= 0:
        return result
    classes: List[List[int]] = [list(range(len(entries)))]
    longest = min(scan_limit, max(len(entry.tail) for entry in entries))
    chosen: List[int] = []
    for position in range(longest):
        if len(chosen) >= limit or all(len(group) == 1 for group in classes):
            break
        splits = False
        refined: List[List[int]] = []
        for group in classes:
            values: Dict[Optional[int], List[int]] = {}
            for index in group:
                values.setdefault(_tail_value(entries[index], position), []).append(index)
            if sum(1 for key in values if key is not None) > 1:
                splits = True
            refined.extend(values.values())
        if splits:
            chosen.append(position)
            classes = refined
    for index, entry in enumerate(entries):
        for position in chosen:
            if position < len(entry.tail) and entry.tail_mask[position]:
                result[index].append(TailByte(position, entry.tail[position]))
    return result


def sig_from_patterns(
    entries: Iterable[PatternEntry],
    *,
    version: int = 10,
    library_name: str = "",
    arch_id: int = 0,
    file_types: int = 0,
    os_types: int = 0,
    app_types: int = 0,
    compress: bool = False,
    max_tail_bytes: Optional[int] = None,
) -> SigFile:
    """Build a :class:`SigFile` from ``.pat`` entries.

    Exact duplicates are dropped; modules are grouped by leading pattern and
    CRC; tail bytes are added only to tell apart modules that share both
    (see :func:`select_tail_bytes`).  Before version 8 a module keeps at most
    one tail byte and its first referenced name only.
    """
    if not MIN_SIG_VERSION <= version <= MAX_SIG_VERSION:
        raise EncodeError(f"unsupported signature version {version}")
    per_module_limit = 255 if version >= 8 else 1
    tail_limit = per_module_limit if max_tail_bytes is None else max(0, min(max_tail_bytes, per_module_limit))
    unique: List[PatternEntry] = []
    seen = set()
    for entry in entries:
        key = (
            entry.leading_bytes, entry.mask, entry.crc_len, entry.crc16, entry.total_len,
            tuple(entry.publics), tuple(entry.ref_names), entry.tail, entry.tail_mask,
        )
        if key not in seen:
            seen.add(key)
            unique.append(entry)
    groups: Dict[Tuple[bytes, bytes, int, int], List[PatternEntry]] = {}
    for entry in unique:
        groups.setdefault((entry.leading_bytes, entry.mask, entry.crc_len, entry.crc16), []).append(entry)
    items: List[Tuple[bytes, bytes, SigModule]] = []
    scan_limit = 0x8000 if version >= 9 else 0x7FFF  # offsets before v9 are max_2_bytes
    for (leading, mask, _, _), members in sorted(groups.items(), key=lambda item: (item[0][2], item[0][3])):
        tails = select_tail_bytes(members, tail_limit, scan_limit=scan_limit)
        for entry, tail_bytes in zip(members, tails):
            module = module_from_pattern(entry, tail_limit=0)
            module.tail_bytes = tail_bytes
            module.references = module.references[:per_module_limit]
            items.append((leading, mask, module))
    tree = build_tree(items) if items else SigNode()
    count = len(items)
    header = SigHeader(
        version=version,
        arch_id=arch_id,
        file_types=file_types,
        os_types=os_types,
        app_types=app_types,
        features=int(Feature.COMPRESSED) if compress else 0,
        old_n_functions=min(count, 0xFFFF),
        n_functions=count if version >= 6 else 0,
        pattern_size=PATTERN_LENGTH if version >= 8 else 0,
    )
    return SigFile(version, arch_name(arch_id), tree, header, library_name)


def build_sig(entries: Iterable[PatternEntry], **options: object) -> bytes:
    """``write_sig(sig_from_patterns(entries, **options))``."""
    return write_sig(sig_from_patterns(entries, **options))  # type: ignore[arg-type]
