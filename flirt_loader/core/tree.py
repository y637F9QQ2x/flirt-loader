"""Building FLIRT prefix trees from patterns (used by the ``.sig`` writer and the matcher)."""

from __future__ import annotations

import itertools
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .constants import MAX_NODE_LENGTH, PATTERN_LENGTH, NameFlag
from .pat_parser import PatternEntry
from .patterns import normalize_pattern
from .sig_model import SigModule, SigNode, SigPublic, SigReference, TailByte

__all__ = ["build_tree", "module_from_pattern", "DEFAULT_NODE_LENGTH"]

#: Longest node the builder emits; 32 keeps every mask in one ``packed32`` field.
DEFAULT_NODE_LENGTH = PATTERN_LENGTH

_WILD = 256  # symbol of a wildcard position in a pattern key


def module_from_pattern(entry: PatternEntry, *, tail_limit: Optional[int] = None) -> SigModule:
    """The ``.sig`` module equivalent of a ``.pat`` entry.

    Every fixed tail byte becomes a :class:`TailByte` (the first ``tail_limit``
    of them when a limit is given); public names are ordered by offset and
    local names get :attr:`NameFlag.LOCAL`.
    """
    publics = [
        SigPublic(public.offset, public.name, int(NameFlag.LOCAL) if public.local else 0)
        for public in sorted(entry.publics, key=lambda item: item.offset)
    ]
    fixed = (TailByte(index, value) for index, (value, mask) in enumerate(zip(entry.tail, entry.tail_mask)) if mask)
    # only the kept tail bytes are ever built (a .pat tail holds up to 1 MiB of them)
    tails = list(fixed if tail_limit is None else itertools.islice(fixed, max(0, tail_limit)))
    refs = [SigReference(offset, name) for offset, name in entry.ref_names]
    return SigModule(entry.crc_len, entry.crc16, entry.total_len, publics, tails, refs)


def _key(pattern: bytes, mask: bytes) -> Tuple[int, ...]:
    return tuple(value if keep else _WILD for value, keep in zip(pattern, mask))


def _children(
    members: Sequence[Tuple[Tuple[int, ...], SigModule]], depth: int, length: int, max_node: int
) -> List[SigNode]:
    buckets: Dict[int, List[Tuple[Tuple[int, ...], SigModule]]] = {}
    for item in members:
        buckets.setdefault(item[0][depth], []).append(item)
    nodes: List[SigNode] = []
    for symbol in sorted(buckets):
        group = buckets[symbol]
        first = group[0][0]
        end = depth + 1
        while end < length and end - depth < max_node and all(key[end] == first[end] for key, _ in group):
            end += 1
        run = first[depth:end]
        node = SigNode(
            bytes(0 if value == _WILD else value for value in run),
            bytes(0 if value == _WILD else 0xFF for value in run),
        )
        if end == length:
            node.modules = [module for _, module in group]
        else:
            node.children = _children(group, end, length, max_node)
        nodes.append(node)
    return nodes


def build_tree(
    items: Iterable[Tuple[bytes, bytes, SigModule]], *, max_node_length: int = DEFAULT_NODE_LENGTH
) -> SigNode:
    """Build a radix tree over ``(pattern, mask, module)`` items.

    All patterns must have the same length (1..128 bytes; FLIRT uses 32).
    Children are ordered by their first byte (wildcard last) and modules keep
    their input order, so the result is deterministic.  Recursion depth is
    bounded by the pattern length.
    """
    if not 1 <= max_node_length <= MAX_NODE_LENGTH:
        raise ValueError(f"max_node_length must be in 1..{MAX_NODE_LENGTH}")
    members: List[Tuple[Tuple[int, ...], SigModule]] = []
    length: Optional[int] = None
    for pattern, mask, module in items:
        pattern, mask = normalize_pattern(pattern, mask, len(pattern))
        if length is None:
            length = len(pattern)
            if not 1 <= length <= 2 * MAX_NODE_LENGTH:
                raise ValueError(f"pattern length must be in 1..{2 * MAX_NODE_LENGTH}")
        elif len(pattern) != length:
            raise ValueError("all patterns of a tree must have the same length")
        members.append((_key(pattern, mask), module))
    root = SigNode()
    if members:
        assert length is not None
        root.children = _children(members, 0, length, max_node_length)
    return root
