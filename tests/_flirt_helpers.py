"""Test helpers that are independent of the code under test.

* :func:`oracle_flirt_crc16` computes the FLIRT CRC with the standard
  library's CRC-CCITT (``binascii.crc_hqx``) plus bit reflection, not with
  ``flirt_loader.core.crc16``.
* :func:`make_pat_line` turns function bytes into a ``.pat`` line, written
  from the ``.pat`` line layout (see ``flirt_loader/core/pat_parser.py``):
  leading pattern padded to 32 bytes, CRC block up to the first relocated
  byte or 255 bytes, tail = the rest.
* :func:`naive_match` is a deliberately simple linear matcher used to
  cross-check the tree matcher.
"""

from __future__ import annotations

import binascii
import random
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

_REFLECT8 = bytes(int(f"{value:08b}"[::-1], 2) for value in range(256))


def _reflect16(value: int) -> int:
    return int(f"{value:016b}"[::-1], 2)


def oracle_x25(data: bytes) -> int:
    """CRC-16/X-25: reflected CRC-CCITT == reflect(MSB-first CRC-CCITT of bit-reversed bytes)."""
    return _reflect16(binascii.crc_hqx(bytes(_REFLECT8[b] for b in data), 0xFFFF)) ^ 0xFFFF


def oracle_flirt_crc16(data: bytes) -> int:
    if not data:
        return 0
    value = oracle_x25(data)
    return ((value & 0xFF) << 8) | (value >> 8)


PublicSpec = Tuple  # (offset, name) or (offset, name, local)


def make_pat_line(
    code: bytes,
    variant: Iterable[int],
    publics: Sequence[PublicSpec],
    refs: Sequence[Tuple[int, str]] = (),
) -> str:
    """The ``.pat`` line of ``code`` whose bytes at the ``variant`` offsets are relocated.

    Fields: the leading pattern (the first 32 bytes; ``..`` for a relocated
    byte and past the end of ``code``), the CRC length and CRC-16 of the
    bytes after the pattern up to the first relocated byte (at most 255
    bytes), the module length, the public names (``:offset`` or
    ``:offset@`` for a local name), the referenced names (``^offset`` or
    ``^-offset``) and the bytes after the CRC block as the tail.
    """
    relocated = set(variant)

    def hex_bytes(start: int, stop: int) -> str:
        return "".join(
            ".." if index in relocated or index >= len(code) else f"{code[index]:02X}" for index in range(start, stop)
        )

    crc_limit = min(len(code), 32 + 255)
    crc_end = next((index for index in range(32, crc_limit) if index in relocated), crc_limit)
    crc_length = max(0, crc_end - 32)
    fields = [hex_bytes(0, 32), f"{crc_length:02X}", f"{oracle_flirt_crc16(code[32:32 + crc_length]):04X}",
              f"{len(code):04X}"]
    for public in publics:
        local = len(public) > 2 and public[2]
        fields += [f":{public[0]:04X}{'@' if local else ''}", public[1]]
    for offset, name in refs:
        fields += [f"^-{-offset:04X}" if offset < 0 else f"^{offset:04X}", name]
    tail_start = max(crc_end, 32)
    if tail_start < len(code):
        fields.append(hex_bytes(tail_start, len(code)))
    return " ".join(fields)


# ---------------------------------------------------------------------------
# hand-assembled x86-32 functions ("known functions")
# ---------------------------------------------------------------------------

KNOWN_FUNCTIONS: List[Dict] = [
    {
        # size_t strlen(const char *s): push ebp; mov ebp,esp; mov ecx,[ebp+8]; mov eax,ecx;
        # loop: cmp byte [eax],0; je done; inc eax; jmp loop; done: sub eax,ecx; pop ebp; ret
        "name": "_my_strlen",
        "code": bytes.fromhex("558BEC8B4D088BC18038007403 40EBF82BC15DC3".replace(" ", "")),
        "variant": set(),
        "refs": [],
    },
    {
        # int wrapper(int x): push ebp; mov ebp,esp; push [ebp+8]; call _helper; add esp,4; pop ebp; ret
        "name": "_wrapper",
        "code": bytes.fromhex("558BEC FF7508 E8DEADBEEF 83C404 5DC3".replace(" ", "")),
        "variant": {7, 8, 9, 10},
        "refs": [(7, "_helper")],
    },
    {
        # copy loop with a global counter update after the 32-byte pattern:
        # ... add [_total_copied], eax  (absolute address at offsets 42..45)
        "name": "_copy_bytes",
        "code": bytes.fromhex(
            "55 8BEC 83EC08 53 56 57 8B7D08 8B750C 8B4D10 85C9 741E"
            "8A06 8807 46 47 49 75F7 8B4508 8945FC 8B4510 0105 11223344"
            "8B45FC 909090 5F 5E 5B 8BE5 5D C3".replace(" ", "")
        ),
        "variant": {42, 43, 44, 45},
        "refs": [(42, "_total_copied")],
    },
]


def known_pat_text() -> str:
    lines = [
        make_pat_line(item["code"], item["variant"], [(0, item["name"])], item["refs"]) for item in KNOWN_FUNCTIONS
    ]
    return "\n".join(lines + ["---"]) + "\n"


# ---------------------------------------------------------------------------
# random functions and a reference matcher
# ---------------------------------------------------------------------------


def random_function(rng: random.Random, size: int, variant_ratio: float = 0.1) -> Tuple[bytes, Set[int]]:
    code = bytes(rng.randrange(256) for _ in range(size))
    variant = {i for i in range(size) if rng.random() < variant_ratio}
    return code, variant


def naive_match(
    buf: bytes,
    entries: Sequence,
    resolver: Optional[Callable[[int], Sequence[str]]] = None,
    tail_window: int = 1024,
) -> Set[str]:
    """Names of the PatternEntry objects that match ``buf`` (same rules, no tree).

    Like the real matcher, a name is dropped when every module giving it
    verified a strict subset (byte offsets + verified references) of what a
    module with another name verified.
    """
    evidence: Dict[str, List[Tuple[Set[int], Set[Tuple[int, str]]]]] = {}
    for entry in entries:
        ok = True
        for index in range(32):
            if entry.mask[index] and (index >= len(buf) or buf[index] != entry.leading_bytes[index]):
                ok = False
                break
        if not ok:
            continue
        end = 32 + entry.crc_len
        if entry.crc_len and (end > len(buf) or oracle_flirt_crc16(buf[32:end]) != entry.crc16):
            continue
        fixed = entry.fixed_count + entry.crc_len
        region = {index for index in range(32) if entry.mask[index]} | set(range(32, end))
        for index, (value, keep) in enumerate(zip(entry.tail, entry.tail_mask)):
            if keep and index < tail_window:
                fixed += 1
                region.add(end + index)
                if end + index >= len(buf) or buf[end + index] != value:
                    ok = False
                    break
        if not ok:
            continue
        verified: Set[Tuple[int, str]] = set()
        if resolver is not None:
            for offset, name in entry.ref_names:
                found = list(resolver(offset) or [])
                if found and name not in found:
                    ok = False
                    break
                if found:
                    verified.add((offset, name.lstrip("_")))
        if not ok or fixed + 8 * len(verified) == 0:
            continue
        primary = next((p.name for p in entry.publics if p.offset == 0), None)
        if primary is None:
            primary = sorted(entry.publics, key=lambda p: p.offset)[0].name
        evidence.setdefault(primary, []).append((region, verified))

    def beaten(name: str) -> bool:
        return all(
            any(
                region <= other_region and refs <= other_refs and (region, refs) != (other_region, other_refs)
                for other_name, others in evidence.items() if other_name != name
                for other_region, other_refs in others
            )
            for region, refs in evidence[name]
        )

    return {name for name in evidence if len(evidence) == 1 or not beaten(name)}
