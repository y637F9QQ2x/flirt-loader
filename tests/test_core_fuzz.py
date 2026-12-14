"""Seeded fuzzing of every parser (random.Random(42), >= 2000 iterations each).

Properties checked:

* malformed input only ever raises ``ParseError`` (no IndexError,
  struct.error, zlib.error, RecursionError, MemoryError, ...);
* whatever a parser accepts is structurally sound, can be matched against
  without errors, and is either rejected by the writer with ``EncodeError``
  or written back to an equal model.
"""

from __future__ import annotations

import random
import zlib

from _flirt_helpers import known_pat_text
from test_core_pat_writer import random_entry
from test_core_sig_parser import KAT_V5, KAT_V10, KAT_WIDE_NODE, SIMPLE_TREE, simple_file
from test_core_sig_writer import random_sig
from flirt_loader.core.errors import EncodeError, ParseError
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.matcher import Matcher
from flirt_loader.core.pat_parser import parse_pat
from flirt_loader.core.pat_writer import format_pat
from flirt_loader.core.planner import (
    MAX_CREATED_FUNCTIONS,
    MAX_DROPPED,
    MAX_MODULE_NAMES_PER_MATCH,
    FunctionState,
    plan_renames,
)
from flirt_loader.core.report import apply_report, info_report
from flirt_loader.core.sig_model import SigFile, iter_nodes
from flirt_loader.core.sig_parser import SigLimits, parse_sig
from flirt_loader.core.sig_writer import write_sig

SEED = 42


def mutate_bytes(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randrange(1, 6)):
        action = rng.randrange(7)
        position = rng.randrange(len(buf) + 1)
        if action == 0 and buf:  # flip a bit
            index = min(position, len(buf) - 1)
            buf[index] ^= 1 << rng.randrange(8)
        elif action == 1 and buf:  # replace a byte (biased to interesting values)
            index = min(position, len(buf) - 1)
            buf[index] = rng.choice([0x00, 0x01, 0x10, 0x1F, 0x20, 0x7F, 0x80, 0xC0, 0xE0, 0xFF, rng.randrange(256)])
        elif action == 2:  # insert random bytes
            buf[position:position] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 8)))
        elif action == 3 and buf:  # delete a run
            del buf[position:position + rng.randrange(1, 8)]
        elif action == 4:  # truncate
            del buf[position:]
        elif action == 5 and buf:  # duplicate a run
            run = buf[position:position + rng.randrange(1, 16)]
            buf[position:position] = run
        else:  # overwrite with a varint-shaped prefix
            buf[position:position] = bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF])[: rng.randrange(1, 6)]
    return bytes(buf)


def check_sig(sig: SigFile, rng: random.Random) -> None:
    """Invariants of every accepted file, plus matcher and writer behaviour."""
    for node, depth in iter_nodes(sig.tree):
        assert len(node.pattern) == len(node.mask) and depth <= 128
        assert not (node.children and node.modules)
        for module in node.modules:
            assert module.publics
    matcher = Matcher(sig)
    for _ in range(3):
        matcher.match(bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80))),
                      ref_resolver=lambda offset: ["x"] if offset % 2 else None)
    try:
        data = write_sig(sig)
    except EncodeError:
        return
    assert parse_sig(data) == sig


def _sig_seeds(rng: random.Random):
    seeds = [KAT_V10, KAT_V5, KAT_WIDE_NODE, simple_file(10, SIMPLE_TREE),
             simple_file(7, zlib.compress(SIMPLE_TREE), features=0x10)]
    seeds += [write_sig(random_sig(rng)) for _ in range(20)]
    return seeds


def test_fuzz_sig_mutations():
    rng = random.Random(SEED)
    seeds = _sig_seeds(rng)
    accepted = rejected = 0
    limits = SigLimits(max_decompressed=1 << 20)
    for _ in range(3000):
        data = mutate_bytes(rng, rng.choice(seeds))
        try:
            sig = parse_sig(data, limits=limits)
        except ParseError:
            rejected += 1
            continue
        accepted += 1
        check_sig(sig, rng)
    assert accepted > 100 and rejected > 100


def test_fuzz_sig_random_trees_behind_valid_headers():
    rng = random.Random(SEED)
    accepted = 0
    for _ in range(2000):
        version = rng.randrange(5, 11)
        body = bytes(rng.choice([0, 1, 2, 0x20, 0x41, 0x5F, 0x80, 0xFF, rng.randrange(256)]) for _ in range(rng.randrange(0, 120)))
        try:
            sig = parse_sig(simple_file(version, body))
        except ParseError:
            continue
        accepted += 1
        check_sig(sig, rng)
    assert accepted > 0


def test_fuzz_sig_random_headers_and_compressed_bodies():
    rng = random.Random(SEED)
    for _ in range(2000):
        kind = rng.randrange(3)
        if kind == 0:
            data = b"IDASGN" + bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        elif kind == 1:
            body = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
            packed = zlib.compress(body) if rng.random() < 0.5 else body
            data = simple_file(rng.randrange(5, 11), packed, features=0x10)
        else:
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 60)))
        try:
            sig = parse_sig(data, limits=SigLimits(max_decompressed=1 << 16))
        except ParseError:
            continue
        check_sig(sig, rng)


def mutate_text(rng: random.Random, text: str) -> str:
    chars = list(text)
    alphabet = "0123456789ABCDEFabcdef.:^@- \t\n\r_xyz\x00\x01é"
    for _ in range(rng.randrange(1, 6)):
        action = rng.randrange(6)
        position = rng.randrange(len(chars) + 1)
        if action == 0 and chars:
            chars[min(position, len(chars) - 1)] = rng.choice(alphabet)
        elif action == 1:
            chars[position:position] = [rng.choice(alphabet) for _ in range(rng.randrange(1, 6))]
        elif action == 2 and chars:
            del chars[position:position + rng.randrange(1, 10)]
        elif action == 3:
            del chars[position:]
        elif action == 4:
            chars[position:position] = list(rng.choice([" :0000 ", " ^-0010 ", " ..", "\n---\n", " FF ", "\n\n"]))
        else:
            lines = "".join(chars).split("\n")
            rng.shuffle(lines)
            chars = list("\n".join(lines))
    return "".join(chars)


def _pat_seeds(rng: random.Random):
    return [known_pat_text(), format_pat([random_entry(rng) for _ in range(5)])]


def check_entries(entries) -> None:
    assert parse_pat(format_pat(entries)) == entries
    Matcher(entries).match(b"\x55\x8b\xec" + bytes(40))


def test_fuzz_pat_mutations():
    rng = random.Random(SEED)
    seeds = _pat_seeds(rng)
    strict_ok = 0
    for _ in range(3000):
        text = mutate_text(rng, rng.choice(seeds))
        try:
            entries = parse_pat(text)
        except ParseError as exc:
            assert exc.line is not None and exc.line >= 1
        else:
            strict_ok += 1
            check_entries(entries)
        errors = []
        lenient = parse_pat(text, strict=False, errors=errors)  # never raises for line errors
        check_entries(lenient)
    assert strict_ok > 100


def test_fuzz_pat_random_text():
    rng = random.Random(SEED)
    alphabet = "0123456789ABCDEF..:^@-  \n_ab"
    for _ in range(2000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 200)))
        try:
            check_entries(parse_pat(text))
        except ParseError:
            pass
        check_entries(parse_pat(text, strict=False))


def test_fuzz_loader():
    rng = random.Random(SEED)
    sig_seeds = _sig_seeds(rng)
    pat_seeds = [text.encode("utf-8") for text in _pat_seeds(rng)]
    for _ in range(2000):
        data = mutate_bytes(rng, rng.choice(sig_seeds + pat_seeds))
        try:
            signatures = load_signatures(data)
        except ParseError:
            continue
        signatures.matcher.match(bytes(rng.randrange(256) for _ in range(64)))
        assert signatures.kind in ("sig", "pat")


def _random_module_line(rng: random.Random):
    """A .pat line with random leading bytes, module length and public names (up to 65,535 of them)."""
    roll = rng.random()
    if roll < 0.002:
        count = rng.randrange(1, 65_536)
    elif roll < 0.02:
        count = rng.randrange(1, 5000)
    else:
        count = rng.randrange(1, 100)
    length = rng.choice([1, 2, 0x20, 0x100, 0x10000, 0xFFFF_FFFF, rng.randrange(1, 1 << 32)])
    lead = bytes(rng.randrange(256) for _ in range(32))
    fixed = rng.randrange(1, 33)
    pattern = "".join(f"{value:02X}" if index < fixed else ".." for index, value in enumerate(lead))
    shape = rng.randrange(3)
    if shape == 0:  # a name at every offset
        offsets = range(count)
    elif shape == 1:  # small random offsets
        offsets = [rng.randrange(0, 0x2000) for _ in range(count)]
    else:  # anywhere
        offsets = [rng.randrange(0, 1 << 32) for _ in range(count)]
    names = " ".join(f":{offset:04X} {rng.choice('_?n')}{index}" for index, offset in enumerate(offsets))
    return f"{pattern} 00 0000 {length:04X} {names}\n---\n", lead


def test_fuzz_planning_of_hostile_module_names():
    """Random modules with up to 65,535 names, matched several times: planning stays within its limits."""
    rng = random.Random(SEED)
    planned = limited = 0
    for iteration in range(2000):
        text, lead = _random_module_line(rng)
        try:
            signatures = load_signatures(text.encode("ascii"), source="fuzz.pat")
        except ParseError:
            continue
        spacing = rng.choice([1, 0x10, 0x100, 0x10000])
        many = rng.random() < 0.02  # sometimes enough matches to reach the per-run limits
        functions = rng.randrange(40, 80) if many else rng.randrange(1, 8)
        addresses = [0x400000 + spacing * index for index in range(functions)]
        found = signatures.matcher.match(lead + bytes(rng.randrange(256) for _ in range(16)))
        matches = {address: found for address in addresses} if found else {}
        states = {address: FunctionState(address, f"sub_{address:x}", True) for address in addresses}
        lookups = {}

        def permissive(address):
            lookups[address] = lookups.get(address, 0) + 1
            return None if address % 7 == 0 else FunctionState(address, f"sub_{address:x}", True)

        plan = plan_renames(states, matches, min_confidence=rng.choice([0.0, 0.5]), create_functions=True,
                            state_at=permissive)
        planned += bool(matches)
        limited += plan.over_limit > 0
        assert plan.created <= MAX_CREATED_FUNCTIONS and not plan.cancelled
        assert all(count == 1 for count in lookups.values())
        assert len(plan.renames) <= len(matches) * (MAX_MODULE_NAMES_PER_MATCH + 1)
        assert len(plan.dropped) <= MAX_DROPPED
        if iteration % 8 == 0 or many:
            markdown = apply_report("fuzz.pat", plan, plan.renames, scanned=len(addresses), preview=True)
            assert len(markdown) <= 16 * 1024 * 1024
            assert len(info_report(signatures)) <= 16 * 1024 * 1024
    assert planned > 1000 and limited > 0
