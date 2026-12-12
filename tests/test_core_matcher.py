from __future__ import annotations

import random

import pytest

from _flirt_helpers import KNOWN_FUNCTIONS, known_pat_text, make_pat_line, naive_match, random_function
from test_core_sig_parser import A1_PATTERN, KAT_V10
from flirt_loader.core import matcher as matcher_module
from flirt_loader.core.matcher import (
    COLLISION_FLAG_FACTOR,
    FULL_EVIDENCE,
    MAX_COLLISION_NAMES,
    MAX_DOMINANCE_KEYS,
    PAT_TAIL_WINDOW,
    REFERENCE_WEIGHT,
    Matcher,
    MatchResult,
    RefTarget,
    match_function,
)
from flirt_loader.core.pat_parser import parse_pat
from flirt_loader.core.sig_model import SigModule, SigNode, SigPublic, SigReference
from flirt_loader.core.sig_parser import parse_sig
from flirt_loader.core.sig_writer import sig_from_patterns, write_sig

ENTRIES = parse_pat(known_pat_text())
STRLEN, WRAPPER, COPY = (item["code"] for item in KNOWN_FUNCTIONS)


def _relocated(code, positions, rng):
    data = bytearray(code)
    for position in positions:
        data[position] = rng.randrange(256)
    return bytes(data)


def test_known_functions_match_with_other_relocations():
    rng = random.Random(42)
    matcher = Matcher(ENTRIES)
    for item in KNOWN_FUNCTIONS:
        for _ in range(20):
            code = _relocated(item["code"], item["variant"], rng) + bytes(rng.randrange(256) for _ in range(16))
            results = matcher.match(code)
            assert [result.name for result in results] == [item["name"]]


def test_confidence_counts_verified_bytes():
    (strlen,) = match_function(STRLEN, ENTRIES)
    assert strlen.evidence == 20 and strlen.confidence == pytest.approx(20 / FULL_EVIDENCE)
    assert strlen.module_length == 0x14 and strlen.offset == 0 and not strlen.collision
    assert strlen.publics == ((0, "_my_strlen", False),)
    (copy,) = match_function(COPY, ENTRIES)
    assert copy.evidence == 32 + 10 + 13 and copy.confidence == 1.0
    assert copy.references == ((0x2A, "_total_copied"),) and copy.unresolved_refs == 1


def test_reference_verification():
    def resolver_for(names):
        return lambda offset: names.get(offset)

    (plain,) = match_function(WRAPPER, ENTRIES)
    assert (plain.evidence, plain.verified_refs, plain.unresolved_refs) == (12, 0, 1)
    (verified,) = match_function(WRAPPER, ENTRIES, ref_resolver=resolver_for({7: ["sub_1", "_helper"]}))
    assert verified.evidence == 12 + REFERENCE_WEIGHT and verified.verified_refs == 1
    assert verified.confidence == pytest.approx((12 + REFERENCE_WEIGHT) / FULL_EVIDENCE)
    (decorated,) = match_function(WRAPPER, ENTRIES, ref_resolver=resolver_for({7: "j___imp__helper@8"}))
    assert decorated.verified_refs == 1
    (unknown,) = match_function(WRAPPER, ENTRIES, ref_resolver=resolver_for({}))
    assert unknown.unresolved_refs == 1
    assert match_function(WRAPPER, ENTRIES, ref_resolver=resolver_for({7: ["_printf"]})) == []


def test_non_authoritative_names_confirm_but_never_reject():
    soft_other = lambda offset: RefTarget(("_printf",), authoritative=False)  # noqa: E731
    (result,) = match_function(WRAPPER, ENTRIES, ref_resolver=soft_other)
    assert result.unresolved_refs == 1 and result.verified_refs == 0
    soft_same = lambda offset: RefTarget(("data_1", "_helper"), authoritative=False)  # noqa: E731
    assert match_function(WRAPPER, ENTRIES, ref_resolver=soft_same)[0].verified_refs == 1
    hard_other = lambda offset: RefTarget(("_printf",))  # noqa: E731
    assert match_function(WRAPPER, ENTRIES, ref_resolver=hard_other) == []
    empty = lambda offset: RefTarget((), authoritative=True)  # noqa: E731
    assert match_function(WRAPPER, ENTRIES, ref_resolver=empty)[0].unresolved_refs == 1
    odd = lambda offset: RefTarget((5, "", "_helper"))  # type: ignore[arg-type]  # noqa: E731
    assert match_function(WRAPPER, ENTRIES, ref_resolver=odd)[0].verified_refs == 1


def test_match_detailed_reports_truncation():
    matcher = Matcher(ENTRIES)
    assert matcher.match_detailed(COPY) == (matcher.match(COPY), False)
    assert matcher.match_detailed(COPY[:40]).truncated  # CRC block cut off
    assert matcher.match_detailed(COPY[:50]).truncated  # tail cut off
    assert matcher.match_detailed(COPY[:3]).truncated  # the next tree node needs byte 3
    assert matcher.match_detailed(STRLEN[:10]).truncated  # a fixed pattern byte is missing
    assert not matcher.match_detailed(b"\x90" * 64).truncated  # rejected for good
    assert not matcher.match_detailed(STRLEN).truncated
    assert not matcher.match_detailed(b"").results


def test_resolver_failures_mean_unknown():
    def broken(offset):
        raise RuntimeError("no analysis")

    def generator(offset):
        yield 5
        yield ""
        yield "_helper"

    assert match_function(WRAPPER, ENTRIES, ref_resolver=broken)[0].unresolved_refs == 1
    assert match_function(WRAPPER, ENTRIES, ref_resolver=lambda offset: 42)[0].unresolved_refs == 1
    assert match_function(WRAPPER, ENTRIES, ref_resolver=lambda offset: "")[0].unresolved_refs == 1
    assert match_function(WRAPPER, ENTRIES, ref_resolver=generator)[0].verified_refs == 1


@pytest.mark.parametrize("position", [0, 5, 31])
def test_changed_pattern_byte_rejects(position):
    data = bytearray(COPY)
    data[position] ^= 0xFF
    assert match_function(bytes(data), ENTRIES) == []


@pytest.mark.parametrize("position", [32, 41, 46, 58])
def test_changed_crc_or_tail_byte_rejects(position):
    data = bytearray(COPY)
    data[position] ^= 0x01
    assert match_function(bytes(data), ENTRIES) == []


def test_truncated_buffers():
    assert match_function(COPY[:41], ENTRIES) == []  # CRC block incomplete
    assert match_function(COPY[:50], ENTRIES) == []  # tail incomplete
    assert [r.name for r in match_function(STRLEN, ENTRIES)] == ["_my_strlen"]  # wildcards past the end are fine
    assert match_function(STRLEN[:19], ENTRIES) == []
    assert match_function(b"", ENTRIES) == []


def test_collisions_return_every_name_with_lower_confidence():
    base = make_pat_line(COPY, KNOWN_FUNCTIONS[2]["variant"], [(0, "_copy_bytes")])
    entries = parse_pat("\n".join([base, base.replace("_copy_bytes", "_memcpy_clone")]))
    results = match_function(COPY, entries)
    assert [result.name for result in results] == ["_copy_bytes", "_memcpy_clone"]
    for result in results:
        assert result.collision and result.raw_confidence == 1.0 and result.confidence == 0.5
    assert results[0].alternatives == ("_memcpy_clone",) and results[1].alternatives == ("_copy_bytes",)
    (alone,) = match_function(COPY, entries[:1])
    assert alone.confidence > results[0].confidence


def test_same_name_from_several_modules_is_not_a_collision():
    line = make_pat_line(COPY, KNOWN_FUNCTIONS[2]["variant"], [(0, "_copy_bytes")])
    without_tail = line.rsplit(" ", 1)[0]  # a second, weaker module with the same name
    entries = parse_pat("\n".join([line, line, without_tail]))
    assert entries[2].tail == b""
    (result,) = match_function(COPY, entries)
    assert not result.collision and result.alternatives == ()
    assert result.evidence == 32 + 10 + 13  # the strongest module is reported


def test_minimum_confidence_filter():
    assert match_function(STRLEN, ENTRIES, min_confidence=0.7) == []
    assert len(match_function(STRLEN, ENTRIES, min_confidence=0.6)) == 1


def _sig_tree(*modules, pattern=b"\x90" * 32, mask=b"\xff" * 32):
    return SigNode(b"", b"", [SigNode(pattern, mask, [], list(modules))], [])


def test_flagged_collision_names_get_half_confidence():
    tree = _sig_tree(SigModule(0, 0, 0x20, [SigPublic(0, "_dup", 0x08)]))
    (result,) = match_function(b"\x90" * 32, tree)
    assert result.confidence == pytest.approx(COLLISION_FLAG_FACTOR)


def test_primary_name_and_offsets():
    tree = _sig_tree(SigModule(0, 0, 0x40, [SigPublic(0x10, "_inner"), SigPublic(0x20, "_later", 0x02)]))
    (result,) = match_function(b"\x90" * 32, tree)
    assert (result.name, result.offset) == ("_inner", 0x10)
    assert result.publics == ((0x10, "_inner", False), (0x20, "_later", True))
    tree = _sig_tree(SigModule(0, 0, 0x40, [SigPublic(0, ""), SigPublic(0, "_named")]))
    assert match_function(b"\x90" * 32, tree)[0].name == "_named"


def test_modules_without_names_or_evidence_are_ignored():
    unnamed = _sig_tree(SigModule(0, 0, 0x20, [SigPublic(0, "")]))
    assert match_function(b"\x90" * 32, unnamed) == []
    assert Matcher(unnamed).module_count == 1
    blank = _sig_tree(SigModule(0, 0, 0x20, [SigPublic(0, "_any")]), pattern=bytes(32), mask=bytes(32))
    assert match_function(b"\x12" * 40, blank) == []  # nothing compared, nothing claimed


def test_empty_crc_with_nonzero_value_never_matches():
    tree = _sig_tree(SigModule(0, 0x1234, 0x20, [SigPublic(0, "_x")]))
    assert match_function(b"\x90" * 32, tree) == []


def test_sig_file_kat_matching():
    sig = parse_sig(KAT_V10)
    func = bytearray(b"\x55\x8b\xec\x00" + A1_PATTERN + bytes.fromhex("0102030405") + bytes(30))
    func[36 + 1 + 3] = 0x90  # tail byte of _alpha: offset 3 after the CRC block (32 + 5)
    # _gamma (pattern only) < _beta (pattern + CRC) < _alpha (pattern + CRC + tail byte): the most specific wins
    results = match_function(bytes(func), sig)
    assert [r.name for r in results] == ["_alpha"]
    assert not results[0].collision and results[0].alternatives == ()
    func[40] = 0x91  # the tail byte of _alpha no longer matches
    assert [r.name for r in match_function(bytes(func), sig)] == ["_beta"]
    rejected = match_function(bytes(func), sig, ref_resolver=lambda offset: ["_other"] if offset == 7 else [])
    assert [r.name for r in rejected] == ["_gamma"] and not rejected[0].collision
    gamma = rejected[0]
    assert gamma.raw_confidence == pytest.approx(29 / 32 * COLLISION_FLAG_FACTOR)
    assert gamma.confidence == gamma.raw_confidence
    delta = bytes(range(0x60, 0x80)) + b"\xaa\xbb"
    (match,) = match_function(delta, sig)
    assert match.name == "_delta" and match.references == ((0x4000, "_xy"),)


def test_matcher_sources_and_metadata():
    sig = parse_sig(KAT_V10)
    assert Matcher(sig).module_count == Matcher(sig.tree).module_count == 4
    assert Matcher(sig).needed_length == 32 + 5 + 3 + 1
    assert Matcher(ENTRIES).needed_length == 32 + 10 + 16 + 1
    assert Matcher([]).match(COPY) == []
    with pytest.raises(TypeError):
        Matcher([object()])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        Matcher(ENTRIES).match("text")  # type: ignore[arg-type]
    assert Matcher(ENTRIES).match(bytearray(STRLEN))[0].name == "_my_strlen"
    assert Matcher(ENTRIES).match(memoryview(STRLEN))[0].name == "_my_strlen"


def test_pat_tail_window():
    code = bytes(range(32)) + bytes(255 + PAT_TAIL_WINDOW + 50)
    line = make_pat_line(code, set(), [(0, "_long")])
    (entry,) = parse_pat(line)
    assert entry.crc_len == 255
    matcher = Matcher([entry])
    assert matcher.needed_length == 32 + 255 + PAT_TAIL_WINDOW
    changed = bytearray(code)
    changed[32 + 255 + PAT_TAIL_WINDOW + 10] = 1  # beyond the window: not verified
    assert matcher.match(bytes(changed))[0].name == "_long"
    changed[32 + 255 + 5] = 1  # inside the window
    assert matcher.match(bytes(changed)) == []


def test_empty_child_nodes_are_tolerated():
    tree = SigNode(b"", b"", [SigNode(b"", b"", [SigNode(b"\x90", b"\xff", [], [SigModule(0, 0, 1, [SigPublic(0, "_n")])])], [])], [])
    assert match_function(b"\x90", tree)[0].name == "_n"


def test_root_leaf_tree():
    tree = SigNode(b"", b"", [], [SigModule(2, 0, 4, [SigPublic(0, "_r")], [], [SigReference(0, "_x")])])
    from flirt_loader.core.crc16 import flirt_crc16

    tree.modules[0].crc16 = flirt_crc16(b"\x01\x02")
    (result,) = match_function(b"\x01\x02", tree)
    assert result.evidence == 2


def test_results_are_sorted_and_deterministic():
    line = make_pat_line(COPY, KNOWN_FUNCTIONS[2]["variant"], [(0, "_copy_bytes")])
    entries = parse_pat("\n".join(line.replace("_copy_bytes", f"_f{index:02d}") for index in range(30)))
    first = Matcher(entries).match(COPY)
    assert first == Matcher(list(reversed(entries))).match(COPY)
    assert [result.name for result in first] == [f"_f{index:02d}" for index in range(30)]
    assert all(result.confidence == round(1 / 30, 6) and len(result.alternatives) == 29 for result in first)


def _one_byte_line(name, length="0001", tail=""):
    """A module whose only fixed byte is the leading 0x55 (evidence 1), optionally with a tail."""
    return "55" + ".." * 31 + f" 00 0000 {length} :0000 {name}" + (f" {tail}" if tail else "")


def _counting_dominance(monkeypatch):
    calls = [0]
    real = matcher_module._dominated_key

    def counting(low, high):
        calls[0] += 1
        return real(low, high)

    monkeypatch.setattr(matcher_module, "_dominated_key", counting)
    return calls


def test_many_colliding_names_are_bounded(monkeypatch):
    """Thousands of identical modules with distinct names: bounded work, at most MAX_COLLISION_NAMES results."""
    count = 5000
    entries = parse_pat("\n".join(_one_byte_line(f"_c{index:05d}") for index in range(count)))
    calls = _counting_dominance(monkeypatch)
    results = Matcher(entries).match(b"\x55" + bytes(63))
    assert len(results) == MAX_COLLISION_NAMES
    assert [result.name for result in results] == [f"_c{index:05d}" for index in range(MAX_COLLISION_NAMES)]
    assert all(result.collision and len(result.alternatives) == MAX_COLLISION_NAMES - 1 for result in results)
    # the confidence is divided by every colliding name, not only by the names returned
    assert results[0].confidence == round((1 / 32) / count, 6)
    assert results[0].raw_confidence == round(1 / 32, 6)
    assert calls[0] <= MAX_DOMINANCE_KEYS ** 2


def test_a_stronger_module_still_beats_many_identical_ones(monkeypatch):
    """Two names of 2000 identical modules each; one more module of the second name also matched a tail byte."""
    lines = [_one_byte_line("_first") for _ in range(2000)] + [_one_byte_line("_second") for _ in range(2000)]
    lines.append(_one_byte_line("_second", length="0021", tail="00"))
    entries = parse_pat("\n".join(lines))
    calls = _counting_dominance(monkeypatch)
    (result,) = Matcher(entries).match(b"\x55" + bytes(63))
    assert (result.name, result.collision, result.evidence) == ("_second", False, 2)
    assert calls[0] <= MAX_DOMINANCE_KEYS ** 2
    # without the stronger module both names collide
    (first, second) = Matcher(entries[:-1]).match(b"\x55" + bytes(63))
    assert (first.name, second.name) == ("_first", "_second") and first.collision and second.collision


def test_too_many_distinct_evidences_skip_the_subset_rule(monkeypatch):
    """Past MAX_DOMINANCE_KEYS distinct evidences only the extent rules apply; every name is still a candidate."""
    monkeypatch.setattr(matcher_module, "MAX_DOMINANCE_KEYS", 1)
    entries = parse_pat("\n".join([_one_byte_line("_weak"), _one_byte_line("_strong", length="0021", tail="00")]))
    calls = _counting_dominance(monkeypatch)
    names = [result.name for result in Matcher(entries).match(b"\x55" + bytes(63))]
    assert names == ["_strong", "_weak"] and calls[0] == 0
    monkeypatch.setattr(matcher_module, "MAX_DOMINANCE_KEYS", 2)
    assert [result.name for result in Matcher(entries).match(b"\x55" + bytes(63))] == ["_strong"]


# ---------------------------------------------------------------------------
# differential tests
# ---------------------------------------------------------------------------


def _random_library(rng, count):
    library = []
    for index in range(count):
        size = rng.choice([rng.randrange(1, 32), rng.randrange(32, 120), rng.randrange(120, 400)])
        code, variant = random_function(rng, size, variant_ratio=rng.choice([0.0, 0.05, 0.2]))
        if rng.random() < 0.3 and library:
            # share a prefix with an earlier function to create branching and collisions
            donor = library[rng.randrange(len(library))][0]
            keep = rng.randrange(0, min(len(donor), size) + 1)
            code = donor[:keep] + code[keep:]
        name = f"fn_{index:04d}"
        refs = [(rng.randrange(0, size), f"ref_{index}_{n}") for n in range(rng.randrange(0, 3))]
        library.append((code, variant, name, refs))
    return library


def test_tree_matcher_agrees_with_naive_matcher():
    rng = random.Random(42)
    library = _random_library(rng, 150)
    text = "\n".join(make_pat_line(code, variant, [(0, name)], refs) for code, variant, name, refs in library)
    entries = parse_pat(text)
    matcher = Matcher(entries)
    checks = 0
    for _ in range(2000):
        code, variant, name, refs = library[rng.randrange(len(library))]
        choice = rng.random()
        if choice < 0.5:
            buf = _relocated(code, variant, rng) + bytes(rng.randrange(256) for _ in range(rng.randrange(0, 20)))
        elif choice < 0.8:
            buf = bytearray(code)
            for _ in range(rng.randrange(1, 4)):
                if buf:
                    buf[rng.randrange(len(buf))] = rng.randrange(256)
            buf = bytes(buf[: rng.randrange(0, len(buf) + 1)] if rng.random() < 0.3 else buf)
        else:
            buf = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        resolver = None
        if rng.random() < 0.5:
            truth = dict(refs)
            garbage = rng.random() < 0.3

            def resolver(offset, truth=truth, garbage=garbage):
                if offset not in truth:
                    return []
                return ["unrelated_symbol"] if garbage else [truth[offset]]

        expected = naive_match(buf, entries, resolver)
        got = {result.name for result in matcher.match(buf, ref_resolver=resolver)}
        assert got == expected
        checks += bool(expected)
    assert checks > 500


def test_sig_tree_matches_like_the_pattern_list():
    rng = random.Random(42)
    library = _random_library(rng, 120)
    text = "\n".join(
        make_pat_line(code[:32 + 40], variant, [(0, name)], refs) for code, variant, name, refs in library
    )
    entries = parse_pat(text)
    for entry in entries:  # sig files keep only distinguishing tail bytes; compare without tails
        entry.tail, entry.tail_mask = b"", b""
    sig = parse_sig(write_sig(sig_from_patterns(entries, version=10, compress=True)))
    from_patterns = Matcher(entries)
    from_sig = Matcher(sig)
    assert from_sig.module_count == from_patterns.module_count == len(entries)
    for _ in range(2000):
        code, variant, _, _ = library[rng.randrange(len(library))]
        buf = _relocated(code, variant, rng) if rng.random() < 0.7 else bytes(rng.randrange(256) for _ in range(60))
        assert [(r.name, r.confidence) for r in from_sig.match(buf)] == [(r.name, r.confidence) for r in from_patterns.match(buf)]


def test_match_result_is_immutable():
    result = MatchResult("_x", 0.5)
    with pytest.raises(Exception):
        result.name = "_y"  # type: ignore[misc]
