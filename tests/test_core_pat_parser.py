from __future__ import annotations

import os

import pytest

from _flirt_helpers import KNOWN_FUNCTIONS, known_pat_text, make_pat_line
from flirt_loader.core.errors import ParseError
from flirt_loader.core.pat_parser import (
    MAX_COLLECTED_ERRORS,
    PatternEntry,
    PublicName,
    check_pat_name,
    layout_problem,
    parse_pat,
)

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

COPY_LINE = (
    "558BEC83EC085356578B7D088B750C8B4D1085C9741E8A06880746474975F78B 0A D80E 003B "
    ":0000 _copy_bytes ^002A _total_copied ........8B45FC9090905F5E5B8BE55DC3"
)


def _read_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="ascii", newline="") as handle:
        return handle.read()


def test_fixture_file_is_reproducible():
    assert _read_fixture("known_functions.pat") == known_pat_text()


def test_known_function_lines():
    entries = parse_pat(_read_fixture("known_functions.pat"), require_terminator=True)
    assert [entry.names for entry in entries] == [["_my_strlen"], ["_wrapper"], ["_copy_bytes"]]
    strlen, wrapper, copy_bytes = entries

    code = KNOWN_FUNCTIONS[0]["code"]
    assert strlen.leading_bytes == code + bytes(12)
    assert strlen.mask == b"\xff" * 20 + b"\x00" * 12
    assert (strlen.crc_len, strlen.crc16, strlen.total_len) == (0, 0, 0x14)
    assert strlen.ref_names == [] and strlen.tail == b""
    assert strlen.fixed_count == 20 and strlen.crc_end == 32

    assert wrapper.mask[6] == 0xFF and wrapper.mask[7:11] == b"\x00" * 4 and wrapper.mask[11] == 0xFF
    assert wrapper.leading_bytes[7:11] == b"\x00" * 4
    assert wrapper.ref_names == [(7, "_helper")]

    assert (copy_bytes.crc_len, copy_bytes.crc16, copy_bytes.total_len) == (0x0A, 0xD80E, 0x3B)
    assert copy_bytes.leading_bytes == KNOWN_FUNCTIONS[2]["code"][:32]
    assert copy_bytes.mask == b"\xff" * 32
    assert copy_bytes.tail == bytes(4) + KNOWN_FUNCTIONS[2]["code"][46:]
    assert copy_bytes.tail_mask == b"\x00" * 4 + b"\xff" * 13
    assert copy_bytes.ref_names == [(0x2A, "_total_copied")]
    assert copy_bytes.publics == [PublicName(0, "_copy_bytes", False)]
    assert [entry.line for entry in entries] == [1, 2, 3]


def test_names_local_and_negative_references():
    line = ("55" * 32 + " 00 0000 0040 :0000 _main :0010@ _helper :0020 _alias "
            "^0004 _imp ^-0008 _before ^00012345 _far")
    (entry,) = parse_pat(line)
    assert entry.names == ["_main", "_helper", "_alias"]
    assert entry.publics == [
        PublicName(0, "_main", False), PublicName(0x10, "_helper", True), PublicName(0x20, "_alias", False)
    ]
    assert entry.ref_names == [(4, "_imp"), (-8, "_before"), (0x12345, "_far")]


def test_interleaved_names_and_tabs_and_lowercase_hex():
    line = "55" * 32 + "\t00 0000\t0040   ^0004 _ref :0000 _f\t:0001 _g"
    (entry,) = parse_pat(line.lower().replace("_ref", "_REF"))
    assert entry.names == ["_f", "_g"]
    assert entry.ref_names == [(4, "_REF")]


def test_short_pattern_is_padded():
    (entry,) = parse_pat("C3 00 0000 0001 :0000 _ret")
    assert entry.leading_bytes == b"\xc3" + bytes(31)
    assert entry.mask == b"\xff" + bytes(31)


def test_long_module_fields():
    line = "90" * 32 + " FF 1234 12345678 :00001000 _big"
    (entry,) = parse_pat(line)
    assert (entry.crc_len, entry.crc16, entry.total_len) == (0xFF, 0x1234, 0x12345678)
    assert entry.publics[0].offset == 0x1000


def test_terminator_blank_lines_crlf_and_bom():
    text = "\ufeff\r\n" + COPY_LINE + "\r\n\r\n   \r\n---\r\nanything after the terminator is ignored\n"
    entries = parse_pat(text, require_terminator=True)
    assert len(entries) == 1 and entries[0].line == 2


def test_missing_terminator():
    assert len(parse_pat(COPY_LINE)) == 1
    with pytest.raises(ParseError, match="terminator"):
        parse_pat(COPY_LINE, require_terminator=True)


def test_empty_inputs():
    assert parse_pat("") == []
    assert parse_pat("---\n") == []
    assert parse_pat("\n\n") == []


def test_type_check():
    with pytest.raises(TypeError):
        parse_pat(COPY_LINE.encode())  # type: ignore[arg-type]


BAD_LINES = [
    ("55" * 32 + " 00 0000 0040", "at least one public name"),
    ("55" * 33 + " 00 0000 0040 :0000 _f x y", "at most 32"),
    ("5" * 63 + " 00 0000 0040 :0000 _f x", "odd number"),
    ("ZZ" * 32 + " 00 0000 0040 :0000 _f x", "hex digit pairs"),
    ("55" * 32 + " 100 0000 0040 :0000 _f", "CRC length"),
    ("55" * 32 + " 0G 0000 0040 :0000 _f", "CRC length"),
    ("55" * 32 + " 00 12345 0040 :0000 _f", "CRC16"),
    ("55" * 32 + " 00 0000 123456789 :0000 _f", "module length"),
    ("55" * 32 + " 00 0000 0040 ^0000 _r :0000", "missing name"),
    ("55" * 32 + " 00 0000 0040 ^0000 _r ^0001 _s", "no public name"),
    ("55" * 32 + " 00 0000 0040 :zz _f", "public name offset"),
    ("55" * 32 + " 00 0000 0040 :-0010 _f", "public name offset"),
    ("55" * 32 + " 00 0000 0040 :0000@@ _f", "public name offset"),
    ("55" * 32 + " 00 0000 0040 :0000 _f ^-- _r", "reference offset"),
    ("55" * 32 + " 00 0000 0040 :0000 _f ^ _r", "reference offset"),
    ("55" * 32 + " 00 0000 0040 :0000 :0010", "invalid name"),
    ("55" * 32 + " 00 0000 0040 :0000 ^x", "invalid name"),
    ("55" * 32 + " 00 0000 0040 :0000 _f\x01x", "invalid name"),
    ("55" * 32 + " 00 1234 0040 :0000 _f", "empty CRC block"),
    ("55" * 32 + " 30 1234 0040 :0000 _f", "extends past the module length"),
    ("55" * 32 + " 00 0000 0021 :0000 _f AABB", "tail bytes extend past"),
    ("55" * 32 + " 00 0000 0040 :0000 _f AA :0001 _g", "after the tail bytes"),
    ("55" * 32 + " 00 0000 0040 :0000 _f A", "odd number"),
    ("55" * 32 + " 00 0000 0040 :0000 _f GG", "hex digit pairs"),
]


@pytest.mark.parametrize("line, message", BAD_LINES)
def test_malformed_lines(line, message):
    with pytest.raises(ParseError, match=message) as info:
        parse_pat("\n" + line + "\n")
    assert info.value.line == 2
    assert str(info.value).startswith("line 2: ")


def test_non_strict_mode_skips_and_collects():
    text = "\n".join([COPY_LINE, BAD_LINES[0][0], COPY_LINE.replace("_copy_bytes", "_other"), "---"])
    errors = []
    entries = parse_pat(text, strict=False, errors=errors)
    assert [entry.names[0] for entry in entries] == ["_copy_bytes", "_other"]
    assert len(errors) == 1 and errors[0].startswith("line 2: ")
    assert parse_pat(text, strict=False) == entries  # errors list is optional


def test_collected_errors_are_capped():
    errors = []
    parse_pat("bad line here x y z\n" * (MAX_COLLECTED_ERRORS + 50), strict=False, errors=errors)
    assert len(errors) == MAX_COLLECTED_ERRORS


def test_entry_limit():
    with pytest.raises(ParseError, match="more than 2 patterns"):
        parse_pat("\n".join([COPY_LINE] * 3), max_entries=2)


def test_text_length_limit(monkeypatch):
    from flirt_loader.core import pat_parser

    monkeypatch.setattr(pat_parser, "MAX_PAT_TEXT_LENGTH", 10)
    with pytest.raises(ParseError, match="limit"):
        parse_pat(COPY_LINE)


def test_name_count_limit(monkeypatch):
    from flirt_loader.core import pat_parser

    monkeypatch.setattr(pat_parser, "MAX_NAMES_PER_LINE", 2)
    with pytest.raises(ParseError, match="more than 2 names"):
        parse_pat("55" * 32 + " 00 0000 0040 :0000 _a :0001 _b :0002 _c")


def test_total_name_limit(monkeypatch):
    from flirt_loader.core import pat_parser

    monkeypatch.setattr(pat_parser, "MAX_PAT_NAMES_TOTAL", 3)
    two_names = "55" * 32 + " 00 0000 0040 :0000 _a ^0004 _r"
    assert len(parse_pat(two_names)) == 1
    with pytest.raises(ParseError, match="more than 3 names") as info:
        parse_pat("\n".join([two_names, two_names.replace("_a", "_b")]), strict=False)  # size limits always raise
    assert info.value.line == 2


def test_line_spans_match_split():
    import random

    from flirt_loader.core.pat_parser import _line_spans

    texts = ["", "\n", "a\n", "\n\n", "a", "a\nb", "\na\n\nb\n"]
    rng = random.Random(42)
    texts += ["".join(rng.choice("ab \n\r") for _ in range(rng.randrange(0, 30))) for _ in range(2000)]
    for text in texts:
        assert [text[start:end] for start, end in _line_spans(text)] == text.split("\n"), repr(text)


def test_overlong_lines_are_rejected_without_parsing(monkeypatch):
    from flirt_loader.core import pat_parser

    monkeypatch.setattr(pat_parser, "MAX_PAT_LINE_LENGTH", 200)
    assert len(COPY_LINE) <= 200
    long_line = "55" * 32 + " 00 0000 0040 :0000 _f " + "A" * 300
    with pytest.raises(ParseError, match="longer than 200 characters") as info:
        parse_pat(long_line + "\n" + COPY_LINE)
    assert info.value.line == 1
    errors = []
    entries = parse_pat(long_line + "\n" + COPY_LINE, strict=False, errors=errors)
    assert [entry.names for entry in entries] == [["_copy_bytes"]] and entries[0].line == 2
    assert errors == ["line 1: line longer than 200 characters"]
    blank = " " * 300  # even a blank line is not looked at when it is that long
    with pytest.raises(ParseError, match="longer than 200") as info:
        parse_pat(COPY_LINE + "\n" + blank)
    assert info.value.line == 2


def test_an_overlong_tail_stops_tokenizing_early(monkeypatch):
    from flirt_loader.core import pat_parser

    class CountingTokens:
        def __init__(self, pattern):
            self.pattern = pattern
            self.consumed = 0

        def finditer(self, text):
            for match in self.pattern.finditer(text):
                self.consumed += 1
                yield match

    counting = CountingTokens(pat_parser._TOKEN)
    monkeypatch.setattr(pat_parser, "_TOKEN", counting)
    monkeypatch.setattr(pat_parser, "MAX_TAIL_LENGTH", 4)
    line = "55" * 32 + " 00 0000 FFFF :0000 _f" + " AB" * 10_000
    with pytest.raises(ParseError, match="at most 4"):
        parse_pat(line)
    assert counting.consumed <= 30
    counting.consumed = 0
    (entry,) = parse_pat("55" * 32 + " 00 0000 0040 :0000 _f AB CD")  # within the limit: parsed as before
    assert entry.tail == b"\xab\xcd" and counting.consumed == 8


def test_model_validation_errors_become_parse_errors(monkeypatch):
    from flirt_loader.core import pat_parser

    def explode(line):
        raise ValueError("model rejected the line")

    monkeypatch.setattr(pat_parser, "_parse_line", explode)
    with pytest.raises(ParseError, match="line 1: model rejected"):
        parse_pat(COPY_LINE)
    errors = []
    assert parse_pat(COPY_LINE, strict=False, errors=errors) == []
    assert errors == ["line 1: model rejected the line"]


def test_check_pat_name():
    assert check_pat_name("_ok@4") is None
    assert check_pat_name("?foo@@YAXXZ") is None
    assert check_pat_name("") == "empty name"
    assert "whitespace" in check_pat_name("a b")
    assert "whitespace" in check_pat_name("a\x7fb")
    assert "control characters" in check_pat_name("a\u2028b") and "control characters" in check_pat_name("a\u2029b")
    assert "starts with" in check_pat_name("^x")
    assert "longer" in check_pat_name("x" * 20000)
    assert "Unicode" in check_pat_name("_lone\udcff")


def test_layout_problem():
    assert layout_problem(0, 0, 0, 0) is None
    assert layout_problem(0, 0, 0x40, 0x20) is None
    assert layout_problem(0x10, 1, 0x30, 0) is None
    assert layout_problem(0, 1, 0x40, 0)
    assert layout_problem(0x11, 1, 0x30, 0)
    assert layout_problem(0x10, 1, 0x30, 1)


def test_generated_lines_parse():
    line = make_pat_line(bytes(range(100)), {40, 41}, [(0, "_f"), (0x20, "_g", True)], [(40, "_r"), (-4, "_n")])
    (entry,) = parse_pat(line)
    assert entry.crc_len == 8 and entry.crc_end == 40
    assert entry.publics[1] == PublicName(0x20, "_g", True)
    assert entry.ref_names == [(40, "_r"), (-4, "_n")]
    assert len(entry.tail) == 60 and entry.tail_mask[:2] == b"\x00\x00"


# ---------------------------------------------------------------------------
# PatternEntry construction
# ---------------------------------------------------------------------------


def _entry(**changes):
    values = dict(leading_bytes=b"\x55", mask=b"\xff", crc16=0, crc_len=0, total_len=1, names=["_f"])
    values.update(changes)
    return PatternEntry(**values)


def test_entry_defaults_and_derivation():
    entry = _entry()
    assert entry.publics == [PublicName(0, "_f", False)]
    assert len(entry.leading_bytes) == 32
    entry = _entry(names=[], publics=[(4, "_g")])
    assert entry.names == ["_g"] and entry.publics == [PublicName(4, "_g", False)]
    assert _entry(line=5) == _entry(line=9)  # the line number is not part of equality


@pytest.mark.parametrize(
    "changes",
    [
        dict(crc16=0x10000),
        dict(crc_len=256),
        dict(total_len=-1),
        dict(crc_len=True),
        dict(names=["_f"], publics=[(0, "_g")]),
        dict(names=[""]),
        dict(names=[], publics=[(-1, "_g")]),
        dict(names=[], publics=[("0", "_g")]),
        dict(names=[], publics=[(0, "_g", "yes")]),
        dict(ref_names=[(1 << 33, "_r")]),
        dict(ref_names=[(0, "")]),
        dict(ref_names=[(True, "_r")]),
        dict(tail=b"\x00", tail_mask=b""),
        dict(tail=b"\x00", tail_mask=b"\x02"),
        dict(mask=b"\x01"),
        dict(leading_bytes=b"\x00" * 33, mask=b"\xff" * 33),
    ],
)
def test_entry_validation(changes):
    with pytest.raises(ValueError):
        _entry(**changes)
