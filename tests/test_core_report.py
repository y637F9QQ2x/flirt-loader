from __future__ import annotations

import re

import pytest

from _flirt_helpers import known_pat_text
from test_core_sig_parser import KAT_V10
from flirt_loader.core.constants import Feature
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.planner import (
    CollisionNote,
    DroppedName,
    FunctionState,
    KeptName,
    NearMiss,
    Plan,
    PlannedRename,
    plan_renames,
)
from flirt_loader.core import report
from flirt_loader.core.report import (
    COMMENT_PREFIX,
    MAX_NAME_SHOWN,
    FileRow,
    apply_report,
    collision_comment,
    collision_tag,
    comment_lines,
    escape_markdown,
    info_report,
    merge_comment,
    names_source,
    rename_comment,
    strip_comment,
)
from flirt_loader.core.sig_model import SigFile, SigHeader, SigModule, SigNode, SigPublic
from flirt_loader.core.sig_writer import write_sig

RENAME = PlannedRename(0x401000, "sub_401000", "_strlen", 0.875, 0x401000, False)
MODULE_RENAME = PlannedRename(0x401040, "sub_401040", "_helper", 0.5, 0x401000, True)
COLLISION = CollisionNote(0x402000, "sub_402000", ("_a", "_b"), 1.0, "collision")
CONFLICT = CollisionNote(0x403000, "sub_403000", ("_x", "_y"), 0.75, "conflict")


def test_escape_markdown():
    assert escape_markdown("a|b*c_d`e") == r"a\|b\*c\_d\`e"
    assert escape_markdown("line\nbreak\t x") == "line break x"
    assert escape_markdown("?foo@@YAXXZ") == "?foo@@YAXXZ"
    assert escape_markdown(5) == "5"


def test_comments():
    assert rename_comment(RENAME, "vc32.sig") == f"{COMMENT_PREFIX} _strlen (signature match, 88%, vc32.sig)"
    assert rename_comment(MODULE_RENAME, "x.pat") == (
        f"{COMMENT_PREFIX} _helper (from module matched at 0x401000, 50%, x.pat)"
    )
    assert collision_comment(COLLISION, "s") == f"{COMMENT_PREFIX} collision: _a, _b (s)"
    assert collision_comment(CONFLICT, "s") == f"{COMMENT_PREFIX} conflicting module names: _x, _y (s)"
    many = CollisionNote(1, "", tuple(f"_n{i}" for i in range(15)), 1.0, "collision")
    assert collision_comment(many, "s", limit=3) == f"{COMMENT_PREFIX} collision: _n0, _n1, _n2, ... 12 more (s)"


def test_comment_merging_keeps_user_text():
    assert merge_comment("", "[FLIRT] new") == "[FLIRT] new"
    assert merge_comment("user note", "[FLIRT] new") == "user note\n[FLIRT] new"
    assert merge_comment("user note\n[FLIRT] old", "[FLIRT] new") == "user note\n[FLIRT] new"
    assert strip_comment("[FLIRT] only") == ""
    assert strip_comment("a\n[FLIRT] x\nb") == "a\nb"
    assert strip_comment(None) == ""  # type: ignore[arg-type]


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\x85"])
def test_names_with_unicode_line_separators_stay_on_one_comment_line(separator):
    """str.splitlines would split these; a plugin line must be removed whole, keeping only the user's text."""
    comment = f"[FLIRT] a{separator}b (signature match, 100%, x.sig)\nuser"
    assert strip_comment(comment) == "user"
    assert strip_comment(comment, "x.sig") == "user"
    assert strip_comment(comment, "y.sig") == comment
    assert merge_comment(comment, "[FLIRT] new") == "user\n[FLIRT] new"


def test_comment_lines_split_only_at_line_feeds_and_carriage_returns():
    assert comment_lines("a\r\nb\rc\nd") == ["a", "b", "c", "d"]
    assert comment_lines("a\u2028b\x85c") == ["a\u2028b\x85c"]
    assert comment_lines("") == [""] and comment_lines("a\n") == ["a", ""]
    assert strip_comment("user\r\n[FLIRT] x\r\nmore") == "user\nmore"


def test_report_cells_list_at_most_twelve_candidates():
    many = tuple(f"_n{index:02d}" for index in range(15))
    plan = Plan(collisions=[CollisionNote(0x10, "sub_10", many, 1.0, "collision")],
                near_misses=[NearMiss(0x20, "sub_20", many, 0.2)], matched=2)
    text = apply_report("x", plan, [], scanned=2, links=False)
    shown = ", ".join(escape_markdown(name) for name in many[:12])
    assert f"| 0x10 | sub\\_10 | {shown}, \\.\\.\\. 3 more | 100% | collision |" in text
    assert f"| 0x20 | sub\\_20 | {shown}, \\.\\.\\. 3 more | 20% |" in text
    assert "\\_n12" not in text


def test_apply_report():
    plan = Plan(renames=[RENAME, MODULE_RENAME], collisions=[COLLISION, CONFLICT], matched=4, unchanged=1,
                skipped_named=2, below_threshold=3)
    text = apply_report("lib|x.sig", plan, [RENAME, MODULE_RENAME], scanned=10, warnings=["arch *mismatch*"])
    assert text.startswith(r"# FLIRT Loader: lib\|x\.sig")
    for fragment in ("functions scanned: 10", "functions with a match: 4", "names applied: 2",
                     "collisions / conflicts (not renamed): 2", "already named this way: 1",
                     "kept existing names: 2", "below the confidence threshold: 3", r"arch \*mismatch\*",
                     "| [0x401000](binaryninja://?expr=0x401000) | sub\\_401000 | \\_strlen | 88% | signature match "
                     "| [0x401000](binaryninja://?expr=0x401000) |",
                     "| [0x401040](binaryninja://?expr=0x401040) | sub\\_401040 | \\_helper | 50% | module name "
                     "| [0x401000](binaryninja://?expr=0x401000) |",
                     "| [0x402000](binaryninja://?expr=0x402000) | sub\\_402000 | \\_a, \\_b | 100% | collision |",
                     "| [0x403000](binaryninja://?expr=0x403000) | sub\\_403000 | \\_x, \\_y | 75% | conflict |",
                     "| Address | Current name | Candidates | Best confidence | Reason |",
                     "before the collision penalty"):
        assert fragment in text, fragment
    assert "Cancelled" not in text
    cancelled = apply_report("x", Plan(), [], scanned=1, cancelled=True)
    assert "**Cancelled** - nothing was applied." in cancelled and "Applied names" not in cancelled
    plain = apply_report("lib|x.sig", plan, [RENAME], scanned=10, links=False)
    assert "| 0x401000 | sub\\_401000 | \\_strlen | 88% | signature match | 0x401000 |" in plain
    assert "binaryninja://" not in plain


def test_report_tables_are_capped(monkeypatch):
    monkeypatch.setattr(report, "MAX_REPORT_ROWS", 2)
    renames = [PlannedRename(i, "sub", f"_f{i}", 1.0, i, False) for i in range(5)]
    text = apply_report("x", Plan(renames=renames), renames, scanned=5)
    assert "... 3 more row(s) not shown" in text and "_f2" not in text


def test_info_report_for_sig_and_pat():
    sig_text = info_report(load_signatures(KAT_V10, source="kat.sig"))
    for fragment in ("# FLIRT signature file: kat\\.sig", "| Format | .sig |", "| Version | 10 |",
                     "| Library | testlib |", "| Processor | 386 (0) |", "| File types | PE |",
                     "| OS types | Windows |", "| Application types | EXE, 32\\-bit |", "| Features | - |",
                     "| Modules | 4 |", "| Longest signature (bytes) | 41 |", "## Names (5)",
                     "| \\_alpha | 0x0 | 0x40 | 5 |  |", "| \\_beta | 0x0 | 0x123 | 5 | local |",
                     "| \\_beta2 | 0x10 | 0x123 | 5 |  |", "| \\_gamma | 0x0 | 0x20 | 0 | unresolved collision |"):
        assert fragment in sig_text, fragment
    assert "Modules announced by the header" not in sig_text  # only shown when the counts differ
    with_bad_line = known_pat_text().replace("---\n", "bad line here 1 2 3\n---\n")
    pat_text = info_report(load_signatures(with_bad_line.encode()))
    assert "| Format | .pat |" in pat_text and "| Modules | 3 |" in pat_text and "## Warnings" in pat_text
    assert "# FLIRT signature file: unnamed" in pat_text


# ---------------------------------------------------------------------------
# hostile name lengths: reports, comments and tags stay bounded
# ---------------------------------------------------------------------------

REPORT_LIMIT = 16 * 1024 * 1024
LINE_LIMIT = 64 * 1024
LONG = 16384  # the longest name the parsers accept (names.MAX_NAME_LENGTH)
CLIPPED = re.escape(escape_markdown(f"... ({LONG} characters)"))
_UNESCAPED_PIPE = re.compile(r"(?<!\\)\|")


def _long_sig(count: int, name_of) -> bytes:
    """A compressed .sig: ``count`` modules (no CRC block, length 1) behind one fixed byte 0x55."""
    modules = [SigModule(0, 0, 1, [SigPublic(0, name_of(index))]) for index in range(count)]
    header = SigHeader(version=10, features=int(Feature.COMPRESSED), short_module_count=min(count, 0xFFFF),
                       module_count=count, pattern_length=32)
    return write_sig(SigFile(10, "", SigNode(b"", b"", [SigNode(b"\x55", b"\xff", [], modules)], []), header))


def _check_bounded(markdown: str) -> None:
    assert len(markdown) <= REPORT_LIMIT
    lines = markdown.splitlines()
    assert max(len(line) for line in lines) <= LINE_LIMIT
    columns = None
    for line in lines:
        if not line.startswith("|"):
            columns = None  # a table ends at the first line that is not a row
            continue
        count = len(_UNESCAPED_PIPE.findall(line))
        if columns is None:
            columns = count  # the header
        assert count == columns, line[:200]


@pytest.mark.parametrize("min_confidence", [0.5, 0.0])
def test_twelve_colliding_long_names_keep_the_report_bounded(min_confidence):
    """A tiny .sig (12 modules, 16 KiB names, one fixed byte) used to give hundreds of MiB of Markdown."""
    data = _long_sig(12, lambda index: chr(65 + index) + "_" * (LONG - 1))
    assert len(data) < 1024
    signatures = load_signatures(data, source="long.sig")
    found = signatures.matcher.match(b"\x55\x8b\xec" + bytes(40))
    assert len(found) == 12 and all(result.collision for result in found)
    addresses = [0x1000 + 0x10 * index for index in range(2001)]
    states = {address: FunctionState(address, f"sub_{address:x}", True) for address in addresses}
    plan = plan_renames(states, {address: found for address in addresses}, min_confidence=min_confidence)
    listed = plan.near_misses if min_confidence else plan.collisions
    assert len(listed) == 2001
    for links in (True, False):
        markdown = apply_report("long.sig", plan, [], scanned=2001, preview=True, links=links)
        _check_bounded(markdown)
        assert "more row(s) not shown" in markdown
        shown = sum(1 for line in markdown.splitlines() if line.startswith("| ") and "sub\\_" in line)
        more = int(re.search(r"\.\.\. (\d+) more row\(s\) not shown", markdown).group(1))
        assert shown + more == 2001 and shown < report.MAX_REPORT_ROWS
        assert re.search(CLIPPED, markdown)


def test_long_names_in_every_table_are_clipped():
    long_name = "_." * (LONG // 2)
    tricky = "\\" * 255 + "|" * (LONG - 255)  # clipped between a backslash and a pipe
    renames = [PlannedRename(0x10 + index, long_name, tricky, 1.0, 0x10, False, False, long_name)
               for index in range(3)]
    plan = Plan(
        renames=renames,
        collisions=[CollisionNote(0x100, long_name, (long_name, tricky), 1.0, "conflict", long_name)],
        near_misses=[NearMiss(0x200, long_name, (long_name,) * 12, 0.1, long_name)],
        kept=[KeptName(0x300, long_name, tricky, 1.0, long_name)],
        dropped=[DroppedName(0x400, long_name, 0x10, long_name)],
        matched=5,
    )
    files = [FileRow(long_name, "386", 1, 1, 1, tricky), FileRow("b.sig")]
    for links in (True, False):
        markdown = apply_report("x", plan, renames, scanned=5, files=files, links=links)
        _check_bounded(markdown)
        rows = [line for line in markdown.splitlines() if line.startswith("| ") and ("0x" in line or "386" in line)]
        assert len(rows) == 3 + 1 + 1 + 1 + 1 + 1
        for line in rows:
            assert re.search(CLIPPED, line), line[:120]
            assert len(line) < 40 * MAX_NAME_SHOWN


def test_info_report_of_many_long_names_is_bounded():
    data = _long_sig(2001, lambda index: f"{index:05d}" + "_" * (LONG - 5))
    markdown = info_report(load_signatures(data, source="names.sig"))
    _check_bounded(markdown)
    assert "## Names (2001)" in markdown and re.search(CLIPPED, markdown)


def test_comments_and_tags_of_long_collisions_are_bounded():
    candidates = tuple(chr(65 + index) + "_" * (LONG - 1) for index in range(12))
    note = CollisionNote(0x10, "sub_10", candidates, 1.0, "collision")
    tag = collision_tag(note, "a.sig")
    comment = collision_comment(note, "a.sig")
    assert len(comment) <= 12 * (MAX_NAME_SHOWN + 32) + 64
    assert len(tag) < len(comment)
    assert names_source(tag, "a.sig") and names_source(comment, "a.sig") and not names_source(tag, "b.sig")
    assert comment.count(f"... ({LONG} characters)") == 12
    assert strip_comment(f"mine\n{comment}") == "mine" and strip_comment(comment, "a.sig") == ""


def test_short_names_are_never_clipped():
    name = "x" * MAX_NAME_SHOWN
    note = CollisionNote(0x10, "sub_10", (name, "_b"), 1.0, "collision")
    assert collision_tag(note, "s") == f"collision: {name}, _b (s)"


def test_tables_stop_at_the_character_limit(monkeypatch):
    monkeypatch.setattr(report, "MAX_TABLE_CHARS", 100)
    renames = [PlannedRename(i, "sub", f"_f{i}", 1.0, i, False) for i in range(50)]
    text = apply_report("x", Plan(renames=renames), renames, scanned=50, links=False)
    rows = [line for line in text.splitlines() if line.startswith("| 0x")]
    assert 1 < len(rows) < 50
    assert f"... {50 - len(rows)} more row(s) not shown" in text
