from __future__ import annotations

import pytest

from _flirt_helpers import known_pat_text
from test_core_sig_parser import KAT_V10
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.planner import CollisionNote, NearMiss, Plan, PlannedRename
from flirt_loader.core import report
from flirt_loader.core.report import (
    COMMENT_PREFIX,
    apply_report,
    collision_comment,
    comment_lines,
    escape_markdown,
    info_report,
    merge_comment,
    rename_comment,
    strip_comment,
)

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


@pytest.mark.parametrize("separator", [" ", " ", "\x85"])
def test_names_with_unicode_line_separators_stay_on_one_comment_line(separator):
    """str.splitlines would split these; a plugin line must be removed whole, keeping only the user's text."""
    comment = f"[FLIRT] a{separator}b (signature match, 100%, x.sig)\nuser"
    assert strip_comment(comment) == "user"
    assert strip_comment(comment, "x.sig") == "user"
    assert strip_comment(comment, "y.sig") == comment
    assert merge_comment(comment, "[FLIRT] new") == "user\n[FLIRT] new"


def test_comment_lines_split_only_at_line_feeds_and_carriage_returns():
    assert comment_lines("a\r\nb\rc\nd") == ["a", "b", "c", "d"]
    assert comment_lines("a b\x85c") == ["a b\x85c"]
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
