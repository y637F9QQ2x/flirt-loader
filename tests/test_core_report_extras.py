"""Report additions: navigation links, preview, per-file table, near misses, hints, names listing."""

from __future__ import annotations

from _flirt_helpers import known_pat_text
from test_core_report import COLLISION, MODULE_RENAME, RENAME
from flirt_loader.core import report
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.pat_parser import parse_pat
from flirt_loader.core.planner import CollisionNote, DroppedName, KeptName, NearMiss, Plan, PlannedRename
from flirt_loader.core.report import (
    COMMENT_PREFIX,
    FileRow,
    address_cell,
    apply_report,
    collision_tag,
    info_report,
    nothing_applied_hints,
    rename_tag,
    strip_comment,
)
from flirt_loader.core.sig_writer import sig_from_patterns, write_sig

CREATED = PlannedRename(0x401080, "sub_401080", "_part", 0.9, 0x401000, True, True, "b.sig")


def test_address_cells():
    assert address_cell(0x401000) == "[0x401000](binaryninja://?expr=0x401000)"
    assert address_cell(0x401000, links=False) == "0x401000"


def test_tags_and_source_specific_stripping():
    assert rename_tag(RENAME, "a.sig") == "_strlen (signature match, 88%, a.sig)"
    assert rename_tag(CREATED, "a.sig") == "_part (from module matched at 0x401000, 90%, b.sig)"
    assert collision_tag(COLLISION, "a.sig") == "collision: _a, _b (a.sig)"
    note = CollisionNote(1, "", ("_x", "_y"), 1.0, "conflict", "c.sig")
    assert collision_tag(note, "a.sig") == "conflicting module names: _x, _y (c.sig)"
    comment = "\n".join(["user", f"{COMMENT_PREFIX} _f (signature match, 50%, a.sig)",
                         f"{COMMENT_PREFIX} collision: _a, _b (b.sig)"])
    assert strip_comment(comment, "a.sig") == f"user\n{COMMENT_PREFIX} collision: _a, _b (b.sig)"
    assert strip_comment(comment, "b.sig") == f"user\n{COMMENT_PREFIX} _f (signature match, 50%, a.sig)"
    assert strip_comment(comment, "other.sig") == comment
    assert strip_comment(comment) == "user"


def test_problems_notes_and_created_functions():
    plan = Plan(renames=[CREATED], matched=1)
    text = apply_report("lib.sig", plan, [CREATED], scanned=3, problems=["processor *ARM*"], notes=["waited"])
    assert text.index("**Warning: processor \\*ARM\\***") < text.index("- functions scanned: 3")
    assert "## Notes" in text and "- waited" in text
    assert "- functions created for module names: 1" in text
    assert "| module name (new function) |" in text
    assert "Why nothing" not in text


def test_preview_wording():
    plan = Plan(renames=[RENAME], matched=1)
    text = apply_report("lib.sig", plan, [RENAME], scanned=1, preview=True)
    assert text.startswith("# FLIRT Loader preview: lib\\.sig")
    assert "**Preview** - nothing was changed." in text
    assert "- names that would be applied: 1" in text and "## Names that would be applied" in text
    created = apply_report("lib.sig", Plan(renames=[CREATED]), [CREATED], scanned=1, preview=True)
    assert "- functions to be created for module names: 1" in created
    empty = apply_report("lib.sig", Plan(), [], scanned=0, preview=True)
    assert "## Why nothing would be applied" in empty


def test_near_misses_kept_and_dropped_tables():
    plan = Plan(
        matched=3,
        below_threshold=1,
        skipped_named=1,
        near_misses=[NearMiss(0x10, "sub_10", ("_weak",), 0.25)],
        kept=[KeptName(0x20, "main", "_strlen", 0.9)],
        dropped=[DroppedName(0x30, "_orphan", 0x10)],
    )
    text = apply_report("x", plan, [], scanned=3, min_confidence=0.5)
    assert "## Below the confidence threshold" in text
    assert "| [0x10](binaryninja://?expr=0x10) | sub\\_10 | \\_weak | 25% |" in text
    assert "## Kept existing names" in text and "| main | \\_strlen | 90% |" in text
    assert "## Module names without a function" in text
    assert "| [0x30](binaryninja://?expr=0x30) | \\_orphan | [0x10](binaryninja://?expr=0x10) |" in text
    assert "- module names without a function (not applied): 1" in text
    assert "## Why nothing was applied" in text
    assert "below the 50% minimum confidence" in text and "`flirt_loader.renameNamedFunctions`" in text
    assert "flirt_loader.createFunctions" in text


def test_files_table_and_file_column():
    rows = [FileRow("a.sig", "386", 10, 4, 3, "used"), FileRow("b.sig", "ARM", 5, 0, 0, "skipped: processor")]
    renames = [RENAME, CREATED]
    plan = Plan(renames=renames, collisions=[CollisionNote(0x50, "sub_50", ("_p", "_q"), 1.0, "collision", "a.sig")],
                matched=3)
    text = apply_report("2 signature files", plan, renames, scanned=7, files=rows)
    assert "## Signature files" in text
    assert "| a\\.sig | 386 | 10 | 4 | 3 | used |" in text
    assert "| b\\.sig | ARM | 5 | 0 | 0 | skipped: processor |" in text
    assert "| Address | Previous name | New name | Confidence | Kind | Matched at | File |" in text
    assert text.count("| 2 signature files |") == 1  # a rename without its own source falls back to the run's
    assert "| b\\.sig |" in text.split("## Applied names")[1]
    single = apply_report("a.sig", plan, renames, scanned=7, files=rows[:1])
    assert "| File |" not in single.split("## Applied names")[1]


def test_nothing_applied_hints():
    assert nothing_applied_hints(Plan(), scanned=0) == [
        "No function was scanned: the view has no functions with code yet."
    ]
    assert nothing_applied_hints(Plan(), scanned=0, unscanned_reason="stub") == ["stub"]
    (no_match,) = nothing_applied_hints(Plan(), scanned=5)
    assert no_match.startswith("No function matched the signatures.")
    plan = Plan(matched=4, below_threshold=1, skipped_named=1, unchanged=1,
                collisions=[COLLISION], dropped=[DroppedName(1, "_n", 0)])
    hints = nothing_applied_hints(plan, scanned=5, min_confidence=0.7)
    assert len(hints) == 5
    assert hints[0].startswith("1 match(es) scored below the 70% minimum confidence")
    assert "flirt_loader.renameNamedFunctions" in hints[1]
    assert "Collisions and conflicts" in hints[2]
    assert hints[3] == "1 function(s) already carry the name from the signatures."
    assert "flirt_loader.createFunctions" in hints[4]
    assert "below the minimum" in nothing_applied_hints(Plan(matched=1, below_threshold=1), scanned=1)[0]


def test_cancelled_report_has_no_hints():
    text = apply_report("x", Plan(), [], scanned=0, cancelled=True)
    assert "Why nothing" not in text and "**Cancelled**" in text


def test_info_report_for_pat_lists_names():
    text = info_report(load_signatures(known_pat_text().encode(), source="known.pat"))
    assert "| Processor | any (.pat files do not name one) |" in text
    assert "## Names (3)" in text and "| \\_copy\\_bytes | 0x0 | 0x3b | 10 |  |" in text


def test_info_report_header_count_and_startup(monkeypatch):
    sig = sig_from_patterns(parse_pat(known_pat_text()))
    sig.header.module_count = 9
    sig.header.features |= 0x01
    text = info_report(load_signatures(write_sig(sig), source="s.sig"))
    assert "| Modules announced by the header | 9 (the file contains 3) |" in text
    assert "startup signature file" in text
    assert "header announces 9 modules" in text  # the warning explains it as well
    monkeypatch.setattr(report, "MAX_REPORT_ROWS", 2)
    capped = info_report(load_signatures(known_pat_text().encode()))
    assert "## Names (3)" in capped and "... 1 more row(s) not shown" in capped


def test_info_report_lists_local_names():
    line = known_pat_text().splitlines()[0].replace(":0000 _my_strlen", ":0000 _my_strlen :0004@ _local")
    text = info_report(load_signatures(line.encode()))
    assert "| \\_local | 0x4 | 0x14 | 0 | local |" in text
    sig_text = info_report(load_signatures(write_sig(sig_from_patterns(parse_pat(line)))))
    assert "| \\_local | 0x4 | 0x14 | 0 | local |" in sig_text


def test_unnamed_publics_are_not_listed():
    from flirt_loader.core.loader import SignatureSet
    from flirt_loader.core.matcher import Matcher
    from flirt_loader.core.sig_model import SigFile, SigModule, SigNode, SigPublic

    tree = SigNode(b"", b"", [SigNode(b"\x90" * 32, b"\xff" * 32, [], [
        SigModule(0, 0, 0x20, [SigPublic(0, ""), SigPublic(4, "_named")])
    ])])
    sig = SigFile(10, "386", tree)
    text = info_report(SignatureSet("odd.sig", "sig", "", Matcher(sig), 1, 0, sig))
    assert "## Names (1)" in text and "\\_named" in text


# ---------------------------------------------------------------------------
# which signature files a plugin comment or tag names
# ---------------------------------------------------------------------------

def test_names_source_reads_the_source_list_of_collisions():
    two = CollisionNote(1, "", ("_a", "_b"), 1.0, "collision", "a.sig, b.sig")
    tag = collision_tag(two, "run")
    assert tag == "collision: _a, _b (a.sig, b.sig)"
    for text in (tag, f"{COMMENT_PREFIX} {tag}"):
        assert report.names_source(text, "a.sig") and report.names_source(text, "b.sig")
        assert not report.names_source(text, "sig") and not report.names_source(text, "a.sig, b")
    three = collision_tag(CollisionNote(1, "", ("_a", "_b"), 1.0, "conflict", "a.sig, b.sig, c.sig"), "run")
    assert all(report.names_source(three, name) for name in ("a.sig", "b.sig", "c.sig"))
    assert not report.names_source(three, "b")
    comment = "\n".join(["user", f"{COMMENT_PREFIX} {tag}", f"{COMMENT_PREFIX} _f (signature match, 50%, c.sig)"])
    # either file of the collision removes it; before, only the last one did
    assert strip_comment(comment, "a.sig") == f"user\n{COMMENT_PREFIX} _f (signature match, 50%, c.sig)"
    assert strip_comment(comment, "b.sig") == f"user\n{COMMENT_PREFIX} _f (signature match, 50%, c.sig)"
    assert strip_comment(comment, "c.sig") == f"user\n{COMMENT_PREFIX} {tag}"


def test_names_source_of_renames_compares_the_whole_file_name():
    tag = rename_tag(RENAME, "a.sig")
    assert report.names_source(tag, "a.sig")
    assert not report.names_source(tag, "88%") and not report.names_source(tag, "signature match")
    module = rename_tag(CREATED, "run")
    assert module == "_part (from module matched at 0x401000, 90%, b.sig)"
    assert report.names_source(module, "b.sig") and not report.names_source(module, "run")
    joined = rename_tag(RENAME, "a.sig, b.sig")  # a rename names exactly one (here odd) file
    assert report.names_source(joined, "a.sig, b.sig") and not report.names_source(joined, "a.sig")


def test_names_source_with_parentheses_in_names_and_files():
    note = CollisionNote(1, "", ("f(int)", "g(char)"), 1.0, "collision", "vc32 (old).sig, x.sig")
    tag = collision_tag(note, "run")
    assert report.names_source(tag, "vc32 (old).sig") and report.names_source(tag, "x.sig")
    assert not report.names_source(tag, "(old).sig") and not report.names_source(tag, "old).sig")
    renamed = rename_tag(PlannedRename(1, "sub_1", "f(int)", 1.0, 1, False, False, "lib (v2).sig"), "run")
    assert report.names_source(renamed, "lib (v2).sig") and not report.names_source(renamed, "v2")


def test_names_source_boundaries():
    assert not report.names_source("", "a.sig")
    assert not report.names_source("anything (a.sig)", "")
    assert not report.names_source("no parentheses", "a.sig")
    assert report.names_source("(a.sig)", "a.sig")  # no group after a space: falls back to the end of the text
    assert report.names_source("x (a).sig)", "a).sig")  # unbalanced: falls back to the end of the text
    assert not report.names_source("x (a).sig)", "b.sig")
    assert report.names_source("x (b, a).sig)", "a).sig")
    assert not report.names_source("x (y)z", "y")  # does not end with the group


# ---------------------------------------------------------------------------
# why module names got no function
# ---------------------------------------------------------------------------

DROPPED = [DroppedName(0x30, "_orphan", 0x10)]


def _dropped_hint(plan, **kwargs):
    (hint,) = [item for item in nothing_applied_hints(plan, scanned=3, **kwargs) if "module name(s)" in item]
    return hint


def test_dropped_hint_when_functions_could_be_created():
    """With "Create functions" in effect, names are dropped only where no function can be created."""
    plan = Plan(matched=1, dropped=DROPPED, create_functions=True)
    hint = _dropped_hint(plan, create_functions=True)
    assert hint.startswith("1 module name(s) were not applied")
    assert "not executable code" in hint and "import or external symbol" in hint
    assert "flirt_loader.createFunctions" not in hint and "enable" not in hint
    text = apply_report("x", plan, [], scanned=3, create_functions=True)
    section = text.split("## Module names without a function")[1]
    assert "not executable code" in section and "flirt_loader.createFunctions" not in text


def test_dropped_hint_when_the_setting_is_off():
    plan = Plan(matched=1, dropped=DROPPED)
    for setting in (False, None):
        hint = _dropped_hint(plan, create_functions=setting)
        assert "enable \"Create functions for module names\" (`flirt_loader.createFunctions`)" in hint
        assert "applyModuleNames" not in hint


def test_dropped_hint_when_module_names_are_off():
    plan = Plan(matched=1, dropped=DROPPED, apply_module_names=False)
    hint = _dropped_hint(plan, create_functions=True)
    assert "flirt_loader.applyModuleNames" in hint and "flirt_loader.createFunctions" not in hint
    both = _dropped_hint(plan, create_functions=False)
    assert "`flirt_loader.createFunctions`) and \"Apply other names" in both


def test_dropped_hint_for_the_current_function_command():
    plan = Plan(matched=1, dropped=DROPPED, apply_module_names=False)
    hint = _dropped_hint(plan, create_functions=True, single_function=True)
    assert "changes only the selected function" in hint and "enable" not in hint
    text = apply_report("x", plan, [], scanned=1, create_functions=True, single_function=True)
    assert "changes only the selected function" in text.split("## Module names without a function")[1]


def test_dropped_reason_when_nothing_explains_it():
    plan = Plan(matched=1, dropped=DROPPED)  # setting on and module names on, yet nothing was created
    assert report.dropped_names_reason(plan, create_functions=True) == (
        "No function starts at their addresses, and this run did not create functions."
    )


def test_plan_records_its_switches():
    from flirt_loader.core.planner import plan_renames

    plan = plan_renames({}, {}, min_confidence=0.5, apply_module_names=False, create_functions=True)
    assert (plan.apply_module_names, plan.create_functions) == (False, True)
    assert (Plan().apply_module_names, Plan().create_functions) == (True, False)
