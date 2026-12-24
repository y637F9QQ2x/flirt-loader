"""Failed functions are counted, per-file revert keeps a chain of runs intact, run labels stay unique."""

from __future__ import annotations

import os

import pytest

import binaryninja as bn
from _bn_fixtures import COPY_AT, STRLEN_AT, build_view
from _flirt_helpers import known_pat_text
from flirt_loader import bn_adapter as adapter
from flirt_loader import runner
from flirt_loader.core.planner import Plan, PlannedRename
from flirt_loader.core.report import apply_report


def rename(address, name, *, old=None, source=""):
    return PlannedRename(address, old or f"sub_{address:x}", name, 1.0, address, False, False, source)


# ---------------------------------------------------------------------------
# functions whose matching raised are counted, logged and reported
# ---------------------------------------------------------------------------

def _break_reads_at(monkeypatch, *addresses):
    real = adapter.read_function_bytes

    def read(bv, address, length):
        if address in addresses:
            raise RuntimeError("read failed")
        return real(bv, address, length)

    monkeypatch.setattr(adapter, "read_function_bytes", read)


def test_scan_records_where_it_failed(monkeypatch):
    bv = build_view()
    _break_reads_at(monkeypatch, STRLEN_AT)
    signatures = runner.load_signatures(known_pat_text().encode(), source="known.pat")
    scan = adapter.scan_functions(bv, signatures, bv.functions)
    assert scan.failed == 1 and scan.failed_at == {STRLEN_AT} and STRLEN_AT not in scan.matches


def test_scan_records_a_failed_function_without_a_start():
    class Broken:
        @property
        def start(self):
            raise RuntimeError("gone")

        @property
        def symbol(self):
            return None

    bv = build_view()
    signatures = runner.load_signatures(known_pat_text().encode(), source="known.pat")
    scan = adapter.scan_functions(bv, signatures, [Broken()])
    assert scan.failed == 1 and scan.failed_at == {("unknown", 0)}


def test_failed_functions_are_reported(plugin_env, monkeypatch, tmp_path):
    path = tmp_path / "known.pat"
    path.write_text(known_pat_text(), encoding="ascii")
    _break_reads_at(monkeypatch, STRLEN_AT)
    bv = build_view()
    result = plugin_env.apply_signatures(bv, str(path), preview=True)
    assert result.failed == 1 and result.files[0].failed == 1
    warning = "1 function(s) could not be matched because reading or matching them failed; see the log"
    assert warning in result.warnings
    assert ("warn", "1 function(s) could not be matched (an error while reading or matching them); they are not "
                    "in the counts", "FLIRT Loader") in bn.LOG
    assert all(r.address != STRLEN_AT for r in result.applied)


def test_failed_functions_are_reported_per_file(plugin_env, monkeypatch, tmp_path):
    for name in ("a.pat", "b.pat"):
        (tmp_path / name).write_text(known_pat_text(), encoding="ascii")
    _break_reads_at(monkeypatch, STRLEN_AT, COPY_AT)
    result = plugin_env.apply_signatures(build_view(), [str(tmp_path / "a.pat"), str(tmp_path / "b.pat")],
                                         preview=True)
    # the same two functions failed for both files: two distinct functions, in the units of result.scanned
    assert result.failed == 2 and [item.failed for item in result.files] == [2, 2]
    assert ("2 function(s) could not be matched because reading or matching them failed (in 2 file(s): a.pat: 2, "
            "b.pat: 2); see the log") in result.warnings
    assert any(line.startswith("a.pat: 2 function(s) could not be matched") for _, line, _ in bn.LOG)


def test_no_failure_adds_nothing(plugin_env, tmp_path):
    path = tmp_path / "known.pat"
    path.write_text(known_pat_text(), encoding="ascii")
    result = plugin_env.apply_signatures(build_view(), str(path), preview=True)
    assert result.failed == 0 and result.files[0].failed == 0
    assert not any("could not be matched" in warning for warning in result.warnings)


def test_a_failure_in_a_reference_pass_is_counted_once(monkeypatch):
    """A function that fails in two later passes is one failed function."""
    result = runner.RunResult()
    item = runner.FileResult("x.pat", "x.pat")
    runner._report_failed(result, [item], {"x.pat": {0x10, 0x20} | {0x10}})
    assert (result.failed, item.failed) == (2, 2)
    assert result.warnings == ["2 function(s) could not be matched because reading or matching them failed; "
                               "see the log"]


def test_a_rescan_failure_is_counted(plugin_env, monkeypatch, tmp_path):
    """A function that matched in the first pass but fails when references are checked again is counted."""
    from test_plugin_workflows import _callee_pat, _callee_view

    real = adapter.read_function_bytes
    calls = {"n": 0}

    def read(bv, address, length):
        if address == 0x1100:
            calls["n"] += 1
            if calls["n"] > 1:  # the first pass reads it fine, the reference pass fails
                raise RuntimeError("read failed")
        return real(bv, address, length)

    monkeypatch.setattr(adapter, "read_function_bytes", read)
    result = plugin_env.apply_signatures(_callee_view(), _callee_pat(tmp_path), preview=True)
    assert result.passes == 2 and result.failed == 1 and result.files[0].failed == 1
    assert all(r.address != 0x1100 for r in result.applied)


def test_the_report_shows_the_failure_warning(plugin_env, monkeypatch, tmp_path):
    path = tmp_path / "known.pat"
    path.write_text(known_pat_text(), encoding="ascii")
    _break_reads_at(monkeypatch, STRLEN_AT)
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("open_filename", str(path))
    plugin_env.cmd_preview(bv)
    (_, markdown, _), = bv.reports
    assert "## Warnings" in markdown and r"1 function\(s\) could not be matched" in markdown
    assert apply_report  # the same report builder the commands use


# ---------------------------------------------------------------------------
# per-file revert of a name that a later run replaced
# ---------------------------------------------------------------------------

def _chain(bv, first_name="_a", middle=None):
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, first_name, source="a.sig")]), source="a.sig")
    old = bv.get_function_at(STRLEN_AT).name
    if middle is not None:
        bv.get_function_at(STRLEN_AT).name = middle
        old = middle
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_b", old=old, source="b.sig")]), source="b.sig")
    assert bv.get_function_at(STRLEN_AT).name == "_b"


def test_removing_the_earlier_file_hands_its_previous_name_on():
    bv = build_view()
    _chain(bv)
    outcome = adapter.remove_applied_detailed(bv, "a.sig")
    assert (outcome.restored, outcome.kept) == (0, 0)
    assert bv.get_function_at(STRLEN_AT).name == "_b"
    left = adapter.load_records(bv)["renames"]
    assert [(r["source"], r["previous"]) for r in left] == [("b.sig", "sub_401000")]
    outcome = adapter.remove_applied_detailed(bv, "b.sig")
    assert outcome.restored == 1
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000"  # not the removed file's "_a"


def test_removing_the_later_file_first_still_restores_the_earlier_name():
    bv = build_view()
    _chain(bv)
    adapter.remove_applied_detailed(bv, "b.sig")
    assert bv.get_function_at(STRLEN_AT).name == "_a"
    adapter.remove_applied_detailed(bv, "a.sig")
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000"


def test_a_user_rename_between_the_runs_is_still_kept():
    bv = build_view()
    _chain(bv, middle="mine")
    outcome = adapter.remove_applied_detailed(bv, "a.sig")
    assert (outcome.restored, outcome.kept) == (0, 1)
    left = adapter.load_records(bv)["renames"]
    assert [(r["source"], r["previous"]) for r in left] == [("b.sig", "mine")]
    adapter.remove_applied_detailed(bv, "b.sig")
    assert bv.get_function_at(STRLEN_AT).name == "mine"


def test_a_user_defined_previous_name_moves_with_its_type():
    bv = build_view()
    bv.get_function_at(STRLEN_AT).name = "original"
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_a", old="original", source="a.sig")]), source="a.sig")
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_b", old="_a", source="b.sig")]), source="b.sig")
    first = adapter.load_records(bv)["renames"][0]
    adapter.remove_applied_detailed(bv, "a.sig")
    (left,) = adapter.load_records(bv)["renames"]
    assert (left["previous"], left["previous_user"], left["previous_type"]) == (
        "original", True, first["previous_type"])
    adapter.remove_applied_detailed(bv, "b.sig")
    assert bv.get_function_at(STRLEN_AT).name == "original"


def test_a_demangled_name_is_recognized_as_the_later_previous_name():
    bv = build_view()
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "?foo@@YAHH@Z", source="a.sig")]), source="a.sig")
    assert bv.get_symbol_at(STRLEN_AT).short_name == "foo"
    # Binary Ninja reports the demangled short name as the function name the next run records
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_b", old="foo", source="b.sig")]), source="b.sig")
    outcome = adapter.remove_applied_detailed(bv, "a.sig")
    assert outcome.kept == 0
    adapter.remove_applied_detailed(bv, "b.sig")
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000"


def test_the_same_file_twice_around_another_one():
    """a.sig, then b.sig, then a.sig again: removing a.sig leaves b.sig restoring the original name."""
    bv = build_view()
    _chain(bv)
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_a2", old="_b", source="a.sig")]), source="a.sig")
    outcome = adapter.remove_applied_detailed(bv, "a.sig")
    assert (outcome.restored, outcome.kept) == (1, 0)
    assert bv.get_function_at(STRLEN_AT).name == "_b"
    adapter.remove_applied_detailed(bv, "b.sig")
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000"


def test_splice_needs_a_later_record_with_a_user_previous_name():
    record = {"name": "_a", "previous": "sub_1", "previous_user": False}
    bv = build_view()
    assert not adapter._splice_superseded(bv, record, None)
    assert not adapter._splice_superseded(bv, record, {"previous": "_a", "previous_user": False})
    assert not adapter._splice_superseded(bv, record, {"previous": None, "previous_user": True})
    assert not adapter._splice_superseded(bv, {"name": None}, {"previous": "_a", "previous_user": True})
    later = {"previous": "_a", "previous_user": True, "previous_type": 5}
    assert adapter._splice_superseded(bv, record, later)
    assert later == {"previous": "sub_1", "previous_user": False, "previous_type": 0}


def test_full_remove_is_unchanged_for_a_chain():
    bv = build_view()
    _chain(bv)
    outcome = adapter.remove_applied_detailed(bv)
    assert outcome.restored == 2 and bv.get_function_at(STRLEN_AT).name == "sub_401000"


# ---------------------------------------------------------------------------
# every file of a run gets its own label
# ---------------------------------------------------------------------------

def test_unique_source_labels():
    assert runner._unique_source("dir/a.pat", set()) == "a.pat"
    assert runner._unique_source("dir/a.pat", {"a.pat"}) == "dir/a.pat"
    assert runner._unique_source("a.pat", {"a.pat"}) == os.path.abspath("a.pat")
    absolute = os.path.abspath("a.pat")
    assert runner._unique_source(absolute, {"a.pat", absolute}) == f"{absolute} (2)"
    assert runner._unique_source(absolute, {"a.pat", absolute, f"{absolute} (2)"}) == f"{absolute} (3)"


def test_a_relative_and_a_folder_file_of_the_same_name_stay_apart(plugin_env, tmp_path, monkeypatch):
    sub = tmp_path / "dir"
    sub.mkdir()
    (sub / "a.pat").write_text(known_pat_text(), encoding="ascii")
    (tmp_path / "a.pat").write_text(known_pat_text().splitlines()[2] + "\n---\n", encoding="ascii")
    monkeypatch.chdir(tmp_path)
    result = plugin_env.apply_signatures(build_view(), [os.path.join("dir", "a.pat"), "a.pat"], preview=True)
    assert [item.source for item in result.files] == ["a.pat", str(tmp_path / "a.pat")]
    assert [item.matched for item in result.files] == [4, 1]


def test_the_same_file_given_twice_keeps_both_labels(plugin_env, tmp_path):
    path = str(tmp_path / "a.pat")
    (tmp_path / "a.pat").write_text(known_pat_text(), encoding="ascii")
    result = plugin_env.apply_signatures(build_view(), [path, path, path], preview=True)
    labels = [item.source for item in result.files]
    assert labels == ["a.pat", path, f"{os.path.abspath(path)} (2)"]
    assert len(set(labels)) == 3 and all(item.matched == 4 for item in result.files)


@pytest.mark.parametrize("name", ["lib.pat", "LIB.SIG"])
def test_distinct_basenames_keep_their_labels(name):
    assert runner._unique_source(os.path.join("x", name), {"other.pat"}) == name
