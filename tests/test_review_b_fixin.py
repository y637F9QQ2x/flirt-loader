"""Failed functions are counted once and apart from the scanned ones; a created function survives no per-file Remove."""

from __future__ import annotations

import binaryninja as bn
from _bn_fixtures import COPY_AT, STRLEN_AT, build_view
from _flirt_helpers import known_pat_text
from flirt_loader import bn_adapter as adapter
from flirt_loader import runner
from flirt_loader.core.planner import Plan, PlannedRename

NEW_AT = 0x401080  # no function starts here in build_view()


# ---------------------------------------------------------------------------
# failed functions: distinct, in the units of the scanned count
# ---------------------------------------------------------------------------

def _break_reads_at(monkeypatch, *addresses):
    real = adapter.read_function_bytes

    def read(bv, address, length):
        if address in addresses:
            raise RuntimeError("read failed")
        return real(bv, address, length)

    monkeypatch.setattr(adapter, "read_function_bytes", read)


def test_a_function_failing_for_several_files_counts_once(plugin_env, monkeypatch, tmp_path):
    paths = []
    for name in ("a.pat", "b.pat", "c.pat"):
        (tmp_path / name).write_text(known_pat_text(), encoding="ascii")
        paths.append(str(tmp_path / name))
    _break_reads_at(monkeypatch, STRLEN_AT)
    bv = build_view()
    result = plugin_env.apply_signatures(bv, paths, preview=True)
    assert result.failed == 1 and [item.failed for item in result.files] == [1, 1, 1]
    assert result.failed + result.scanned <= len(bv.functions)
    assert ("1 function(s) could not be matched because reading or matching them failed (in 3 file(s): a.pat: 1, "
            "b.pat: 1, c.pat: 1); see the log") in result.warnings


def test_the_per_file_detail_is_capped(monkeypatch):
    result = runner.RunResult()
    count = runner.MAX_FAILED_FILES_LISTED + 3
    items = [runner.FileResult(f"f{index}.pat", f"f{index}.pat") for index in range(count)]
    runner._report_failed(result, items, {item.source: {0x10} for item in items})
    assert result.failed == 1
    (warning,) = result.warnings
    assert f"in {count} file(s): " in warning and "... and 3 more" in warning
    assert f"f{runner.MAX_FAILED_FILES_LISTED - 1}.pat: 1" in warning
    assert f"f{runner.MAX_FAILED_FILES_LISTED}.pat" not in warning
    assert sum(1 for _, line, _ in bn.LOG if "could not be matched" in line) == count  # the log names every file


def test_a_rescan_failure_leaves_the_scanned_count(plugin_env, monkeypatch, tmp_path):
    """A function scanned in the first pass that fails in a reference pass is counted only as failed."""
    from test_plugin_workflows import _callee_pat, _callee_view

    real = adapter.read_function_bytes
    calls = {"n": 0}

    def read(bv, address, length):
        if address == 0x1100:
            calls["n"] += 1
            if calls["n"] > 1:
                raise RuntimeError("read failed")
        return real(bv, address, length)

    monkeypatch.setattr(adapter, "read_function_bytes", read)
    result = plugin_env.apply_signatures(_callee_view(), _callee_pat(tmp_path), preview=True)
    assert result.passes == 2 and result.failed == 1
    assert (result.scanned, result.files[0].scanned) == (1, 1)
    assert ("warn", "1 function(s) could not be matched (an error while reading or matching them); they are not "
                    "in the counts", "FLIRT Loader") in bn.LOG


def test_every_function_failing_is_not_reported_as_an_empty_view(plugin_env, monkeypatch, tmp_path):
    path = tmp_path / "k.pat"
    path.write_text(known_pat_text(), encoding="ascii")
    bv = build_view()
    monkeypatch.setattr(adapter, "read_function_bytes", lambda *_: (_ for _ in ()).throw(RuntimeError("no")))
    result = plugin_env.apply_signatures(bv, str(path), preview=True)
    assert result.scanned == 0 and result.failed > 0
    assert result.unscanned_reason == (
        f"No function was scanned: matching failed for every function ({result.failed}); see the log.")
    assert "no functions with code yet" not in result.unscanned_reason


def test_a_view_without_functions_keeps_its_reason():
    assert runner._unscanned_reason([], False, []) == (
        "No function was scanned: the view has no functions with code yet. Wait for the analysis to finish.")


def test_rescan_failing_every_scanned_function_explains_the_zero(monkeypatch):
    result = runner.RunResult()
    item = runner.FileResult("x.pat", "x.pat")  # scanned dropped to 0 by rescan failures
    runner._report_failed(result, [item], {"x.pat": {0x10, 0x20}})
    assert result.scanned == 0
    assert result.unscanned_reason == "No function was scanned: matching failed for every function (2); see the log."


# ---------------------------------------------------------------------------
# a function created by a file whose name a later file replaced
# ---------------------------------------------------------------------------

def _created_chain(bv):
    assert bv.get_function_at(NEW_AT) is None
    first = PlannedRename(NEW_AT, f"sub_{NEW_AT:x}", "_a", 1.0, NEW_AT, True, True, "a.sig")
    outcome = adapter.apply_plan(bv, Plan(renames=[first]), source="a.sig")
    assert outcome.created == 1 and bv.get_function_at(NEW_AT) is not None
    second = PlannedRename(NEW_AT, "_a", "_b", 1.0, NEW_AT, False, False, "b.sig")
    adapter.apply_plan(bv, Plan(renames=[second]), source="b.sig")
    assert bv.get_function_at(NEW_AT).name == "_b"


def test_a_created_function_is_removed_after_per_file_removes_in_order():
    bv = build_view()
    _created_chain(bv)
    adapter.remove_applied_detailed(bv, "a.sig")
    assert bv.get_function_at(NEW_AT) is not None  # b.sig's name is still applied
    (left,) = adapter.load_records(bv)["renames"]
    assert left["source"] == "b.sig" and left.get("created_function") is True
    outcome = adapter.remove_applied_detailed(bv, "b.sig")
    assert outcome.functions == 1 and outcome.restored == 1
    assert bv.get_function_at(NEW_AT) is None
    assert not adapter.load_records(bv)["renames"]


def test_a_created_function_is_removed_after_per_file_removes_in_reverse_order():
    bv = build_view()
    _created_chain(bv)
    adapter.remove_applied_detailed(bv, "b.sig")
    adapter.remove_applied_detailed(bv, "a.sig")
    assert bv.get_function_at(NEW_AT) is None


def test_splice_without_a_created_function_adds_no_flag():
    bv = build_view()
    record = {"name": "_a", "previous": "sub_1", "previous_user": False}
    later = {"previous": "_a", "previous_user": True}
    assert adapter._splice_superseded(bv, record, later)
    assert "created_function" not in later


def test_a_failing_copy_function_is_unaffected(plugin_env, monkeypatch, tmp_path):
    """Control: one file, one failing function: the single-file warning keeps its wording."""
    path = tmp_path / "known.pat"
    path.write_text(known_pat_text(), encoding="ascii")
    _break_reads_at(monkeypatch, COPY_AT)
    result = plugin_env.apply_signatures(build_view(), str(path), preview=True)
    assert result.failed == 1
    assert ("1 function(s) could not be matched because reading or matching them failed; see the log"
            in result.warnings)
