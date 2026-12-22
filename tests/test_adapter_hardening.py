"""Regression tests: cancellable waits and loading, undo-record lock, function platforms, folder check."""

from __future__ import annotations

import os
import threading
import time

import pytest

import binaryninja as bn
from _bn_fixtures import STRLEN_AT, WRAPPER_AT, build_view
from _flirt_helpers import known_pat_text
from flirt_loader import bn_adapter as adapter
from flirt_loader import runner
from flirt_loader.core.errors import CANCEL_POLL_INTERVAL
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.planner import Plan, PlannedRename

NEW_AT = 0x401080  # no function starts here in build_view()


@pytest.fixture
def signatures():
    return load_signatures(known_pat_text().encode(), source="known.pat")


# --- waiting for the analysis can be cancelled ----------------------------------------------------------------------

def test_wait_for_analysis_polls_and_can_be_cancelled(monkeypatch):
    monkeypatch.setattr(adapter, "ANALYSIS_POLL_SECONDS", 0.001)
    bv = build_view()
    bv.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.AnalyzeState, 1, 2)
    bv.analysis_busy_polls = None  # the analysis never finishes

    def blocked():
        raise AssertionError("update_analysis_and_wait blocks until the analysis is done")

    bv.update_analysis_and_wait = blocked
    polls = [0]

    def cancel_on_third_poll():
        polls[0] += 1
        return polls[0] >= 3

    note = adapter.wait_for_analysis(bv, None, cancel_on_third_poll)
    assert "cancelled" in note and polls[0] == 3 and bv.analysis_updates == 1
    # the analysis finishes after a few polls: the usual note
    bv.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.DisassembleState)
    bv.analysis_busy_polls = 2
    assert adapter.wait_for_analysis(bv, None, lambda: False) == (
        "Waited for Binary Ninja's analysis to finish before matching."
    )


def test_run_stops_when_cancelled_while_waiting_for_the_analysis(monkeypatch, tmp_path):
    monkeypatch.setattr(adapter, "ANALYSIS_POLL_SECONDS", 0.001)
    path = tmp_path / "known.pat"
    path.write_text(known_pat_text(), encoding="utf-8")
    bv = build_view()
    bv.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.AnalyzeState, 1, 2)
    bv.analysis_busy_polls = None
    bv.update_analysis_and_wait = lambda: (_ for _ in ()).throw(AssertionError("blocking wait"))
    polls = [0]

    def cancel_later():
        polls[0] += 1
        return polls[0] > 3

    result = runner.run(bv, [str(path)], runner.Options(), should_cancel=cancel_later)
    assert result.cancelled and result.scanned == 0
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000"


# --- loading a signature file can be cancelled ----------------------------------------------------------------------

def test_run_cancels_while_loading(tmp_path):
    lines = ["55" + ".." * 31 + f" 00 0000 0001 :0000 _n{index:05d}" for index in range(CANCEL_POLL_INTERVAL + 5)]
    path = tmp_path / "many.pat"
    path.write_text("\n".join(lines), encoding="utf-8")
    calls = [0]

    def cancel_after_first():
        calls[0] += 1
        return calls[0] > 1  # the check before the file passes; the poll inside the parser cancels

    result = runner.run(build_view(), [str(path)], runner.Options(), should_cancel=cancel_after_first)
    assert result.cancelled and result.files[0].signatures is None and calls[0] == 2


# --- functions created for module names get the matched function's platform -----------------------------------------

def test_created_function_uses_the_platform_of_the_matched_function():
    bv = build_view()
    source = bv.get_function_at(STRLEN_AT)
    thumb = bn.Platform("linux-thumb2")
    source._platform = thumb
    plan = Plan(renames=[PlannedRename(NEW_AT, "", "_second", 1.0, STRLEN_AT, True, create_function=True)])
    outcome = adapter.apply_plan(bv, plan, source="known.pat")
    assert outcome.created == 1
    assert bv.get_function_at(NEW_AT).platform is thumb
    # an unknown source function: the view's default platform
    other = Plan(renames=[PlannedRename(NEW_AT + 0x10, "", "_third", 1.0, 0xDEAD, True, create_function=True)])
    adapter.apply_plan(bv, other, source="known.pat")
    assert bv.get_function_at(NEW_AT + 0x10).platform is bv.platform


# --- undo records are updated by one task of a view at a time -------------------------------------------------------

def _rename(address, name):
    return PlannedRename(address, f"sub_{address:x}", name, 1.0, address, False)


def test_concurrent_tasks_do_not_lose_undo_records():
    bv = build_view()
    inside = threading.Event()
    release = threading.Event()

    def hold_first_apply():
        inside.set()
        assert release.wait(10)
        return False

    first = threading.Thread(target=lambda: adapter.apply_plan(
        bv, Plan(renames=[_rename(STRLEN_AT, "_first")]), source="a.pat", should_cancel=hold_first_apply,
    ))
    first.start()
    assert inside.wait(10)
    second = threading.Thread(target=lambda: adapter.apply_plan(
        bv, Plan(renames=[_rename(WRAPPER_AT, "_second")]), source="b.pat",
    ))
    second.start()
    second.join(0.5)
    assert second.is_alive()  # waits for the first task's records
    release.set()
    first.join(10)
    second.join(10)
    names = [record["name"] for record in adapter.load_records(bv)["renames"]]
    assert names == ["_first", "_second"]


def test_waiting_for_the_records_lock_can_be_cancelled(monkeypatch):
    monkeypatch.setattr(adapter, "RECORDS_LOCK_POLL_SECONDS", 0.01)
    bv = build_view()
    with adapter._records_lock(bv):
        outcome = adapter.apply_plan(bv, Plan(renames=[_rename(STRLEN_AT, "_x")]), source="a.pat",
                                     should_cancel=lambda: True)
    assert outcome.cancelled and bv.get_function_at(STRLEN_AT).name == "sub_401000"


def test_records_lock_is_per_session():
    class File:
        session_id = 7

    class View:
        file = File()

    assert adapter._records_key(View()) == ("session", 7)
    bv = build_view()
    assert adapter._records_key(bv) == ("view", id(bv))
    # remove waits for the lock as well and still works
    adapter.apply_plan(bv, Plan(renames=[_rename(STRLEN_AT, "_x")]), source="a.pat")
    assert adapter.remove_applied(bv) == (1, 1)


# --- the remembered folder is not checked on the UI thread without a time limit -------------------------------------

def test_unreachable_remembered_folder_does_not_block(plugin_env, monkeypatch):
    unreachable = os.path.join(os.sep + os.sep + "offline-host", "sigs")
    bn.Settings.values[plugin_env.DIRECTORY_KEY] = unreachable
    release = threading.Event()
    real_isdir = os.path.isdir

    def slow_isdir(path):
        if path == unreachable:
            release.wait(10)  # an SMB timeout
            return True
        return real_isdir(path)

    monkeypatch.setattr(os.path, "isdir", slow_isdir)
    monkeypatch.setattr(plugin_env, "DIRECTORY_CHECK_TIMEOUT", 0.05)
    started = time.monotonic()
    try:
        assert plugin_env._signature_directory() == ""
        assert not release.is_set()  # returned while the slow check was still waiting
        if os.environ.get("FLIRT_LOADER_PERF"):  # clock comparisons are opt-in
            assert time.monotonic() - started < 2
    finally:
        release.set()


def test_reachable_remembered_folder_is_used(plugin_env, tmp_path):
    bn.Settings.values[plugin_env.DIRECTORY_KEY] = str(tmp_path)
    assert plugin_env._signature_directory() == str(tmp_path)
    bn.Settings.values[plugin_env.DIRECTORY_KEY] = str(tmp_path / "missing")
    assert plugin_env._signature_directory() == ""
