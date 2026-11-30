from __future__ import annotations

import pytest

import binaryninja as bn
from _bn_fixtures import COPY_AT, NAMED_AT, NOISE_AT, STRLEN_AT, WRAPPER_AT, build_view
from _flirt_helpers import known_pat_text
from flirt_loader import bn_adapter as adapter
from flirt_loader.core.pat_parser import parse_pat
from flirt_loader.core.sig_writer import build_sig


@pytest.fixture
def pat_file(tmp_path):
    path = tmp_path / "known.pat"
    path.write_text(known_pat_text(), encoding="ascii")
    return str(path)


@pytest.fixture
def sig_file(tmp_path):
    path = tmp_path / "known.sig"
    path.write_bytes(build_sig(parse_pat(known_pat_text()), library_name="Known functions", compress=True))
    return str(path)


def _names(bv):
    return {func.start: func.name for func in bv.functions}


def _set(key, value):
    settings = bn.Settings()
    if isinstance(value, bool):
        assert settings.set_bool(key, value)
    else:
        assert settings.set_integer(key, value)


def test_settings_registration(plugin_env):
    assert bn.Settings.groups == {"flirtloader": "FLIRT Loader"}
    assert set(bn.Settings.schema) == {key for key, _ in plugin_env.SETTINGS}
    assert bn.Settings.rejected == []


def test_read_options(plugin_env):
    options = plugin_env.read_options()
    assert options == plugin_env.Options(0.5, False, True, True, True)
    _set("flirtloader.minimumConfidence", 150)
    _set("flirtloader.renameNamedFunctions", True)
    _set("flirtloader.addComments", False)
    options = plugin_env.read_options()
    assert options.min_confidence == 1.0 and options.rename_named and not options.add_comments
    _set("flirtloader.minimumConfidence", -5)
    assert plugin_env.read_options().min_confidence == 0.0


def test_read_options_without_registered_settings(monkeypatch):
    from flirt_loader import plugin

    assert plugin.read_options() == plugin.Options()

    def broken(self, key, resource=None):
        raise RuntimeError("settings backend down")

    plugin._register_settings()
    monkeypatch.setattr(bn.Settings, "get_bool", broken)
    monkeypatch.setattr(bn.Settings, "get_integer", lambda self, key, resource=None: "garbage")
    assert plugin.read_options() == plugin.Options()


@pytest.mark.parametrize("which", ["pat", "sig"])
def test_apply_signature_file(plugin_env, pat_file, sig_file, which):
    bv = build_view()
    bn.queue_response("open_filename", pat_file if which == "pat" else sig_file)
    task = plugin_env.cmd_apply(bv)
    assert task.finished and task.error is None
    summary = task.outcome
    assert summary.scanned == 6 and not summary.cancelled
    names = _names(bv)
    assert names[STRLEN_AT] == "_my_strlen" and names[WRAPPER_AT] == "_wrapper" and names[COPY_AT] == "_copy_bytes"
    assert names[NAMED_AT] == "main" and names[NOISE_AT] == "sub_401100"
    assert bn.PROMPTS[0] == ("open_filename", "FLIRT signature file (.sig or .pat)", plugin_env.FILE_FILTER)
    assert any("3 name(s) applied" in line for _, line, _ in bn.LOG)
    assert bv.reports == []  # no UI: no report window


def test_apply_shows_a_report_in_the_ui(plugin_env, pat_file):
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    plugin_env.cmd_apply(bv)
    (title, markdown, _), = bv.reports
    assert title == "FLIRT Loader: known.pat" and "names applied: 3" in markdown


def test_apply_respects_settings(plugin_env, pat_file):
    _set("flirtloader.minimumConfidence", 90)
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    plugin_env.cmd_apply(bv)
    names = _names(bv)
    assert names[COPY_AT] == "_copy_bytes" and names[STRLEN_AT] == "sub_401000"
    _set("flirtloader.minimumConfidence", 10)
    _set("flirtloader.renameNamedFunctions", True)
    bn.queue_response("open_filename", pat_file)
    plugin_env.cmd_apply(bv)
    assert _names(bv)[NAMED_AT] == "_my_strlen"


def test_apply_to_current_function(plugin_env, pat_file):
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    task = plugin_env.cmd_apply_function(bv, bv.get_function_at(WRAPPER_AT))
    assert task.outcome.scanned == 1
    names = _names(bv)
    assert names[WRAPPER_AT] == "_wrapper" and names[STRLEN_AT] == "sub_401000"


def test_apply_cancelled_applies_nothing(plugin_env, pat_file):
    bn.BackgroundTaskThread.auto_cancel_after = 2
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    task = plugin_env.cmd_apply(bv)
    assert task.outcome.cancelled and task.outcome.applied == []
    assert _names(bv)[STRLEN_AT] == "sub_401000"
    assert any("no names applied" in line for _, line, _ in bn.LOG)


def test_apply_cancelled_while_reading(plugin_env, pat_file):
    bn.BackgroundTaskThread.auto_cancel_after = 1
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    task = plugin_env.cmd_apply(bv)
    assert task.outcome is None and task.error is None
    assert any("cancelled" in line for _, line, _ in bn.LOG)


def test_no_file_chosen(plugin_env):
    bv = build_view()
    assert plugin_env.cmd_apply(bv) is None
    assert plugin_env.cmd_apply_function(bv, bv.get_function_at(STRLEN_AT)) is None
    assert plugin_env.cmd_info(bv) is None


def test_bytes_file_name_from_the_dialog(plugin_env, pat_file):
    bv = build_view()
    bn.queue_response("open_filename", pat_file.encode())
    assert plugin_env.cmd_apply(bv).outcome.scanned == 6


def test_missing_and_corrupt_files(plugin_env, tmp_path):
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("open_filename", str(tmp_path / "missing.sig"))
    task = plugin_env.cmd_apply(bv)
    assert task.error and task.outcome is None
    corrupt = tmp_path / "corrupt.sig"
    corrupt.write_bytes(b"IDASGN\x0a\x00garbage")
    bn.queue_response("open_filename", str(corrupt))
    task = plugin_env.cmd_apply(bv)
    assert "truncated" in task.error
    assert len(bn.MESSAGES) == 2 and all(icon == bn.MessageBoxIcon.ErrorIcon for _, _, icon in bn.MESSAGES)
    assert _names(bv)[STRLEN_AT] == "sub_401000"


def test_architecture_mismatch_is_reported(plugin_env, tmp_path):
    path = tmp_path / "arm.sig"
    path.write_bytes(build_sig(parse_pat(known_pat_text()), arch_id=13))
    bv = build_view()
    bn.queue_response("open_filename", str(path))
    plugin_env.cmd_apply(bv)
    assert any("processor ARM" in line and "x86" in line for level, line, _ in bn.LOG if level == "warn")


def test_pattern_file_warnings_are_logged(plugin_env, tmp_path):
    path = tmp_path / "partly_bad.pat"
    path.write_text(known_pat_text().replace("---\n", "broken line here x y\n---\n"), encoding="ascii")
    bn.queue_response("open_filename", str(path))
    plugin_env.cmd_apply(build_view())
    assert any("skipped 1 malformed" in line for level, line, _ in bn.LOG if level == "warn")


def test_info_command(plugin_env, sig_file):
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("open_filename", sig_file)
    task = plugin_env.cmd_info(bv)
    assert task.outcome.module_count == 3
    (title, markdown, _), = bv.reports
    assert title == "FLIRT Loader: known.sig" and "| Library | Known functions |" in markdown
    assert _names(bv)[STRLEN_AT] == "sub_401000"  # nothing applied


def test_remove_command(plugin_env, pat_file):
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    plugin_env.cmd_apply(bv)
    assert plugin_env.cmd_remove(bv) == (3, 3)
    assert _names(bv)[STRLEN_AT] == "sub_401000"
    assert any("restored 3 name(s)" in line for _, line, _ in bn.LOG)


def test_safe_wrapper_reports_failures(plugin_env):
    bn.UI_ENABLED = True

    def explode(bv):
        raise RuntimeError("boom")

    wrapped = plugin_env._safe(explode)
    assert wrapped(None) is None
    assert any("explode failed" in line and "boom" in line for _, line, _ in bn.LOG)
    assert bn.MESSAGES and bn.MESSAGES[0][0] == "FLIRT Loader"


def test_task_logs_unexpected_errors(plugin_env):
    def work(task):
        raise KeyError("unexpected")

    task = plugin_env.FlirtTask("job", work)
    task.start()
    assert "KeyError" in task.error and task.finished
    assert any("job failed" in line for level, line, _ in bn.LOG if level == "error")


def test_task_progress_and_check(plugin_env):
    seen = []

    def work(task):
        task.check("step one")
        seen.append(task.progress)
        return 7

    task = plugin_env.FlirtTask("job", work)
    task.start()
    assert task.outcome == 7 and seen == ["FLIRT Loader: step one"]


def test_ui_probe_failure_means_headless(plugin_env, monkeypatch):
    def broken():
        raise RuntimeError("no core")

    monkeypatch.setattr(bn, "core_ui_enabled", broken)
    assert plugin_env._ui() is False


def test_validity_checks(plugin_env):
    assert plugin_env._valid_view(object()) and not plugin_env._valid_view(None)
    assert plugin_env._valid_function(object(), object()) and not plugin_env._valid_function(object(), None)
    assert adapter.LOGGER == plugin_env.TITLE
