"""End-to-end workflows through the commands and the scripting API (fake Binary Ninja)."""

from __future__ import annotations

import os
import posixpath
import types

import pytest

import binaryninja as bn
from _bn_fixtures import COPY_AT, IMPORT_AT, NAMED_AT, STRLEN, STRLEN_AT, WRAPPER, WRAPPER_AT, build_view
from _flirt_helpers import KNOWN_FUNCTIONS, known_pat_text, make_pat_line
from flirt_loader import bn_adapter as adapter
from flirt_loader import runner
from flirt_loader.core import planner
from flirt_loader.core.constants import Feature
from flirt_loader.core.pat_parser import parse_pat
from flirt_loader.core.sig_writer import build_sig, sig_from_patterns, write_sig


def _names(bv):
    return {func.start: func.name for func in bv.functions}


def _set(key, value):
    settings = bn.Settings()
    if isinstance(value, bool):
        assert settings.set_bool(key, value)
    elif isinstance(value, str):
        assert settings.set_string(key, value)
    else:
        assert settings.set_integer(key, value)


@pytest.fixture
def pat_file(tmp_path):
    path = tmp_path / "known.pat"
    path.write_text(known_pat_text(), encoding="ascii")
    return str(path)


@pytest.fixture
def folder(tmp_path):
    directory = tmp_path / "sigs"
    directory.mkdir()
    (directory / "known.pat").write_text(known_pat_text(), encoding="ascii")
    (directory / "Known.SIG").write_bytes(build_sig(parse_pat(known_pat_text()), library_name="Known"))
    (directory / "arm.sig").write_bytes(build_sig(parse_pat(known_pat_text()), arch_id=13))
    (directory / "corrupt.sig").write_bytes(b"IDASGN\x0a\x00garbage")
    (directory / "readme.txt").write_text("not a signature", encoding="ascii")
    (directory / "nested.sig").mkdir()
    return str(directory)


def test_read_options_covers_every_setting(plugin_env):
    options = plugin_env.read_options()
    assert options == plugin_env.Options()
    assert (options.create_functions, options.add_tags, options.demangle_names, options.apply_prototypes) == (
        True, True, True, False
    )
    for key in ("flirt_loader.createFunctions", "flirt_loader.addTags", "flirt_loader.demangleNames"):
        _set(key, False)
    _set("flirt_loader.applyPrototypes", True)
    options = plugin_env.read_options()
    assert (options.create_functions, options.add_tags, options.demangle_names, options.apply_prototypes) == (
        False, False, False, True
    )


def test_signature_files_in(folder):
    assert [os.path.basename(path) for path in runner.signature_files_in(folder)] == [
        "arm.sig", "corrupt.sig", "known.pat", "Known.SIG"
    ]


@pytest.mark.parametrize("order", [["b.sig", "a.sig", "A.sig"], ["A.sig", "b.sig", "a.sig"], ["a.sig", "A.sig", "b.sig"]])
def test_folder_listings_do_not_depend_on_the_listdir_order(monkeypatch, order):
    """os.listdir order is arbitrary on Linux file systems: names differing only in case still sort the same."""
    def listdir(directory):
        return list(order) if directory == "root" else ["x.sig"]

    fake_path = types.SimpleNamespace(join=posixpath.join, basename=posixpath.basename,
                                      isfile=lambda path: True, isdir=lambda path: True)
    monkeypatch.setattr(runner, "os", types.SimpleNamespace(listdir=listdir, path=fake_path))
    assert runner.signature_files_in("root") == ["root/A.sig", "root/a.sig", "root/b.sig"]
    assert runner.signature_subfolders("root") == [("root/A.sig", 1), ("root/a.sig", 1), ("root/b.sig", 1)]


def test_apply_folder_combines_the_files(plugin_env, folder):
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("directory", folder)
    task = plugin_env.cmd_apply_folder(bv)
    result = task.outcome
    assert task.error is None and not result.cancelled
    names = _names(bv)
    assert names[STRLEN_AT] == "_my_strlen" and names[COPY_AT] == "_copy_bytes"
    statuses = {item.source: (item.used, item.error, item.skipped) for item in result.files}
    assert statuses["known.pat"] == (True, None, None) and statuses["Known.SIG"][0] is True
    assert statuses["arm.sig"][2].startswith("the signatures are for processor ARM")
    assert "truncated" in statuses["corrupt.sig"][1]
    (title, markdown, plain), = bv.reports
    assert title == "FLIRT Loader: 4 signature files"
    assert "## Signature files" in markdown and "skipped: the signatures are for processor ARM" in markdown
    assert "binaryninja://" in markdown and "binaryninja://" not in plain
    assert bn.MESSAGES == []  # no mismatch prompt for folders: such files are skipped
    assert bv.get_function_at(STRLEN_AT).comment.endswith(", known.pat)")  # the first file wins a tie
    assert bn.Settings().get_string(plugin_env.DIRECTORY_KEY) == folder


def test_apply_folder_without_files_or_choice(plugin_env, tmp_path):
    bn.UI_ENABLED = True
    assert plugin_env.cmd_apply_folder(build_view()) is None  # dialog cancelled
    bn.queue_response("directory", str(tmp_path))
    task = plugin_env.cmd_apply_folder(build_view())  # the folder is listed inside the task: nothing to run
    assert task.outcome is None and task.error is None
    assert "contains no .sig or .pat files" in bn.MESSAGES[-1][1]
    bn.queue_response("directory", str(tmp_path / "missing"))
    task = plugin_env.cmd_apply_folder(build_view())
    assert task.outcome is None and task.error is None
    assert "cannot read the folder" in bn.MESSAGES[-1][1]


def test_apply_folder_lists_the_folder_inside_the_background_task(plugin_env, folder, monkeypatch):
    """Listing (and stat-ing) a folder can be slow: it happens in the task, never before it starts."""
    listed = []
    real = runner.signature_files_in

    def listing(directory):
        listed.append(len(bn.BackgroundTaskThread.started))
        return real(directory)

    monkeypatch.setattr(runner, "signature_files_in", listing)
    bn.queue_response("directory", folder)
    task = plugin_env.cmd_apply_folder(build_view())
    assert listed == [1] and bn.BackgroundTaskThread.started == [task]
    assert task.outcome is not None and any(item.used for item in task.outcome.files)
    bn.queue_response("directory", os.path.join(folder, "nested.sig"))  # an empty folder
    listed.clear()
    task = plugin_env.cmd_apply_folder(build_view())
    assert listed == [2] and task.outcome is None
    assert any(level == "warn" and "contains no .sig or .pat files" in line for level, line, _ in bn.LOG)


def test_preview_changes_nothing(plugin_env, pat_file):
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    result = plugin_env.cmd_preview(bv).outcome
    assert result.preview and [r.new_name for r in result.applied] == ["_my_strlen", "_wrapper", "_copy_bytes"]
    assert _names(bv)[STRLEN_AT] == "sub_401000" and adapter.records_summary(bv) is None
    assert bv.transactions == 0
    (title, markdown, _), = bv.reports
    assert title == "FLIRT Loader preview: known.pat" and "names that would be applied: 3" in markdown
    assert any("3 name(s) would be applied" in line for _, line, _ in bn.LOG)


#: the wrapper's instruction after its 5-byte call at +6 (WRAPPER_INSTRUCTIONS): a boundary where no function starts
TAIL_AT = WRAPPER_AT + 11


def _module_pat(tmp_path, tail=TAIL_AT - WRAPPER_AT):
    """The wrapper's module also names the code ``tail`` bytes in (where no function starts)."""
    item = KNOWN_FUNCTIONS[1]
    line = make_pat_line(item["code"], item["variant"], [(0, "_wrapper"), (tail, "_wrapper_tail")], item["refs"])
    path = tmp_path / "module.pat"
    path.write_text(line + "\n---\n", encoding="ascii")
    return str(path)


def test_current_function_command_changes_only_that_function(plugin_env, tmp_path):
    path = _module_pat(tmp_path)
    bv = build_view()
    bn.queue_response("open_filename", path)
    result = plugin_env.cmd_apply_function(bv, bv.get_function_at(WRAPPER_AT)).outcome
    assert [(r.address, r.new_name) for r in result.applied] == [(WRAPPER_AT, "_wrapper")]
    assert bv.get_function_at(TAIL_AT) is None and result.plan.dropped == []
    # the whole-view command creates the module's other function
    bn.queue_response("open_filename", path)
    result = plugin_env.cmd_apply(bv).outcome
    assert [(r.address, r.create_function) for r in result.applied] == [(TAIL_AT, True)]
    assert bv.get_function_at(TAIL_AT).name == "_wrapper_tail"
    assert plugin_env.cmd_remove(bv).outcome.pair == (2, 2)
    assert bv.get_function_at(TAIL_AT) is None


def test_no_function_is_created_inside_an_instruction_of_an_existing_function(plugin_env, tmp_path):
    """A module name 8 bytes into the wrapper lies inside its call instruction (+6, 5 bytes): it is dropped."""
    bn.UI_ENABLED = True
    inside = WRAPPER_AT + 8
    bv = build_view()
    wrapper = bv.get_function_at(WRAPPER_AT)
    assert wrapper.get_instruction_containing_address(inside) == WRAPPER_AT + 6
    assert adapter.state_at(bv, inside) is None
    bn.queue_response("open_filename", _module_pat(tmp_path, tail=8))
    result = plugin_env.cmd_apply(bv).outcome
    assert [(r.address, r.create_function) for r in result.applied] == [(WRAPPER_AT, False)]
    assert [(d.address, d.name) for d in result.plan.dropped] == [(inside, "_wrapper_tail")]
    assert result.plan.create_functions is True and result.plan.created == 0
    assert bv.get_function_at(inside) is None and bv.get_symbol_at(inside) is None
    (_, markdown, _), = bv.reports
    section = markdown.split("## Module names without a function")[1]
    assert "lies inside an instruction of an existing function" in section


def test_function_creation_can_be_turned_off(plugin_env, tmp_path):
    _set("flirt_loader.createFunctions", False)
    bv = build_view()
    bn.queue_response("open_filename", _module_pat(tmp_path))
    result = plugin_env.cmd_apply(bv).outcome
    assert [r.address for r in result.applied] == [WRAPPER_AT]
    assert [(d.address, d.name) for d in result.plan.dropped] == [(TAIL_AT, "_wrapper_tail")]


def test_current_function_on_an_import_explains_why_nothing_happened(plugin_env, pat_file):
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    result = plugin_env.cmd_apply_function(bv, bv.get_function_at(IMPORT_AT)).outcome
    assert result.scanned == 0
    (_, markdown, _), = bv.reports
    assert "## Why nothing was applied" in markdown and "import or external stub" in markdown


def test_remove_asks_first_and_reports(plugin_env, pat_file):
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    plugin_env.cmd_apply(bv)
    bn.MESSAGES.clear()
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin_env.cmd_remove(bv) is None  # declined: no task is started
    assert all(task.title != "Remove applied names" for task in bn.BackgroundTaskThread.started)
    assert "Revert the 3 names, 3 comments and 3 tags applied by FLIRT Loader?" in bn.MESSAGES[0][1]
    assert _names(bv)[STRLEN_AT] == "_my_strlen"
    bv.get_function_at(COPY_AT).name = "mine"
    task = plugin_env.cmd_remove(bv)
    assert task.outcome.pair == (2, 3) and task.error is None
    assert bn.MESSAGES[-1][1] == (
        "Restored 2 names, removed 3 comments and 3 tags. 1 name you changed afterwards was kept."
    )
    assert _names(bv)[STRLEN_AT] == "sub_401000" and _names(bv)[COPY_AT] == "mine"
    assert plugin_env._has_records(bv) is False and plugin_env._has_records(None) is False
    assert plugin_env.cmd_remove(bv) is None
    assert bn.MESSAGES[-1][1].startswith("Nothing to remove")


def test_remove_runs_in_a_cancellable_task_that_reverts_completely(plugin_env, pat_file, monkeypatch):
    """Cancelling "Remove" part-way reverts everything it already did (one undo transaction)."""
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    plugin_env.cmd_apply(bv)
    before = (_names(bv), {func.start: func.comment for func in bv.functions}, dict(bv.metadata))
    bn.MESSAGES.clear()
    bn.BackgroundTaskThread.auto_cancel_after = 0  # cancelled at the first progress report
    task = plugin_env.cmd_remove(bv)
    assert task.outcome is None and task.error is None and bv.rollbacks == 1
    assert bn.MESSAGES[-1][1] == "Remove applied names: cancelled. Nothing was changed."
    assert (_names(bv), {func.start: func.comment for func in bv.functions}, dict(bv.metadata)) == before
    # with a report after every record, cancel once comments, tags and one name have been reverted
    monkeypatch.setattr(adapter, "REMOVE_PROGRESS_INTERVAL", 1)
    bn.BackgroundTaskThread.auto_cancel_after = 8
    task = plugin_env.cmd_remove(bv)
    assert task.outcome is None and bv.rollbacks == 2
    assert task.progress_history[:3] == ["FLIRT Loader: reverting (0/9)", "FLIRT Loader: reverting (1/9)",
                                         "FLIRT Loader: reverting (2/9)"]
    assert (_names(bv), {func.start: func.comment for func in bv.functions}, dict(bv.metadata)) == before
    bn.BackgroundTaskThread.auto_cancel_after = None
    assert plugin_env.cmd_remove(bv).outcome.pair == (3, 3)
    assert _names(bv)[STRLEN_AT] == "sub_401000"


def test_remove_can_pick_one_signature_file(plugin_env, folder, pat_file, tmp_path):
    bn.UI_ENABLED = True
    bv = build_view()
    other = tmp_path / "copy_only.pat"
    other.write_text(known_pat_text().splitlines()[2] + "\n---\n", encoding="ascii")
    plugin_env.apply_signatures(bv, [pat_file, str(other)])  # tie: names from known.pat
    adapter.apply_plan(bv, adapter.Plan(renames=[adapter.PlannedRename(
        NAMED_AT, "main", "_from_other", 1.0, NAMED_AT, False, False, "copy_only.pat")]), source="x")
    assert plugin_env.cmd_remove(bv) is None  # the choice was cancelled
    assert _names(bv)[NAMED_AT] == "_from_other" and bn.MESSAGES == []
    bn.queue_response("choice", 1)  # 0 = all files, then the files by name
    assert plugin_env.cmd_remove(bv).outcome.pair == (1, 1)
    assert bn.CHOICES[1][0].startswith("All signature files (4 names)")
    assert bn.CHOICES[1][1:] == ["copy_only.pat (1 name)", "known.pat (3 names)"]
    assert _names(bv)[NAMED_AT] == "main" and _names(bv)[STRLEN_AT] == "_my_strlen"
    assert "Revert the 1 name applied from copy_only.pat?" in bn.MESSAGES[0][1]
    bn.queue_response("choice", 0)  # all files: only known.pat is left anyway, so no choice is offered
    assert plugin_env.cmd_remove(bv).outcome.pair == (3, 3)
    assert len(bn.CHOICES) == 2 and _names(bv)[STRLEN_AT] == "sub_401000"


def test_mismatch_prompt_in_the_ui(plugin_env, tmp_path):
    bn.UI_ENABLED = True
    path = tmp_path / "arm.sig"
    path.write_bytes(build_sig(parse_pat(known_pat_text()), arch_id=13))
    bv = build_view()
    bn.queue_response("open_filename", str(path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    result = plugin_env.cmd_apply(bv).outcome
    assert result.declined and result.applied == [] and bv.reports == []
    assert "arm.sig does not fit this binary" in bn.MESSAGES[0][1] and "Apply them anyway?" in bn.MESSAGES[0][1]
    assert _names(bv)[STRLEN_AT] == "sub_401000"
    bn.queue_response("open_filename", str(path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    result = plugin_env.cmd_apply(bv).outcome
    assert len(result.applied) == 3
    (_, markdown, _), = bv.reports
    assert markdown.splitlines()[2].startswith("**Warning: the signatures are for processor ARM")


def test_preview_does_not_ask_about_a_mismatch(plugin_env, tmp_path):
    bn.UI_ENABLED = True
    path = tmp_path / "arm.sig"
    path.write_bytes(build_sig(parse_pat(known_pat_text()), arch_id=13))
    bv = build_view()
    bn.queue_response("open_filename", str(path))
    result = plugin_env.cmd_preview(bv).outcome
    assert bn.MESSAGES == [] and result.problems and len(result.applied) == 3
    (_, markdown, _), = bv.reports
    assert "**Warning: the signatures are for processor ARM" in markdown


def test_files_with_the_same_name_stay_apart(plugin_env, tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()
    (first / "lib.pat").write_text(known_pat_text(), encoding="ascii")
    (second / "lib.pat").write_text(known_pat_text().splitlines()[2] + "\n---\n", encoding="ascii")
    result = plugin_env.apply_signatures(build_view(), [str(first / "lib.pat"), str(second / "lib.pat")])
    assert [item.source for item in result.files] == ["lib.pat", str(second / "lib.pat")]
    assert [item.matched for item in result.files] == [4, 1]
    assert len(result.applied) == 3


def test_an_empty_folder_through_the_api(plugin_env, tmp_path):
    result = plugin_env.apply_signatures(build_view(), str(tmp_path))
    assert result.files == [] and result.unscanned_reason == "No usable signature file was found in the folder."


def test_bitness_mismatch_is_reported_headless(plugin_env, tmp_path):
    path = tmp_path / "x64.sig"
    path.write_bytes(build_sig(parse_pat(known_pat_text()), app_types=0x0200))
    bv = build_view()
    result = plugin_env.apply_signatures(bv, str(path))
    assert result.problems == ["the signatures are for 64-bit code but the view is 32-bit"]
    assert len(result.applied) == 3
    assert any("64-bit code" in line for level, line, _ in bn.LOG if level == "warn")


def test_cancelling_shows_a_message(plugin_env, pat_file):
    bn.UI_ENABLED = True
    bn.BackgroundTaskThread.auto_cancel_after = 2
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    task = plugin_env.cmd_apply(bv)
    assert task.outcome.cancelled and bv.reports == []
    assert bn.MESSAGES[-1][1] == "Apply known.pat: cancelled. Nothing was changed."
    bn.BackgroundTaskThread.auto_cancel_after = 1
    bn.queue_response("open_filename", pat_file)
    assert plugin_env.cmd_apply(bv).outcome is None
    assert bn.MESSAGES[-1][1] == "Apply known.pat: cancelled. Nothing was changed."


def test_the_signature_folder_is_remembered(plugin_env, pat_file, tmp_path):
    bv = build_view()
    bn.queue_response("open_filename", pat_file)
    plugin_env.cmd_apply(bv)
    assert bn.Settings().get_string(plugin_env.DIRECTORY_KEY) == str(tmp_path)
    bn.queue_response("form_open_filename", pat_file)
    task = plugin_env.cmd_preview(bv)
    assert task.outcome.preview
    kind, prompt, default = bn.PROMPTS[-1]
    assert (kind, prompt, default) == ("form_open_filename", plugin_env.FILE_PROMPT, os.path.join(str(tmp_path), ""))
    bn.UI_ENABLED = True
    bn.queue_response("form_open_filename", str(tmp_path))  # OK pressed on the folder itself
    assert plugin_env.cmd_apply(bv) is None
    assert "is a folder" in bn.MESSAGES[-1][1]
    assert plugin_env.cmd_info(bv) is None  # form cancelled
    _set(plugin_env.DIRECTORY_KEY, str(tmp_path / "gone"))  # a folder that no longer exists is ignored
    bn.queue_response("open_filename", pat_file)
    assert plugin_env.cmd_preview(bv).outcome.preview
    assert bn.PROMPTS[-1][0] == "open_filename"


def test_remembering_the_folder_is_best_effort(plugin_env, pat_file, monkeypatch):
    def refuse(self, *args, **kwargs):
        raise RuntimeError("settings are read-only")

    monkeypatch.setattr(bn.Settings, "set_string", refuse)
    bn.queue_response("open_filename", pat_file)
    assert plugin_env.cmd_apply(build_view()).outcome.applied
    assert any("could not remember" in line for level, line, _ in bn.LOG if level == "debug")
    plugin_env._remember_directory("")  # nothing to remember


def test_errors_show_the_command_and_message_without_a_traceback(plugin_env):
    bn.UI_ENABLED = True

    def explode(bv):
        raise RuntimeError("boom")

    plugin_env._safe(explode, "Apply signature file")(None)
    (title, text, icon), = bn.MESSAGES
    assert text == 'Apply signature file failed: boom\n\nSee the log (logger "FLIRT Loader") for details.'
    assert "Traceback" not in text and icon == bn.MessageBoxIcon.ErrorIcon
    assert any("Traceback" in line and "Apply signature file failed" in line for _, line, _ in bn.LOG)
    task = plugin_env.FlirtTask("job", lambda task: {}["missing"])
    task.start()
    assert bn.MESSAGES[-1][1].startswith("job failed: 'missing'") and "Traceback" in task.error
    plugin_env._safe(lambda bv: (_ for _ in ()).throw(ValueError()), "Preview")(None)
    assert bn.MESSAGES[-1][1].startswith("Preview failed: ValueError")


def test_registered_actions_use_the_menu_label(plugin_env, monkeypatch):
    plugin_env.register()
    action = next(c for c in bn.PluginCommand.registered if c.name.endswith("Preview signature file matches..."))
    bn.UI_ENABLED = True
    monkeypatch.setattr(plugin_env, "_ask_file", lambda: (_ for _ in ()).throw(RuntimeError("dialog broke")))
    # the wrapper caught the error; the label has no trailing dots
    action.action(build_view())
    assert bn.MESSAGES[-1][1].startswith("Preview signature file matches failed: dialog broke")


def _callee_view():
    """f1 = strlen at 0x1000; f2 at 0x1100 calls f1 (the wrapper's code)."""
    data = bytearray(b"\xcc" * 0x400)
    data[0:len(STRLEN)] = STRLEN
    caller = bytearray(WRAPPER)
    caller[7:11] = (0x1000 - (0x1100 + 11)).to_bytes(4, "little", signed=True)
    data[0x100:0x100 + len(caller)] = caller
    bv = bn.BinaryView(bytes(data), start=0x1000)
    bv.add_function(0x1000)
    bv.add_function(0x1100, instructions=[(0x1100 + offset, length) for offset, length in
                                           ((0, 1), (1, 2), (3, 3), (6, 5), (11, 3), (14, 1), (15, 1))])
    bv.add_code_ref(0x1106, 0x1000)
    return bv


def _callee_pat(tmp_path):
    strlen, wrapper = KNOWN_FUNCTIONS[0], KNOWN_FUNCTIONS[1]
    lines = [
        make_pat_line(strlen["code"], strlen["variant"], [(0, "_my_strlen")]),
        make_pat_line(wrapper["code"], wrapper["variant"], [(0, "_calls_strlen")], [(7, "_my_strlen")]),
        make_pat_line(wrapper["code"], wrapper["variant"], [(0, "_calls_other")], [(7, "_other")]),
    ]
    path = tmp_path / "callers.pat"
    path.write_text("\n".join(lines) + "\n---\n", encoding="ascii")
    return str(path)


def test_references_to_functions_named_by_the_same_run_resolve_collisions(plugin_env, tmp_path):
    bv = _callee_view()
    result = plugin_env.apply_signatures(bv, _callee_pat(tmp_path))
    assert _names(bv) == {0x1000: "_my_strlen", 0x1100: "_calls_strlen"}
    assert result.passes == 2 and result.plan.collisions == []
    assert any("2 matching passes" in note for note in result.notes)
    renamed = next(r for r in result.applied if r.address == 0x1100)
    assert renamed.confidence == pytest.approx((12 + 8) / 32)


def test_without_reference_checks_the_callers_stay_apart(plugin_env, tmp_path):
    _set("flirt_loader.verifyReferences", False)
    bv = _callee_view()
    result = plugin_env.apply_signatures(bv, _callee_pat(tmp_path))
    assert result.passes == 1
    # 12 verified bytes (37%) and two names: listed below the threshold, not renamed
    assert [(m.address, m.candidates) for m in result.plan.near_misses] == [(0x1100, ("_calls_other", "_calls_strlen"))]
    assert _names(bv)[0x1100] == "sub_1100"


def test_startup_signatures_match_only_entry_functions(plugin_env, tmp_path):
    sig = sig_from_patterns(parse_pat(known_pat_text()))
    sig.header.features |= int(Feature.STARTUP)
    path = tmp_path / "startup.sig"
    path.write_bytes(write_sig(sig))
    bv = build_view()
    bv.entry_addresses = [WRAPPER_AT]
    result = plugin_env.apply_signatures(bv, str(path))
    assert result.scanned == 1 and [r.address for r in result.applied] == [WRAPPER_AT]
    assert any("startup signature file" in note for note in result.notes)
    bv = build_view()
    result = plugin_env.apply_signatures(bv, str(path))
    assert result.scanned == 0 and "startup signatures" in result.unscanned_reason


def test_busy_analysis_is_waited_for(plugin_env, pat_file):
    bv = build_view()
    bv.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.AnalyzeState, 1, 2)
    result = plugin_env.apply_signatures(bv, pat_file)
    assert bv.analysis_waits == 1 and "Waited for Binary Ninja's analysis" in result.notes[0]


def test_apply_signatures_api(plugin_env, pat_file, folder):
    bv = build_view()
    preview = plugin_env.apply_signatures(bv, pat_file, preview=True)
    assert preview.preview and len(preview.applied) == 3 and _names(bv)[STRLEN_AT] == "sub_401000"
    strict = plugin_env.Options(min_confidence=0.9)
    result = plugin_env.apply_signatures(bv, [pat_file], options=strict)
    assert [r.new_name for r in result.applied] == ["_copy_bytes"]
    result = plugin_env.apply_signatures(bv, folder, functions=[bv.get_function_at(STRLEN_AT)])
    assert [r.new_name for r in result.applied] == ["_my_strlen"]
    assert any(item.skipped for item in result.files)  # arm.sig: a folder skips mismatching files
    with pytest.raises(OSError):
        plugin_env.apply_signatures(bv, os.path.join(folder, "missing.sig"))


def test_a_folder_of_unusable_files(plugin_env, tmp_path):
    directory = tmp_path / "bad"
    directory.mkdir()
    (directory / "arm.sig").write_bytes(build_sig(parse_pat(known_pat_text()), arch_id=13))
    (directory / "corrupt.pat").write_text("nonsense line\n", encoding="ascii")
    bn.UI_ENABLED = True
    bv = build_view()
    bn.queue_response("directory", str(directory))
    result = plugin_env.cmd_apply_folder(bv).outcome
    assert result.scanned == 0 and result.unscanned_reason == "No usable signature file was found in the folder."
    (_, markdown, _), = bv.reports
    assert "No usable signature file" in markdown and "error: no valid pattern line" in markdown


def test_cancel_during_the_reference_pass(plugin_env, tmp_path, monkeypatch):
    bv = _callee_view()
    calls = []
    real = adapter.scan_functions

    def scan(*args, **kwargs):
        calls.append(kwargs.get("overlay"))
        found = real(*args, **kwargs)
        if kwargs.get("overlay"):
            found.cancelled = True
        return found

    monkeypatch.setattr(adapter, "scan_functions", scan)
    result = runner.run(bv, [_callee_pat(tmp_path)], runner.Options())
    assert result.cancelled and result.applied == [] and calls[-1] == {0x1000: "_my_strlen"}
    assert _names(bv)[0x1000] == "sub_1000"


def test_cancel_before_applying(plugin_env, pat_file, monkeypatch):
    bv = build_view()
    planned = []
    real = runner.plan_renames
    monkeypatch.setattr(runner, "plan_renames", lambda *args, **kwargs: planned.append(1) or real(*args, **kwargs))
    result = runner.run(bv, [pat_file], runner.Options(verify_references=False), should_cancel=lambda: bool(planned))
    assert result.cancelled and result.applied == [] and _names(bv)[STRLEN_AT] == "sub_401000"


def test_cancel_before_reading(plugin_env, pat_file):
    result = runner.run(build_view(), [pat_file], runner.Options(), should_cancel=lambda: True)
    assert result.cancelled and result.files == []


def test_many_failures_are_summarised(plugin_env, pat_file, monkeypatch):
    bv = build_view()
    outcome = adapter.ApplyOutcome(failures=[f"0x{i:x} (x): refused" for i in range(25)])
    monkeypatch.setattr(adapter, "apply_plan", lambda *args, **kwargs: outcome)
    result = runner.run(bv, [pat_file], runner.Options())
    assert len([w for w in result.warnings if w.startswith("could not apply")]) == 20
    assert result.warnings[-1] == "... and 5 more failure(s); see the log"


def test_prototype_note(plugin_env, pat_file, monkeypatch):
    monkeypatch.setattr(adapter, "apply_plan", lambda *args, **kwargs: adapter.ApplyOutcome(typed=2))
    result = runner.run(build_view(), [pat_file], runner.Options())
    assert "Applied 2 prototype(s) from demangled names." in result.notes


def test_run_result_titles_and_rows():
    empty = runner.RunResult()
    assert empty.title == "0 signature files" and empty.file_rows() == []
    item = runner.FileResult("/x/a.sig", "a.sig", error="bad")
    assert not item.used
    result = runner.RunResult(files=[item])
    assert result.title == "a.sig"
    (row,) = result.file_rows()
    assert (row.status, row.modules, row.processor) == ("error: bad", 0, "")


# ---------------------------------------------------------------------------
# module names that got no function: the report gives the real reason
# ---------------------------------------------------------------------------

def test_dropped_names_with_function_creation_on_explain_the_real_reason(plugin_env, tmp_path):
    """createFunctions is on (the default): a name is dropped only where no function can be created."""
    bn.UI_ENABLED = True
    path = _module_pat(tmp_path)
    bv = build_view()
    executable = bv.is_offset_executable
    bv.is_offset_executable = lambda address: address != TAIL_AT and executable(address)
    bn.queue_response("open_filename", path)
    result = plugin_env.cmd_apply(bv).outcome
    assert [r.address for r in result.applied] == [WRAPPER_AT]
    assert [(d.address, d.name) for d in result.plan.dropped] == [(TAIL_AT, "_wrapper_tail")]
    assert result.plan.create_functions is True
    bn.queue_response("open_filename", path)
    result = plugin_env.cmd_apply(bv).outcome  # the second run applies nothing: the hints explain why
    assert result.applied == [] and result.plan.unchanged == 1
    (_, first, _), (_, markdown, _) = bv.reports
    for text in (first, markdown):
        section = text.split("## Module names without a function")[1]
        assert "not executable code of this binary" in section
        assert "flirt_loader.createFunctions" not in text
    hints = markdown.split("## Why nothing was applied")[1].split("##")[0]
    assert "1 module name(s) were not applied" in hints and "not executable code" in hints


def test_dropped_names_with_function_creation_off_name_the_setting(plugin_env, tmp_path):
    bn.UI_ENABLED = True
    _set("flirt_loader.createFunctions", False)
    bv = build_view()
    bn.queue_response("open_filename", _module_pat(tmp_path))
    plugin_env.cmd_apply(bv)
    (_, markdown, _), = bv.reports
    section = markdown.split("## Module names without a function")[1]
    assert "enable \"Create functions for module names\" (`flirt_loader.createFunctions`)" in section
    assert "applyModuleNames" not in section


def test_the_current_function_command_explains_names_for_other_addresses(plugin_env, tmp_path):
    """A module whose first name lies 8 bytes in: the single-function run never touches that address."""
    bn.UI_ENABLED = True
    item = KNOWN_FUNCTIONS[1]
    path = tmp_path / "inner.pat"
    path.write_text(make_pat_line(item["code"], item["variant"], [(8, "_wrapper_tail")], item["refs"]) + "\n---\n",
                    encoding="ascii")
    bv = build_view()
    bn.queue_response("open_filename", str(path))
    result = plugin_env.cmd_apply_function(bv, bv.get_function_at(WRAPPER_AT)).outcome
    assert result.single_function and result.applied == []
    assert [(d.address, d.name) for d in result.plan.dropped] == [(WRAPPER_AT + 8, "_wrapper_tail")]
    (_, markdown, _), = bv.reports
    hints = markdown.split("## Why nothing was applied")[1]
    assert "changes only the selected function" in hints and "flirt_loader.createFunctions" not in markdown
    assert bv.get_function_at(WRAPPER_AT + 8) is None


# ---------------------------------------------------------------------------
# a folder without signature files directly inside it
# ---------------------------------------------------------------------------

@pytest.fixture
def ida_sig_root(tmp_path):
    """IDA's layout: ``sig`` holds one subfolder per processor and no signature file itself."""
    root = tmp_path / "sig"
    for name, count in (("arm", 2), ("mips", 1), ("pc", 3)):
        (root / name).mkdir(parents=True)
        for index in range(count):
            (root / name / f"lib{index}.sig").write_bytes(build_sig(parse_pat(known_pat_text())))
    (root / "empty").mkdir()
    (root / "notes.txt").write_text("x", encoding="ascii")
    return root


def test_empty_folder_message_names_the_subfolders(ida_sig_root):
    text = runner.empty_folder_message(str(ida_sig_root), "x86")
    assert text.startswith(f"{ida_sig_root} contains no .sig or .pat files. Subfolders are not searched, but ")
    assert "signature files: arm (2 files), mips (1 file), pc (3 files). To use them" in text
    assert "empty (" not in text
    assert text.endswith(f"choose the folder for this binary's processor: {ida_sig_root / 'pc'}.")
    for arch, folder in (("x86_64", "pc"), ("aarch64", "arm"), ("thumb2", "arm"), ("mipsel32", "mips")):
        suggested = runner.empty_folder_message(str(ida_sig_root), arch)
        assert suggested.endswith(f"processor: {ida_sig_root / folder}."), arch
    unknown = runner.empty_folder_message(str(ida_sig_root), "unknown-cpu")
    assert unknown.endswith(f"choose one of them, for example {ida_sig_root / 'arm'}.")
    assert runner.empty_folder_message(str(ida_sig_root)) == unknown
    # the view's processor has no subfolder here
    assert "for example" in runner.empty_folder_message(str(ida_sig_root), "ppc")


def test_empty_folder_message_without_subfolders(tmp_path):
    assert runner.empty_folder_message(str(tmp_path), "x86") == (
        f"{tmp_path} contains no .sig or .pat files. Subfolders are not searched."
    )
    (tmp_path / "deeper" / "deepest").mkdir(parents=True)
    (tmp_path / "deeper" / "deepest" / "a.sig").write_bytes(b"x")  # two levels down: not offered
    assert runner.empty_folder_message(str(tmp_path)).endswith("Subfolders are not searched.")
    missing = tmp_path / "missing"
    assert runner.empty_folder_message(str(missing)) == (
        f"{missing} contains no .sig or .pat files. Subfolders are not searched."
    )


def test_empty_folder_message_lists_at_most_a_few_subfolders(tmp_path):
    for index in range(runner.MAX_LISTED_SUBFOLDERS + 3):
        (tmp_path / f"p{index:02d}").mkdir()
        (tmp_path / f"p{index:02d}" / "a.pat").write_text("---\n", encoding="ascii")
    text = runner.empty_folder_message(str(tmp_path))
    assert text.count(" (1 file)") == runner.MAX_LISTED_SUBFOLDERS and " and 3 more." in text


def test_signature_subfolders_skips_unreadable_ones(tmp_path, monkeypatch):
    (tmp_path / "good").mkdir()
    (tmp_path / "good" / "a.sig").write_bytes(b"x")
    (tmp_path / "locked").mkdir()
    real = runner.signature_files_in

    def listing(directory):
        if os.path.basename(directory) == "locked":
            raise PermissionError(13, "denied", directory)
        return real(directory)

    monkeypatch.setattr(runner, "signature_files_in", listing)
    assert runner.signature_subfolders(str(tmp_path)) == [(str(tmp_path / "good"), 1)]
    with pytest.raises(OSError):
        runner.signature_subfolders(str(tmp_path / "missing"))


def test_folder_command_on_ida_sig_root_points_to_the_subfolder(plugin_env, ida_sig_root):
    bn.UI_ENABLED = True
    bn.queue_response("directory", str(ida_sig_root))
    task = plugin_env.cmd_apply_folder(build_view())
    assert task.outcome is None and task.error is None  # nothing was run
    text = bn.MESSAGES[-1][1]
    assert "Subfolders are not searched" in text and str(ida_sig_root / "pc") in text
    assert any(level == "warn" and "Subfolders are not searched" in line for level, line, _ in bn.LOG)


def test_folder_through_the_api_warns_about_subfolders(plugin_env, ida_sig_root):
    result = plugin_env.apply_signatures(build_view(), str(ida_sig_root))
    assert result.files == [] and result.unscanned_reason == "No usable signature file was found in the folder."
    (warning,) = result.warnings
    assert "Subfolders are not searched" in warning and str(ida_sig_root / "pc") in warning
    used = plugin_env.apply_signatures(build_view(), str(ida_sig_root / "pc"), preview=True)
    assert len(used.files) == 3 and not any("Subfolders" in item for item in used.warnings)


# ---------------------------------------------------------------------------
# the README's statements about waiting and mismatch prompts, command by command
# ---------------------------------------------------------------------------

def _busy(bv):
    bv.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.AnalyzeState, 1, 2)
    return bv


@pytest.mark.parametrize("command", ["cmd_apply", "cmd_preview", "cmd_apply_folder"])
def test_whole_view_commands_wait_for_the_analysis(plugin_env, pat_file, command):
    bv = _busy(build_view())
    bn.queue_response("directory" if command == "cmd_apply_folder" else "open_filename",
                      os.path.dirname(pat_file) if command == "cmd_apply_folder" else pat_file)
    result = getattr(plugin_env, command)(bv).outcome
    assert bv.analysis_waits == 1 and "Waited for Binary Ninja's analysis" in result.notes[0]


def test_the_current_function_command_does_not_wait_for_the_analysis(plugin_env, pat_file):
    bv = _busy(build_view())
    bn.queue_response("open_filename", pat_file)
    result = plugin_env.cmd_apply_function(bv, bv.get_function_at(STRLEN_AT)).outcome
    assert bv.analysis_waits == 0 and not any("Waited" in note for note in result.notes)
    assert [r.new_name for r in result.applied] == ["_my_strlen"]


def test_the_current_function_command_asks_about_a_mismatch(plugin_env, tmp_path):
    bn.UI_ENABLED = True
    path = tmp_path / "arm.sig"
    path.write_bytes(build_sig(parse_pat(known_pat_text()), arch_id=13))
    bv = build_view()
    bn.queue_response("open_filename", str(path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    result = plugin_env.cmd_apply_function(bv, bv.get_function_at(STRLEN_AT)).outcome
    assert result.declined and result.applied == [] and bv.reports == []
    assert "arm.sig does not fit this binary" in bn.MESSAGES[0][1]
    bn.queue_response("open_filename", str(path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    result = plugin_env.cmd_apply_function(bv, bv.get_function_at(STRLEN_AT)).outcome
    assert [r.new_name for r in result.applied] == ["_my_strlen"]
    (_, markdown, _), = bv.reports
    assert markdown.splitlines()[2].startswith("**Warning: the signatures are for processor ARM")


# ---------------------------------------------------------------------------
# a crafted module with a name at every byte (65,535 names): bounded, cancellable
# ---------------------------------------------------------------------------

def _hostile_pat(tmp_path):
    """One generated .pat line (about 0.84 MB, never committed): strlen's first 16 bytes, 65,535 names."""
    names = " ".join(f":{index:04X} n{index}" for index in range(65_535))
    path = tmp_path / "hostile.pat"
    path.write_text(f"{STRLEN[:16].hex().upper()}{'..' * 16} 00 0000 00010000 {names}\n---\n", encoding="ascii")
    assert path.stat().st_size > 800_000
    return str(path)


def test_a_hostile_module_creates_a_bounded_number_of_functions(plugin_env, tmp_path):
    bn.UI_ENABLED = True
    bv = build_view()
    existing = list(bv.functions)
    before = len(bv.functions)
    bn.queue_response("open_filename", _hostile_pat(tmp_path))
    task = plugin_env.cmd_apply(bv)  # default settings: 50% confidence, module names, function creation
    result = task.outcome
    assert task.error is None and not result.cancelled
    created = len(bv.functions) - before
    assert 0 < created <= planner.MAX_CREATED_FUNCTIONS and created == result.plan.created
    assert created <= 2 * planner.MAX_MODULE_NAMES_PER_MATCH  # strlen's code matched twice (strlen and main)
    assert result.plan.over_limit >= 2 * (65_535 - 1 - planner.MAX_MODULE_NAMES_PER_MATCH)
    # no created function starts inside an instruction of a function that existed before
    new_starts = set(_names(bv)) - {func.start for func in existing}
    assert len(new_starts) == created
    for func in existing:
        for start in new_starts:
            assert func.get_instruction_containing_address(start) in (None, start), (func, hex(start))
    inside = {WRAPPER_AT + 2, WRAPPER_AT + 8, COPY_AT + 42}  # in the wrapper's 2- and 5-byte and copy's 6-byte ones
    assert not inside & new_starts and inside <= {item.address for item in result.plan.dropped}
    assert {WRAPPER_AT + 3, TAIL_AT, COPY_AT + 1} <= new_starts  # boundaries, and an instruction copy does not know
    (_, markdown, plain), = bv.reports
    for text in (markdown, plain):
        assert f"**Limits:** {result.plan.over_limit} module name(s) were not planned" in text
        assert len(text) <= 16 * 1024 * 1024
    assert plugin_env.cmd_remove(bv).outcome.functions == created  # and every created function can be removed
    assert len(bv.functions) == before


def test_cancelling_while_planning_changes_nothing(plugin_env, tmp_path, monkeypatch):
    bv = build_view()
    before = _names(bv)
    planning = []
    real = runner.plan_renames
    monkeypatch.setattr(runner, "plan_renames", lambda *args, **kwargs: planning.append(1) or real(*args, **kwargs))
    result = runner.run(bv, [_hostile_pat(tmp_path)], runner.Options(), should_cancel=lambda: bool(planning))
    assert result.cancelled and result.applied == [] and planning == [1]
    assert result.plan.renames == [] and bv.transactions == 0 and _names(bv) == before
    assert any("cancelled while planning" in line for _, line, _ in bn.LOG)


def test_cancelling_while_applying_reverts_the_run(plugin_env, tmp_path, monkeypatch):
    bv = build_view()
    before = (_names(bv), dict(bv.metadata))
    applying = []
    real = adapter.apply_plan
    monkeypatch.setattr(adapter, "apply_plan", lambda *args, **kwargs: applying.append(1) or real(*args, **kwargs))
    result = runner.run(bv, [_hostile_pat(tmp_path)], runner.Options(), should_cancel=lambda: bool(applying))
    assert result.cancelled and result.applied == [] and applying == [1]
    assert bv.transactions == 1 and bv.rollbacks == 1
    assert (_names(bv), dict(bv.metadata)) == before
    assert any("every change of this run was reverted" in line for _, line, _ in bn.LOG)


def test_a_cancelled_apply_reports_that_nothing_was_changed(plugin_env, tmp_path, monkeypatch):
    bn.UI_ENABLED = True
    bv = build_view()
    before = _names(bv)
    real = adapter.apply_plan

    def cancel_inside(*args, **kwargs):
        kwargs["should_cancel"] = lambda: True  # the user cancels once applying has started
        return real(*args, **kwargs)

    monkeypatch.setattr(adapter, "apply_plan", cancel_inside)
    bn.queue_response("open_filename", _hostile_pat(tmp_path))
    task = plugin_env.cmd_apply(bv)
    assert task.outcome.cancelled and bv.reports == [] and _names(bv) == before
    assert bn.MESSAGES[-1][1] == "Apply hostile.pat: cancelled. Nothing was changed."
