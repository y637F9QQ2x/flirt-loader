"""FLIRT Loader registration: settings, commands, background tasks and the scripting entry point.

:func:`register` is idempotent; the package entry point calls it once when
Binary Ninja loads the plugin.  :func:`apply_signatures` runs a signature
file synchronously for scripts and headless use.
"""

from __future__ import annotations

import functools
import json
import os
import traceback
from typing import Any, Callable, List, Optional, Sequence, Tuple, Union

import binaryninja
from binaryninja import (
    BackgroundTaskThread,
    MessageBoxButtonResult,
    MessageBoxButtonSet,
    MessageBoxIcon,
    PluginCommand,
    Settings,
    SettingsScope,
)

from . import bn_adapter as adapter
from . import runner
from .core.errors import ParseError
from .core.loader import SignatureSet
from .core.report import apply_report, info_report
from .runner import Options, RunResult, load_signature_file

__all__ = [
    "register",
    "Options",
    "RunResult",
    "read_options",
    "apply_signatures",
    "FlirtTask",
    "load_signature_file",
    "cmd_apply",
    "cmd_apply_folder",
    "cmd_apply_function",
    "cmd_preview",
    "cmd_info",
    "cmd_remove",
    "COMMANDS",
    "SETTINGS",
    "FILE_FILTER",
]

_REGISTERED = False

GROUP = "flirtloader"
TITLE = "FLIRT Loader"
MENU = "FLIRT Loader\\"
FILE_FILTER = "FLIRT signatures (*.sig *.pat);;All files (*)"
FILE_PROMPT = "FLIRT signature file (.sig or .pat)"
FOLDER_PROMPT = "Folder with FLIRT signature files (.sig, .pat)"
DIRECTORY_KEY = "flirtloader.signatureDirectory"

_NOT_PERSISTED = ["SettingsProjectScope", "SettingsResourceScope"]


def _setting(title: str, kind: str, default: Any, description: str, **extra: Any) -> dict:
    properties = {"title": title, "type": kind, "default": default, "description": description, "ignore": _NOT_PERSISTED}
    properties.update(extra)
    return properties


SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("flirtloader.minimumConfidence", _setting(
        "Minimum confidence (%)", "number", 50,
        "Matches below this confidence are not applied (the report lists them). Confidence is the number of "
        "verified bytes (fixed pattern bytes, CRC bytes, tail bytes, 8 per verified reference) divided by 32, "
        "capped at 100%.",
        minValue=0, maxValue=100,
    )),
    ("flirtloader.renameNamedFunctions", _setting(
        "Rename named functions", "boolean", False,
        "Also rename functions that already have a name other than an auto-generated one such as sub_401000. "
        "When off, the report lists the names that were kept.",
    )),
    ("flirtloader.verifyReferences", _setting(
        "Verify referenced names", "boolean", True,
        "Reject a module when a name it references differs from the symbol the code actually refers to. "
        "References to functions this run names are checked against those names; references to unnamed "
        "locations cannot be checked and are accepted.",
    )),
    ("flirtloader.applyModuleNames", _setting(
        "Apply other names of a matched module", "boolean", True,
        "A matched module can define names at other offsets; apply them to the functions that start there. "
        "Not used by \"Apply signature file to current function\".",
    )),
    ("flirtloader.createFunctions", _setting(
        "Create functions for module names", "boolean", True,
        "When a matched module defines a name at an offset where Binary Ninja has no function, create a function "
        "there (only inside the module, in executable code). \"Remove applied names and comments\" removes "
        "these functions again.",
    )),
    ("flirtloader.demangleNames", _setting(
        "Demangle C++ names", "boolean", True,
        "Show MSVC (?name@@...) and Itanium (_Z...) names demangled; the mangled name stays the symbol's raw name.",
    )),
    ("flirtloader.applyPrototypes", _setting(
        "Apply prototypes from mangled names", "boolean", False,
        "Set the function type that an MSVC or Itanium mangled name encodes, for functions without a user-defined "
        "type. \"Remove applied names and comments\" does not revert prototypes; use Edit > Undo for that.",
    )),
    ("flirtloader.addComments", _setting(
        "Add comments", "boolean", True,
        "Add a function comment for every applied name and for every collision that was not renamed.",
    )),
    ("flirtloader.addTags", _setting(
        "Add tags", "boolean", True,
        "Tag renamed functions (\"FLIRT\") and collisions that need a review (\"FLIRT collision\"), so they can be "
        "found in the Tags sidebar.",
    )),
    (DIRECTORY_KEY, _setting(
        "Signature folder", "string", "",
        "Where the signature file and folder prompts start. Updated to the folder of the last signature file or "
        "folder you chose.",
    )),
)


# ---------------------------------------------------------------------------
# options
# ---------------------------------------------------------------------------

_BOOLEAN_OPTIONS = (
    ("rename_named", "flirtloader.renameNamedFunctions"),
    ("verify_references", "flirtloader.verifyReferences"),
    ("apply_module_names", "flirtloader.applyModuleNames"),
    ("add_comments", "flirtloader.addComments"),
    ("create_functions", "flirtloader.createFunctions"),
    ("add_tags", "flirtloader.addTags"),
    ("demangle_names", "flirtloader.demangleNames"),
    ("apply_prototypes", "flirtloader.applyPrototypes"),
)


def _get(key: str, getter: str, default: Any) -> Any:
    try:
        settings = Settings()
        if not settings.contains(key):
            return default
        return getattr(settings, getter)(key)
    except Exception:
        return default


def read_options() -> Options:
    """Current settings; unreadable values fall back to the defaults."""
    defaults = Options()
    percent = _get("flirtloader.minimumConfidence", "get_integer", 50)
    try:
        percent = max(0, min(100, int(percent)))
    except (TypeError, ValueError):
        percent = 50
    values = {attribute: bool(_get(key, "get_bool", getattr(defaults, attribute))) for attribute, key in _BOOLEAN_OPTIONS}
    return Options(min_confidence=percent / 100.0, **values)


def _signature_directory() -> str:
    value = _get(DIRECTORY_KEY, "get_string", "")
    return value if isinstance(value, str) and value and os.path.isdir(value) else ""


def _remember_directory(path: str) -> None:
    directory = path if os.path.isdir(path) else os.path.dirname(path)
    if not directory:
        return
    try:
        Settings().set_string(DIRECTORY_KEY, directory, scope=SettingsScope.SettingsUserScope)
    except Exception as exc:  # only a convenience
        adapter.log("debug", f"could not remember the signature folder: {exc}")


# ---------------------------------------------------------------------------
# background tasks and UI helpers
# ---------------------------------------------------------------------------

class _Cancelled(Exception):
    pass


def _ui() -> bool:
    try:
        return bool(binaryninja.core_ui_enabled())
    except Exception:
        return False


def _message(text: str, icon: Any = MessageBoxIcon.InformationIcon) -> None:
    if _ui():
        binaryninja.show_message_box(TITLE, text, MessageBoxButtonSet.OKButtonSet, icon)


def _ask_yes_no(text: str, icon: Any = MessageBoxIcon.QuestionIcon) -> bool:
    answer = binaryninja.show_message_box(TITLE, text, MessageBoxButtonSet.YesNoButtonSet, icon)
    return answer == MessageBoxButtonResult.YesButton


def _error(message: str) -> None:
    adapter.log("error", message)
    _message(message, MessageBoxIcon.ErrorIcon)


def _failure(label: str, exc: BaseException, details: str) -> None:
    """Log the traceback; show the user the label and the message only."""
    adapter.log("error", f"{label} failed:\n{details}")
    text = str(exc) or type(exc).__name__
    _message(f"{label} failed: {text}\n\nSee the log (logger \"{TITLE}\") for details.", MessageBoxIcon.ErrorIcon)


class FlirtTask(BackgroundTaskThread):
    """Cancellable background task; failures are logged and shown, never raised into Binary Ninja."""

    def __init__(self, title: str, work: Callable[["FlirtTask"], Any]) -> None:
        super().__init__(f"{TITLE}: {title}", True)
        self.title = title
        self._work = work
        self.outcome: Any = None
        self.error: Optional[str] = None

    def report(self, message: str) -> None:
        self.progress = f"{TITLE}: {message}"

    def check(self, message: Optional[str] = None) -> None:
        if message is not None:
            self.report(message)
        if self.cancelled:
            raise _Cancelled()

    def run(self) -> None:
        try:
            self.outcome = self._work(self)
        except _Cancelled:
            adapter.log("info", f"{self.title}: cancelled")
            _message(f"{self.title}: cancelled. Nothing was changed.")
        except (ParseError, OSError) as exc:
            self.error = str(exc)
            _error(f"{self.title}: {exc}")
        except Exception as exc:
            self.error = traceback.format_exc()
            _failure(self.title, exc, self.error)


def _start(title: str, work: Callable[[FlirtTask], Any]) -> FlirtTask:
    task = FlirtTask(title, work)
    task.start()
    return task


def _show(bv: Any, title: str, markdown: str, plaintext: Optional[str] = None) -> None:
    if _ui():
        bv.show_markdown_report(title, markdown, plaintext if plaintext is not None else markdown)


def _label(name: str) -> str:
    return name.split("\\")[-1].rstrip(".")


def _safe(action: Callable[..., Any], label: Optional[str] = None) -> Callable[..., Any]:
    name = label or action.__name__

    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception as exc:
            _failure(name, exc, traceback.format_exc())
            return None

    return wrapper


def _decode(path: Any) -> Optional[str]:
    if isinstance(path, bytes):
        path = path.decode("utf-8", "replace")
    return path or None


def _ask_file() -> Optional[str]:
    """Ask for a signature file; starts in the remembered signature folder when there is one."""
    directory = _signature_directory()
    if directory:
        field = binaryninja.OpenFileNameField(FILE_PROMPT, FILE_FILTER, os.path.join(directory, ""))
        if not binaryninja.get_form_input([field], f"{TITLE}: signature file"):
            return None
        path = _decode(field.result)
    else:
        path = _decode(binaryninja.get_open_filename_input(FILE_PROMPT, FILE_FILTER))
    if path is None:
        return None
    if os.path.isdir(path):
        _message(f"{path} is a folder. Choose a signature file, or use \"Apply all signature files in a "
                 "folder...\".", MessageBoxIcon.WarningIcon)
        return None
    _remember_directory(path)
    return path


def _ask_folder() -> Optional[str]:
    path = _decode(binaryninja.get_directory_name_input(FOLDER_PROMPT, _signature_directory()))
    if path is None:
        return None
    _remember_directory(path)
    return path


# ---------------------------------------------------------------------------
# running signatures
# ---------------------------------------------------------------------------

def _confirm_mismatch(source: str, mismatches: Sequence[str]) -> bool:
    text = "\n".join(f"- {item}" for item in mismatches)
    return _ask_yes_no(
        f"{source} does not fit this binary:\n\n{text}\n\nSignatures for other code can still match by chance and "
        "give wrong names. Apply them anyway?",
        MessageBoxIcon.WarningIcon,
    )


def _render(result: RunResult, options: Options, links: bool) -> str:
    return apply_report(
        result.title,
        result.plan,
        result.applied,
        scanned=result.scanned,
        cancelled=result.cancelled,
        warnings=result.warnings,
        problems=result.problems,
        notes=result.notes,
        preview=result.preview,
        files=result.file_rows() if len(result.files) > 1 else (),
        links=links,
        min_confidence=options.min_confidence,
        unscanned_reason=result.unscanned_reason,
        create_functions=options.create_functions,
        single_function=result.single_function,
    )


def _summary_line(result: RunResult) -> str:
    verb = "would be applied" if result.preview else "applied"
    return (f"{result.title}: {len(result.applied)} name(s) {verb}, {len(result.plan.collisions)} collision(s), "
            f"{result.plan.matched} matched of {result.scanned} scanned function(s)")


def _run_task(
    bv: Any,
    paths: List[str],
    title: str,
    *,
    functions: Optional[Callable[[], List[Any]]] = None,
    single_function: bool = False,
    preview: bool = False,
    folder: bool = False,
) -> FlirtTask:
    def work(task: FlirtTask) -> RunResult:
        options = read_options()
        result = runner.run(
            bv,
            paths,
            options,
            functions=functions() if functions is not None else None,
            single_function=single_function,
            preview=preview,
            progress=task.check,
            scan_progress=lambda name, done, total: task.report(f"matching {name} ({done}/{total})"),
            should_cancel=lambda: task.cancelled,
            confirm_mismatch=_confirm_mismatch if _ui() and not folder and not preview else None,
            skip_mismatched=folder,
        )
        if result.cancelled:
            _message(f"{task.title}: cancelled. Nothing was changed.")
            return result
        if result.declined and not any(item.used for item in result.files):
            adapter.log("info", f"{task.title}: not applied (the signatures do not fit this binary)")
            return result
        adapter.log("info", _summary_line(result))
        heading = f"{TITLE} preview" if preview else TITLE
        _show(bv, f"{heading}: {result.title}", _render(result, options, True), _render(result, options, False))
        return result

    return _start(title, work)


def apply_signatures(
    bv: Any,
    paths: Union[str, Sequence[str]],
    *,
    preview: bool = False,
    options: Optional[Options] = None,
    functions: Optional[Sequence[Any]] = None,
) -> RunResult:
    """Apply one or more signature files (or every ``.sig``/``.pat`` file of a folder) synchronously.

    For scripts and headless use: no prompts and no report window.
    ``options`` defaults to the current settings; with ``preview`` nothing
    is changed.  Signature files whose processor or bitness clearly differs
    from the view are used with a warning (``result.problems``) when given
    one by one, and skipped when they come from a folder.  The returned
    :class:`RunResult` holds the plan, the applied names and the warnings;
    ``core.report.apply_report`` can turn it into Markdown.
    """
    items = [paths] if isinstance(paths, str) else list(paths)
    expanded: List[str] = []
    folder = False
    empty: List[str] = []
    for item in items:
        if os.path.isdir(item):
            found = runner.signature_files_in(item)
            if not found:
                empty.append(runner.empty_folder_message(item, adapter.view_facts(bv).arch))
            expanded += found
            folder = True
        else:
            expanded.append(item)
    result = runner.run(
        bv, expanded, options or read_options(), functions=functions, preview=preview, skip_mismatched=folder
    )
    result.warnings += empty
    return result


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_apply(bv: Any) -> Optional[FlirtTask]:
    """Apply a signature file to every function of the view."""
    path = _ask_file()
    if path is None:
        return None
    return _run_task(bv, [path], f"Apply {os.path.basename(path)}")


def cmd_apply_folder(bv: Any) -> Optional[FlirtTask]:
    """Apply every signature file of a folder, as one combined run."""
    folder = _ask_folder()
    if folder is None:
        return None
    try:
        paths = runner.signature_files_in(folder)
    except OSError as exc:
        _error(f"cannot read the folder {folder}: {exc}")
        return None
    if not paths:
        text = runner.empty_folder_message(folder, adapter.view_facts(bv).arch)
        _message(text, MessageBoxIcon.WarningIcon)
        adapter.log("warn", text)
        return None
    return _run_task(bv, paths, f"Apply {len(paths)} file(s) from {os.path.basename(folder) or folder}", folder=True)


def cmd_apply_function(bv: Any, func: Any) -> Optional[FlirtTask]:
    """Match only the current function and name it; no other function is changed."""
    path = _ask_file()
    if path is None:
        return None
    return _run_task(bv, [path], f"Apply {os.path.basename(path)} to {func.name}", functions=lambda: [func],
                     single_function=True)


def cmd_preview(bv: Any) -> Optional[FlirtTask]:
    """Show which names a signature file would apply, without changing anything."""
    path = _ask_file()
    if path is None:
        return None
    return _run_task(bv, [path], f"Preview {os.path.basename(path)}", preview=True)


def cmd_info(bv: Any) -> Optional[FlirtTask]:
    """Describe a signature file without applying it."""
    path = _ask_file()
    if path is None:
        return None

    def work(task: FlirtTask) -> SignatureSet:
        task.check(f"reading {os.path.basename(path)}")
        signatures = load_signature_file(path)
        report = info_report(signatures)
        adapter.log("info", f"{signatures.source}: {signatures.kind} file with {signatures.module_count} module(s)")
        _show(bv, f"{TITLE}: {signatures.source}", report)
        return signatures

    return _start(f"Inspect {os.path.basename(path)}", work)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def cmd_remove(bv: Any) -> Tuple[int, int]:
    """Revert the names, comments, tags and functions this plugin applied to the view (asks first in the UI)."""
    summary = adapter.records_summary(bv)
    if summary is None:
        adapter.log("info", "nothing to remove: FLIRT Loader has not applied names to this view")
        _message("Nothing to remove: FLIRT Loader has not applied names, comments or tags to this view.")
        return 0, 0
    source: Optional[str] = None
    if _ui():
        sources = sorted(name for name in summary["sources"] if name)
        if len(sources) > 1:
            choices = [f"All signature files ({_plural(summary['renames'], 'name')})"]
            choices += [f"{name} ({_plural(summary['sources'][name], 'name')})" for name in sources]
            choice = binaryninja.get_choice_input("Remove the names applied from", TITLE, choices)
            if choice is None:
                return 0, 0
            source = sources[choice - 1] if choice else None
        what = (f"{_plural(summary['sources'].get(source, 0), 'name')} applied from {source}" if source else
                f"{_plural(summary['renames'], 'name')}, {_plural(summary['comments'], 'comment')} and "
                f"{_plural(summary['tags'], 'tag')} applied by {TITLE}")
        if not _ask_yes_no(f"Revert the {what}?\n\nNames you changed after FLIRT Loader set them are kept."):
            return 0, 0
    outcome = adapter.remove_applied_detailed(bv, source)
    adapter.log("info", f"restored {outcome.restored} name(s) and cleaned {outcome.cleaned} comment(s)")
    parts = [f"Restored {_plural(outcome.restored, 'name')}", f"removed {_plural(outcome.cleaned, 'comment')}",
             f"{_plural(outcome.tags, 'tag')}"]
    if outcome.functions:
        parts.append(f"{_plural(outcome.functions, 'created function')}")
    text = ", ".join(parts[:-1]) + " and " + parts[-1] + "."
    if outcome.kept:
        text += f" {_plural(outcome.kept, 'name')} you changed afterwards {'was' if outcome.kept == 1 else 'were'} kept."
    _message(text)
    return outcome.pair


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _valid_function(bv: Any, func: Any) -> bool:
    return bv is not None and func is not None


def _has_records(bv: Any) -> bool:
    if bv is None:
        return False
    try:
        return adapter.records_summary(bv) is not None
    except Exception:
        return False


COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("view", MENU + "Apply signature file...",
     "Match every function against a FLIRT .sig or .pat file and apply the names", cmd_apply, _valid_view),
    ("view", MENU + "Apply all signature files in a folder...",
     "Match every function against all .sig and .pat files of a folder and apply the names", cmd_apply_folder,
     _valid_view),
    ("function", MENU + "Apply signature file to current function...",
     "Match only the current function against a FLIRT .sig or .pat file and name it; no other function changes",
     cmd_apply_function, _valid_function),
    ("view", MENU + "Preview signature file matches...",
     "Show which names a FLIRT .sig or .pat file would apply, without changing anything", cmd_preview, _valid_view),
    ("view", MENU + "Show signature file information...",
     "Show the header and the names a FLIRT .sig or .pat file defines", cmd_info, _valid_view),
    ("view", MENU + "Remove applied names and comments",
     "Revert the names, comments, tags and functions FLIRT Loader applied to this binary", cmd_remove,
     _has_records),
)


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def _register_settings() -> None:
    settings = Settings()
    settings.register_group(GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)):
            adapter.log("warn", f"could not register setting {key}")


def _register_commands() -> None:
    registrars = {"view": PluginCommand.register, "function": PluginCommand.register_for_function}
    for kind, name, description, action, is_valid in COMMANDS:
        registrars[kind](name, description, _safe(action, _label(name)), is_valid)


def register() -> bool:
    """Register settings and commands once; later calls return False and do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    _register_commands()
    return True
