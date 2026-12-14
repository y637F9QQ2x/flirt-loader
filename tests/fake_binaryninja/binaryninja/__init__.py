"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names FLIRT Loader touches (plus the common stubs the test rules ask
for) exist here.  The stand-ins are written for these tests; only their names,
signatures and enum values follow the public Binary Ninja Python API
(Vector 35 Inc., MIT license), and ``tests/test_api_conformance.py`` checks
them against a local installation when one is available.  State the tests inspect (registered
commands, settings, log lines, prompts, reports) lives on module-level
lists/classes; :func:`_reset` clears it between tests.
"""

from __future__ import annotations

import contextlib
import copy
import enum
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

__version__ = "0.0.0-fake"

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

LOG: List[Tuple[str, str, str]] = []


def _log(level: str, text: Any, logger: str = "") -> None:
    LOG.append((level, str(text), logger))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


# ---------------------------------------------------------------------------
# enums (the values of the public API's binaryninja/enums.py, for compatibility)
# ---------------------------------------------------------------------------


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class AnalysisState(enum.IntEnum):
    InitialState = 0
    HoldState = 1
    IdleState = 2
    DiscoveryState = 3
    DisassembleState = 4
    AnalyzeState = 5
    ExtendedAnalyzeState = 6


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class TypeClass(enum.IntEnum):
    VoidTypeClass = 0
    BoolTypeClass = 1
    IntegerTypeClass = 2
    FloatTypeClass = 3
    StructureTypeClass = 4
    EnumerationTypeClass = 5
    PointerTypeClass = 6
    ArrayTypeClass = 7
    FunctionTypeClass = 8


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# ---------------------------------------------------------------------------
# environment
# ---------------------------------------------------------------------------

UI_ENABLED = False
USER_DIRECTORY: Optional[str] = None


def core_ui_enabled() -> bool:
    return UI_ENABLED


def user_directory() -> Optional[str]:
    return USER_DIRECTORY


# ---------------------------------------------------------------------------
# settings (dict backed, validates registrations like the core schema)
# ---------------------------------------------------------------------------

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue",
    "precision", "default", "aliases", "description", "ignore", "message", "readOnly", "optional",
    "hidden", "requiresRestart", "uiSelectionAction",
}
_SCOPES = {"SettingsDefaultScope", "SettingsUserScope", "SettingsProjectScope", "SettingsResourceScope"}


class Settings:
    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[Tuple[str, str]] = []

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    @property
    def instance_id(self) -> str:
        return self._instance_id

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if key in Settings.schema:
            return False  # like Binary Ninja 6.0: a key that is already registered is refused, without raising
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        Settings.schema[key] = props
        # Like the core (checked with Binary Ninja 6.0): a value saved under a deprecated key (``aliases``)
        # moves to the new key when the setting is registered, and wins over a value saved under the new key.
        for alias in props.get("aliases", []):
            if alias in Settings.values:
                Settings.values[key] = Settings.values.pop(alias)
        return True

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        if "." not in key or key.split(".", 1)[0] not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str):
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        unknown = set(props) - _ALLOWED_PROPERTIES
        if unknown:
            return f"unknown properties {sorted(unknown)}"
        if "default" in props:
            default = props["default"]
            expected = _SETTING_TYPES[props["type"]]
            if isinstance(default, bool) and props["type"] != "boolean":
                return "default has the wrong type"
            if not isinstance(default, expected):
                return "default has the wrong type"
            if props["type"] == "number":
                if "minValue" in props and default < props["minValue"]:
                    return "default below minValue"
                if "maxValue" in props and default > props["maxValue"]:
                    return "default above maxValue"
        for scope in props.get("ignore", []):
            if scope not in _SCOPES:
                return f"bad ignore scope {scope}"
        aliases = props.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(alias, str) and "." in alias for alias in aliases):
            return "aliases must be an array of setting keys"
        if any(alias in Settings.schema or alias == key for alias in aliases):
            return "an alias is a registered key"
        return None

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str) -> Any:
        """The stored value of ``key``; a value saved under one of its deprecated keys (``aliases``) wins.

        ``values`` stands for the saved settings.  Registration moves alias
        values to the new key; one saved under an alias later (an old settings
        file loaded again) still applies, as it does in the core.
        """
        aliases = Settings.schema.get(key, {}).get("aliases", [])
        for name in [alias for alias in aliases if isinstance(alias, str)] + [key]:
            if name in Settings.values:
                return Settings.values[name]
        if key in Settings.schema:
            return Settings.schema[key].get("default")
        return None

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key) or False)

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key) or 0.0)

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key) or 0)

    def get_string(self, key: str, resource: Any = None) -> str:
        value = self._get(key)
        return "" if value is None else str(value)

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        value = self._get(key)
        return list(value) if isinstance(value, list) else []

    def get_json(self, key: str, resource: Any = None) -> str:
        return json.dumps(self._get(key))

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value))

    def set_double(self, key: str, value: float, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value))

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value))

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value))

    def set_string_list(self, key: str, value: List[str], resource: Any = None,
                        scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value))

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.rejected = []


# ---------------------------------------------------------------------------
# plugin commands and background tasks
# ---------------------------------------------------------------------------


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any],
                 is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any],
                             is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable[..., Any],
                              is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self._can_cancel = can_cancel
        self._cancelled = False
        self._finished = False
        self.progress_history: List[str] = []

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = str(value)
        self.progress_history.append(self._progress)
        limit = BackgroundTaskThread.auto_cancel_after
        if limit is not None and len(self.progress_history) >= limit:
            self._cancelled = True

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def finished(self) -> bool:
        return self._finished

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously, then ``finish()`` (like the real thread wrapper)."""

    started: List["BackgroundTaskThread"] = []
    #: cancel a task once it has reported this many progress updates (None = never)
    auto_cancel_after: Optional[int] = None

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass


# ---------------------------------------------------------------------------
# interaction (scripted answers)
# ---------------------------------------------------------------------------

RESPONSES: Dict[str, List[Any]] = {}
PROMPTS: List[Tuple[str, str, str]] = []
MESSAGES: List[Tuple[str, str, Any]] = []
BUTTONS: List[Any] = []
CHOICES: List[List[str]] = []
REPORTS: List[Tuple[str, str, str]] = []


def queue_response(kind: str, value: Any) -> None:
    RESPONSES.setdefault(kind, []).append(value)


def _answer(kind: str, prompt: str, extra: str = "") -> Any:
    PROMPTS.append((kind, prompt, extra))
    queue = RESPONSES.get(kind)
    return queue.pop(0) if queue else None


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("open_filename", prompt, ext)


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("save_filename", prompt, ext)


def get_directory_name_input(prompt: str, default_name: str = "") -> Optional[str]:
    return _answer("directory", prompt)


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    return _answer("text_line", prompt, title)


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    CHOICES.append(list(choices))
    return _answer("choice", prompt, title)


class OpenFileNameField:
    """``get_form_input`` field; the fake answers it from the "open_filename" queue."""

    def __init__(self, prompt: str, ext: str = "", default: Optional[str] = None) -> None:
        self.prompt = prompt
        self.ext = ext
        self.default = default
        self.result: Optional[str] = None


def get_form_input(fields: List[Any], title: str) -> bool:
    for item in fields:
        if isinstance(item, OpenFileNameField):
            item.result = _answer("form_open_filename", item.prompt, item.default or "") or None
            if item.result is None:
                queue = RESPONSES.get("open_filename")
                item.result = queue.pop(0) if queue else None
            if item.result is None:
                return False
    return True


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    """Records the box; Yes/No boxes answer from the "message_box" queue (default: Yes)."""
    MESSAGES.append((title, text, icon))
    BUTTONS.append(buttons)
    if buttons == MessageBoxButtonSet.OKButtonSet:
        return MessageBoxButtonResult.OKButton
    queue = RESPONSES.get("message_box")
    return queue.pop(0) if queue else MessageBoxButtonResult.YesButton


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


# ---------------------------------------------------------------------------
# types and demangling (a small table of known names)
# ---------------------------------------------------------------------------


class Type:
    def __init__(self, text: str, type_class: TypeClass = TypeClass.FunctionTypeClass, after_name: str = "") -> None:
        self.text = text
        self.type_class = type_class
        self._after = after_name

    def get_string_after_name(self) -> str:
        return self._after

    def __repr__(self) -> str:
        return f"<type: {self.text}>"


DEMANGLED: Dict[str, Tuple[Optional[Type], List[str]]] = {
    "?foo@@YAHH@Z": (Type("int __cdecl(int)", after_name="(int)"), ["foo"]),
    "?bar@Widget@@QAEXXZ": (Type("void __thiscall(void)", after_name="()"), ["Widget", "bar"]),
    "?value@@3HA": (Type("int", TypeClass.IntegerTypeClass), ["value"]),
    "_ZN2ns3getEv": (Type("int32_t(void)", after_name="()"), ["ns", "get"]),
}
DEMANGLE_CALLS: List[Tuple[str, Any, str, Any]] = []


def _demangle(kind: str, arch: Any, mangled_name: str, options: Any) -> Tuple[Optional[Type], Any]:
    DEMANGLE_CALLS.append((kind, arch, mangled_name, options))
    if mangled_name in DEMANGLED:
        found_type, parts = DEMANGLED[mangled_name]
        return found_type, list(parts)
    return None, mangled_name


def demangle_ms(archOrPlatform: Any, mangled_name: str, options: Any = False) -> Any:
    return _demangle("ms", archOrPlatform, mangled_name, options)


def demangle_gnu3(arch: Any, mangled_name: str, options: Any = None) -> Any:
    return _demangle("gnu3", arch, mangled_name, options)


# ---------------------------------------------------------------------------
# architecture, symbols, functions, binary views
# ---------------------------------------------------------------------------


class Architecture:
    def __init__(self, name: str = "x86", address_size: int = 4) -> None:
        self.name = name
        self.address_size = address_size

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class CoreSymbol:
    def __init__(self, sym_type: Any, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None, ordinal: int = 0) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        self._type = SymbolType(sym_type)
        self._address = addr
        self._short_name = short_name
        self._full_name = full_name if full_name is not None else short_name
        self._raw_name = raw_name if raw_name is not None else self._full_name
        self._binding = binding if binding is not None else SymbolBinding.NoBinding
        self._auto = False

    def __repr__(self) -> str:
        return f"<{self._type.name}: \"{self._full_name}\" @ {self._address:#x}>"

    @property
    def type(self) -> SymbolType:
        return self._type

    @property
    def binding(self) -> SymbolBinding:
        return self._binding

    @property
    def name(self) -> str:
        return self._raw_name

    @property
    def short_name(self) -> str:
        return self._short_name

    @property
    def full_name(self) -> str:
        return self._full_name

    @property
    def raw_name(self) -> str:
        return self._raw_name

    @property
    def address(self) -> int:
        return self._address

    @property
    def auto(self) -> bool:
        return self._auto


class Symbol(CoreSymbol):
    pass


class Platform:
    def __init__(self, name: str = "windows-x86") -> None:
        self.name = name


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data

    def __repr__(self) -> str:
        return f"<tag {self.type.name}: {self.data}>"


@dataclass
class AddressRange:
    start: int
    end: int


@dataclass
class AnalysisProgress:
    state: AnalysisState
    count: int = 0
    total: int = 0

    def __str__(self) -> str:
        return self.state.name


class FileMetadata:
    def __init__(self, filename: str = "sample.bin") -> None:
        self.filename = filename
        self.original_filename = filename


class Segment:
    def __init__(self, start: int, length: int, readable: bool = True, writable: bool = False,
                 executable: bool = True) -> None:
        self.start = start
        self.length = length
        self.end = start + length
        self.readable = readable
        self.writable = writable
        self.executable = executable


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.ReadOnlyCodeSectionSemantics) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.end = start + length
        self.semantics = semantics


class Function:
    """A function at ``start``; its name comes from the view's symbol table."""

    def __init__(self, view: "BinaryView", start: int, instructions: Optional[List[Tuple[int, int]]] = None,
                 size: Optional[int] = None) -> None:
        self._view = view
        self._start = start
        #: (address, length) of every instruction, used by get_instruction_containing_address
        self.instruction_ranges: List[Tuple[int, int]] = list(instructions or [])
        #: bytes covered by the function (address_ranges); None = derived from the instructions
        self.size = size
        self._comment = ""
        self.comments: Dict[int, str] = {}
        self.fail_comment_writes = False
        self.tags: List[Tag] = []
        self.user_type: Any = None
        self.fail_address_ranges = False
        #: platform of this function when it differs from the view's (Thumb code in an ARM view)
        self._platform: Optional[Platform] = None

    def __repr__(self) -> str:
        return f"<func: {self.name}@{self._start:#x}>"

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def arch(self) -> Optional[Architecture]:
        return self._view.arch

    @property
    def platform(self) -> Optional[Platform]:
        return self._platform if self._platform is not None else self._view.platform

    @property
    def symbol(self) -> CoreSymbol:
        symbol = self._view.get_symbol_at(self._start)
        if symbol is None:
            symbol = CoreSymbol(SymbolType.FunctionSymbol, self._start, f"sub_{self._start:x}")
            symbol._auto = True
        return symbol

    @property
    def name(self) -> str:
        return self.symbol.name

    @name.setter
    def name(self, value: str) -> None:
        self._view.define_user_symbol(Symbol(SymbolType.FunctionSymbol, self._start, value))

    @property
    def comment(self) -> str:
        return self._comment

    @comment.setter
    def comment(self, comment: str) -> None:
        if self.fail_comment_writes:
            raise RuntimeError("comment write refused")
        self._comment = comment

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    def get_instruction_containing_address(self, addr: int, arch: Any = None) -> Optional[int]:
        for start, length in self.instruction_ranges:
            if start <= addr < start + length:
                return start
        return None

    @property
    def address_ranges(self) -> List[AddressRange]:
        if self.fail_address_ranges:
            raise RuntimeError("no basic blocks yet")
        if self.size is not None:
            return [AddressRange(self._start, self._start + self.size)]
        if not self.instruction_ranges:
            return []
        return [AddressRange(self._start, max(start + length for start, length in self.instruction_ranges))]

    def contains(self, addr: int) -> bool:
        return any(item.start <= addr < item.end for item in self.address_ranges)

    # -- tags and types --------------------------------------------------------

    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False,
                arch: Any = None) -> None:
        found = self._view.get_tag_type(tag_type)
        if found is None:
            return
        self.tags.append(Tag(found, data))

    def get_function_tags(self, auto: Optional[bool] = None, tag_type: Optional[str] = None) -> List[Tag]:
        return [tag for tag in self.tags if tag_type is None or tag.type.name == tag_type]

    def remove_user_function_tag(self, tag: Tag) -> None:
        if tag in self.tags:
            self.tags.remove(tag)

    @property
    def has_user_type(self) -> bool:
        return self.user_type is not None

    def set_user_type(self, value: Any) -> None:
        self.user_type = value


class BinaryView:
    """``bytearray``-backed view (the FakeBinaryView of the test rules)."""

    def __init__(self, data: bytes = b"", start: int = 0, filename: str = "sample.bin",
                 arch: Optional[str] = "x86") -> None:
        self._data = bytearray(data)
        self._start = start
        self._file = FileMetadata(filename)
        self.arch = Architecture(arch) if arch else None
        self._segments: List[Segment] = [Segment(start, len(data))] if data else []
        self._sections: Dict[str, Section] = {}
        self._functions: Dict[int, Function] = {}
        self._auto_symbols: Dict[int, CoreSymbol] = {}
        self._user_symbols: Dict[int, CoreSymbol] = {}
        self.code_refs: Dict[int, List[int]] = {}
        self.data_refs: Dict[int, List[int]] = {}
        self.comments: Dict[int, str] = {}
        self.metadata: Dict[str, Any] = {}
        self.transactions = 0
        self.rollbacks = 0
        self.reports: List[Tuple[str, str, str]] = []
        self.reads: List[Tuple[int, int]] = []
        self.fail_symbol_at: Optional[int] = None
        self.view_type = "PE"
        self.platform: Optional[Platform] = Platform("windows-x86") if arch else None
        self.endianness = Endianness.LittleEndian
        self.relocations: List[Tuple[int, int]] = []
        self._analysis_progress = AnalysisProgress(AnalysisState.IdleState)
        self.analysis_waits = 0
        self.analysis_updates = 0
        #: reads of ``analysis_progress`` after update_analysis() that still report the busy state (None: forever)
        self.analysis_busy_polls: Optional[int] = 0
        self.entry_addresses: List[int] = []
        self._tag_types: Dict[str, TagType] = {}
        self.fail_create_function = False

    # -- layout ---------------------------------------------------------------

    @property
    def file(self) -> FileMetadata:
        return self._file

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    @property
    def address_size(self) -> int:
        return self.arch.address_size if self.arch is not None else 8

    def is_valid_offset(self, addr: int) -> bool:
        return any(segment.start <= addr < segment.end for segment in self._segments)

    def is_offset_executable(self, addr: int) -> bool:
        return any(segment.start <= addr < segment.end and segment.executable for segment in self._segments)

    def relocation_ranges_at(self, addr: int) -> List[Tuple[int, int]]:
        return [(start, end) for start, end in self.relocations if start <= addr < end]

    def update_analysis_and_wait(self) -> None:
        self.analysis_waits += 1
        self.analysis_progress = AnalysisProgress(AnalysisState.IdleState)

    def update_analysis(self) -> None:
        """Starts the analysis and returns; the state stays busy for ``analysis_busy_polls`` reads of it.

        ``analysis_waits`` counts this request too: the caller polls the state until the analysis is done.
        """
        self.analysis_waits += 1
        self.analysis_updates += 1

    @property
    def analysis_progress(self) -> AnalysisProgress:
        idle = (AnalysisState.InitialState, AnalysisState.HoldState, AnalysisState.IdleState)
        if self.analysis_updates and self._analysis_progress.state not in idle and self.analysis_busy_polls is not None:
            if self.analysis_busy_polls <= 0:
                self._analysis_progress = AnalysisProgress(AnalysisState.IdleState)
            else:
                self.analysis_busy_polls -= 1
        return self._analysis_progress

    @analysis_progress.setter
    def analysis_progress(self, value: AnalysisProgress) -> None:
        self._analysis_progress = value

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    @property
    def sections(self) -> Dict[str, Section]:
        return dict(self._sections)

    def add_section(self, name: str, start: int, length: int) -> Section:
        section = Section(name, start, length)
        self._sections[name] = section
        return section

    def read(self, addr: int, length: int) -> bytes:
        self.reads.append((addr, length))
        offset = addr - self._start
        if offset < 0 or offset >= len(self._data) or length <= 0:
            return b""
        return bytes(self._data[offset:offset + length])

    def write(self, addr: int, data: bytes) -> int:
        offset = addr - self._start
        if offset < 0 or offset > len(self._data):
            return 0
        self._data[offset:offset + len(data)] = data
        return len(data)

    # -- functions -------------------------------------------------------------

    @property
    def functions(self) -> List[Function]:
        return [self._functions[address] for address in sorted(self._functions)]

    def add_function(self, start: int, name: Optional[str] = None,
                     instructions: Optional[List[Tuple[int, int]]] = None, auto: bool = True,
                     size: Optional[int] = None) -> Function:
        """Test helper: create a function; ``name`` defines an (auto by default) symbol."""
        func = Function(self, start, instructions, size)
        self._functions[start] = func
        if name is not None:
            symbol = Symbol(SymbolType.FunctionSymbol, start, name)
            if auto:
                self.define_auto_symbol(symbol)
            else:
                self.define_user_symbol(symbol)
        return func

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        return self._functions.get(addr)

    def get_functions_containing(self, addr: int, plat: Any = None) -> List[Function]:
        return [func for func in self.functions if func.contains(addr)]

    def create_user_function(self, addr: int, plat: Any = None) -> Optional[Function]:
        if plat is None and self.platform is None:
            raise Exception("Attempting to call create_user_function with no specified platform")
        if self.fail_create_function:
            return None
        func = self._functions.get(addr) or self.add_function(addr)
        if plat is not None:
            func._platform = plat
        return func

    def remove_user_function(self, func: Function) -> None:
        self._functions.pop(func.start, None)

    @property
    def entry_functions(self) -> List[Function]:
        return [self._functions[address] for address in self.entry_addresses if address in self._functions]

    @property
    def entry_function(self) -> Optional[Function]:
        functions = self.entry_functions
        return functions[0] if functions else None

    # -- tags ------------------------------------------------------------------

    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self._tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self._tag_types.get(name)

    @property
    def tag_types(self) -> Dict[str, TagType]:
        return dict(self._tag_types)

    # -- symbols ---------------------------------------------------------------

    def define_auto_symbol(self, sym: CoreSymbol) -> None:
        stored = copy.copy(sym)
        stored._auto = True
        self._auto_symbols[sym.address] = stored

    def define_user_symbol(self, sym: CoreSymbol) -> None:
        if self.fail_symbol_at is not None and sym.address == self.fail_symbol_at:
            raise RuntimeError("symbol definition refused")
        stored = copy.copy(sym)
        stored._auto = False
        self._user_symbols[sym.address] = stored

    def undefine_user_symbol(self, sym: CoreSymbol) -> None:
        current = self._user_symbols.get(sym.address)
        if current is not None and current.name == sym.name:
            del self._user_symbols[sym.address]

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        return self._user_symbols.get(addr) or self._auto_symbols.get(addr)

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None,
                    namespace: Any = None) -> List[CoreSymbol]:
        addresses = sorted(set(self._auto_symbols) | set(self._user_symbols))
        symbols = [self.get_symbol_at(address) for address in addresses]
        return [symbol for symbol in symbols if symbol is not None]

    # -- references ------------------------------------------------------------

    def add_code_ref(self, source: int, target: int) -> None:
        self.code_refs.setdefault(source, []).append(target)

    def add_data_ref(self, source: int, target: int) -> None:
        self.data_refs.setdefault(source, []).append(target)

    def get_code_refs_from(self, addr: int, func: Optional[Function] = None, arch: Any = None,
                           length: Optional[int] = None) -> List[int]:
        if length is None:
            return list(self.code_refs.get(addr, []))
        return [target for source in range(addr, addr + length) for target in self.code_refs.get(source, [])]

    def get_data_refs_from(self, addr: int, length: Optional[int] = None) -> Iterator[int]:
        sources = [addr] if length is None else list(range(addr, addr + length))
        for source in sources:
            yield from self.data_refs.get(source, [])

    # -- comments, metadata, undo ----------------------------------------------

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        # the real API converts to Metadata; reject what it could not hold
        json.dumps(md)
        self.metadata[key] = copy.deepcopy(md)

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return copy.deepcopy(self.metadata[key])

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        """Like the real API: changes made inside are reverted if an exception escapes."""
        self.transactions += 1
        snapshot = (
            dict(self._user_symbols),
            copy.deepcopy(self.metadata),
            {address: (func._comment, list(func.tags)) for address, func in self._functions.items()},
            dict(self._functions),
        )
        try:
            yield
        except BaseException:
            self.rollbacks += 1
            self._user_symbols, self.metadata, saved, self._functions = snapshot
            for address, (comment, tags) in saved.items():
                if address in self._functions:
                    self._functions[address]._comment = comment
                    self._functions[address].tags = tags
            raise

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        self.reports.append((title, contents, contents))


FakeBinaryView = BinaryView


# ---------------------------------------------------------------------------
# test helpers
# ---------------------------------------------------------------------------


def _reset() -> None:
    """Forget everything recorded so far (registrations, settings, logs, prompts)."""
    global UI_ENABLED, USER_DIRECTORY
    LOG.clear()
    RESPONSES.clear()
    PROMPTS.clear()
    MESSAGES.clear()
    BUTTONS.clear()
    CHOICES.clear()
    REPORTS.clear()
    DEMANGLE_CALLS.clear()
    Settings._reset()
    PluginCommand._reset()
    BackgroundTaskThread.started = []
    BackgroundTaskThread.auto_cancel_after = None
    UI_ENABLED = False
    USER_DIRECTORY = None
