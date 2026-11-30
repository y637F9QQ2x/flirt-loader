"""Check the Binary Ninja API surface FLIRT Loader uses against a real installation.

The real ``binaryninja`` package cannot be imported without a licensed core,
so its Python sources are parsed with ``ast`` instead.  The module is skipped
when no installation is found; set ``BN_INSTALL_DIR`` to point at one.
"""

from __future__ import annotations

import ast
import inspect
import os

import binaryninja as fake
import pytest


def _candidates():
    env = os.environ.get("BN_INSTALL_DIR")
    if env:
        yield env
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja")
    yield r"C:\Program Files\Vector35\BinaryNinja"
    yield "/Applications/Binary Ninja.app/Contents/Resources"
    yield os.path.expanduser("~/binaryninja")
    yield "/opt/binaryninja"


def _api_dir():
    for base in _candidates():
        path = os.path.join(base, "python", "binaryninja")
        if os.path.isfile(os.path.join(path, "__init__.py")) and os.path.isfile(os.path.join(path, "binaryview.py")):
            return path
    return None


API = _api_dir()
if API is None:
    pytest.skip("no Binary Ninja installation found (set BN_INSTALL_DIR)", allow_module_level=True)

_TREES = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def find_class(module, name):
    for node in tree(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{module}: class {name} not found")


def member(module, class_name, name):
    container = find_class(module, class_name).body if class_name else tree(module).body
    for node in container:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            return node
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node
    raise AssertionError(f"{module}: {class_name or '<module>'}.{name} not found")


def parameters(function):
    args = function.args
    names = [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]
    return [name for name in names if name not in ("self", "cls")]


# (module, class or None, member, expected leading parameters, or None for attributes/properties)
SIGNATURES = [
    ("plugin.py", "PluginCommand", "register", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_function", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("plugin.py", "BackgroundTaskThread", "start", []),
    ("plugin.py", "BackgroundTask", "progress", None),
    ("plugin.py", "BackgroundTask", "cancelled", None),
    ("plugin.py", "BackgroundTask", "finish", []),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_bool", ["key", "resource"]),
    ("settings.py", "Settings", "get_integer", ["key", "resource"]),
    ("settings.py", "Settings", "set_bool", ["key", "value", "resource", "scope"]),
    ("settings.py", "Settings", "set_integer", ["key", "value", "resource", "scope"]),
    ("binaryview.py", "BinaryView", "read", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "functions", []),
    ("binaryview.py", "BinaryView", "arch", []),
    ("binaryview.py", "BinaryView", "get_function_at", ["addr", "plat"]),
    ("binaryview.py", "BinaryView", "get_symbol_at", ["addr", "namespace"]),
    ("binaryview.py", "BinaryView", "define_user_symbol", ["sym"]),
    ("binaryview.py", "BinaryView", "define_auto_symbol", ["sym"]),
    ("binaryview.py", "BinaryView", "undefine_user_symbol", ["sym"]),
    ("binaryview.py", "BinaryView", "get_code_refs_from", ["addr", "func", "arch", "length"]),
    ("binaryview.py", "BinaryView", "get_data_refs_from", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "store_metadata", ["key", "md"]),
    ("binaryview.py", "BinaryView", "query_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "remove_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "undoable_transaction", []),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("function.py", "Function", "start", []),
    ("function.py", "Function", "name", []),
    ("function.py", "Function", "symbol", []),
    ("function.py", "Function", "comment", []),
    ("function.py", "Function", "get_instruction_containing_address", ["addr", "arch"]),
    ("types.py", "Symbol", "__init__", ["sym_type", "addr", "short_name", "full_name", "raw_name"]),
    ("types.py", "CoreSymbol", "type", []),
    ("types.py", "CoreSymbol", "name", []),
    ("types.py", "CoreSymbol", "raw_name", []),
    ("types.py", "CoreSymbol", "short_name", []),
    ("types.py", "CoreSymbol", "full_name", []),
    ("types.py", "CoreSymbol", "auto", []),
    ("types.py", "CoreSymbol", "address", []),
    ("architecture.py", "Architecture", "name", None),
    ("interaction.py", None, "get_open_filename_input", ["prompt", "ext"]),
    ("interaction.py", None, "show_message_box", ["title", "text", "buttons", "icon"]),
    ("__init__.py", None, "core_ui_enabled", []),
    ("log.py", None, "log_debug", ["text", "logger"]),
    ("log.py", None, "log_info", ["text", "logger"]),
    ("log.py", None, "log_warn", ["text", "logger"]),
    ("log.py", None, "log_error", ["text", "logger"]),
    # added for function creation, tags, demangling, navigation and folder runs
    ("binaryview.py", "BinaryView", "create_user_function", ["addr", "plat"]),
    ("binaryview.py", "BinaryView", "remove_user_function", ["func"]),
    ("binaryview.py", "BinaryView", "get_functions_containing", ["addr", "plat"]),
    ("binaryview.py", "BinaryView", "relocation_ranges_at", ["addr"]),
    ("binaryview.py", "BinaryView", "is_valid_offset", ["addr"]),
    ("binaryview.py", "BinaryView", "is_offset_executable", ["addr"]),
    ("binaryview.py", "BinaryView", "create_tag_type", ["name", "icon"]),
    ("binaryview.py", "BinaryView", "get_tag_type", ["name"]),
    ("binaryview.py", "BinaryView", "update_analysis_and_wait", []),
    ("binaryview.py", "BinaryView", "analysis_progress", []),
    ("binaryview.py", "BinaryView", "entry_functions", []),
    ("binaryview.py", "BinaryView", "entry_function", []),
    ("binaryview.py", "BinaryView", "view_type", []),
    ("binaryview.py", "BinaryView", "address_size", []),
    ("binaryview.py", "BinaryView", "platform", []),
    ("binaryview.py", "BinaryView", "endianness", []),
    ("binaryview.py", "AnalysisProgress", "state", None),
    ("binaryview.py", "Tag", "data", []),
    ("binaryview.py", "Tag", "type", []),
    ("binaryview.py", "TagType", "name", []),
    ("function.py", "Function", "add_tag", ["tag_type", "data", "addr", "auto"]),
    ("function.py", "Function", "get_function_tags", ["auto", "tag_type"]),
    ("function.py", "Function", "remove_user_function_tag", ["tag"]),
    ("function.py", "Function", "set_user_type", ["value"]),
    ("function.py", "Function", "has_user_type", []),
    ("function.py", "Function", "address_ranges", []),
    ("variable.py", "AddressRange", "start", None),
    ("variable.py", "AddressRange", "end", None),
    ("types.py", "Type", "get_string_after_name", []),
    ("platform.py", "Platform", "name", None),
    ("demangle.py", None, "demangle_ms", ["archOrPlatform", "mangled_name", "options"]),
    ("demangle.py", None, "demangle_gnu3", ["arch", "mangled_name", "options"]),
    ("interaction.py", None, "get_directory_name_input", ["prompt", "default_name"]),
    ("interaction.py", None, "get_choice_input", ["prompt", "title", "choices"]),
    ("interaction.py", None, "get_form_input", ["fields", "title"]),
    ("interaction.py", "OpenFileNameField", "__init__", ["prompt", "ext", "default"]),
    ("settings.py", "Settings", "get_string", ["key", "resource"]),
    ("settings.py", "Settings", "set_string", ["key", "value", "resource", "scope"]),
]

_FAKE_OWNERS = {"CoreSymbol": "CoreSymbol", "Symbol": "Symbol"}


@pytest.mark.parametrize("module, class_name, name, expected", SIGNATURES, ids=lambda v: str(v))
def test_real_api_signature(module, class_name, name, expected):
    node = member(module, class_name, name)
    if expected is None:
        return
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)), name
    assert parameters(node)[: len(expected)] == expected


@pytest.mark.parametrize("module, class_name, name, expected", [s for s in SIGNATURES if s[3]], ids=lambda v: str(v))
def test_fake_matches_real_signature(module, class_name, name, expected):
    owner = getattr(fake, _FAKE_OWNERS.get(class_name, class_name)) if class_name else fake
    target = getattr(owner, name)
    target = getattr(target, "fget", target)
    names = [p for p in inspect.signature(target).parameters if p not in ("self", "cls")]
    assert names[: len(expected)] == expected


def _enum_values(module, class_name):
    values = {}
    for node in find_class(module, class_name).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = node.value.value
    return values


@pytest.mark.parametrize(
    "name",
    ["SymbolType", "SymbolBinding", "HighlightStandardColor", "MessageBoxButtonSet", "MessageBoxIcon",
     "MessageBoxButtonResult", "MetadataStoreFlag", "SectionSemantics", "SegmentFlag", "SettingsScope",
     "AnalysisState", "Endianness", "TypeClass"],
)
def test_fake_enum_values_match(name):
    real = _enum_values("enums.py", name)
    for item in getattr(fake, name):
        assert real.get(item.name) == item.value, (name, item.name)


def _exported_names():
    """Names importable as ``binaryninja.<name>`` (star imports and explicit imports in __init__)."""
    init = tree("__init__.py")
    names = {node.name for node in init.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    for node in init.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            if any(alias.name == "*" for alias in node.names):
                module_tree = tree(f"{node.module}.py")
                declared = None
                for item in module_tree.body:
                    if isinstance(item, ast.Assign) and any(getattr(t, "id", None) == "__all__" for t in item.targets):
                        declared = {elt.value for elt in item.value.elts}
                for item in module_tree.body:
                    found = set()
                    if isinstance(item, (ast.FunctionDef, ast.ClassDef)):
                        found = {item.name}
                    elif isinstance(item, ast.ImportFrom):
                        found = {alias.asname or alias.name for alias in item.names}
                    elif isinstance(item, ast.Assign):
                        found = {t.id for t in item.targets if isinstance(t, ast.Name)}
                    names |= {n for n in found if not n.startswith("_") and (declared is None or n in declared)}
            else:
                names |= {alias.asname or alias.name for alias in node.names}
    return names


def test_plugin_uses_only_existing_top_level_names():
    """Every ``binaryninja.X`` attribute and ``from binaryninja import X`` in the plugin exists in the real API."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    referenced = set()
    for name in ("bn_adapter.py", "plugin.py"):
        with open(os.path.join(root, "flirt_loader", name), encoding="utf-8") as handle:
            module_tree = ast.parse(handle.read())
        for node in ast.walk(module_tree):
            if isinstance(node, ast.ImportFrom) and node.module == "binaryninja":
                referenced |= {alias.name for alias in node.names}
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "binaryninja":
                referenced.add(node.attr)
    assert referenced, "the plugin should use the Binary Ninja API"
    exported = _exported_names()
    assert referenced <= exported, sorted(referenced - exported)


def test_settings_properties_follow_the_core_schema():
    from flirt_loader import plugin

    allowed = {
        "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue", "precision",
        "default", "aliases", "description", "ignore", "message", "readOnly", "optional", "hidden",
        "requiresRestart", "uiSelectionAction",
    }
    for key, properties in plugin.SETTINGS:
        assert set(properties) <= allowed, key
        assert {"title", "type", "description"} <= set(properties), key
        assert properties["type"] in {"array", "boolean", "number", "string", "object"}
