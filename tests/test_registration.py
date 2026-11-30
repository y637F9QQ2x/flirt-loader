"""Load the plugin the way Binary Ninja does: the repository folder imported as a package.

The Extension Manager picks the install folder name, so the entry point is
imported under a random package name here.  An absolute import of the inner
package anywhere would either fail or load a second copy under the plain
name, which the test detects.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = "flirt_loader"


def _load_entry(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _unload(name: str) -> None:
    for module_name in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
        del sys.modules[module_name]


def _plain_package_modules():
    return {m for m in sys.modules if m == PACKAGE_DIR or m.startswith(PACKAGE_DIR + ".")}


def test_entry_point_registers_under_a_random_package_name():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    before = _plain_package_modules()
    try:
        _load_entry(name)
        plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
        for module in ("bn_adapter", "core.matcher", "core.sig_parser", "core.pat_parser", "core.crc16"):
            assert f"{name}.{PACKAGE_DIR}.{module}" in sys.modules, module
        assert _plain_package_modules() == before  # nothing was imported by its absolute name

        names = [command.name for command in bn.PluginCommand.registered]
        assert names == [entry[1] for entry in plugin.COMMANDS]
        assert len(names) == 6 and all(command.startswith("FLIRT Loader\\") for command in names)
        assert [name.split("\\")[-1] for name in names] == [
            "Apply signature file...",
            "Apply all signature files in a folder...",
            "Apply signature file to current function...",
            "Preview signature file matches...",
            "Show signature file information...",
            "Remove applied names and comments",
        ]
        kinds = [command.kind for command in bn.PluginCommand.registered]
        assert kinds == ["view", "view", "function", "view", "view", "view"]
        assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
        assert bn.Settings.rejected == []

        # a second call is a no-op
        assert plugin.register() is False
        assert len(bn.PluginCommand.registered) == len(names)
        assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    finally:
        _unload(name)


def test_every_registered_command_has_a_working_validity_check():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        bv = bn.BinaryView(b"\x00" * 16)
        func = bv.add_function(0)
        remove = next(command for command in bn.PluginCommand.registered if command.name.endswith("and comments"))
        assert remove.is_valid(bv) is False  # nothing applied yet: nothing to remove
        bv.store_metadata("flirt_loader.applied", {"renames": [{"address": 0, "name": "_x"}]})
        for command in bn.PluginCommand.registered:
            args = (bv, func) if command.kind == "function" else (bv,)
            assert command.is_valid(*args) is True
            assert command.is_valid(*([None] * len(args))) is False
            assert command.description
            # with no file chosen, every command returns quietly
            command.action(*args)
        assert not any(level == "error" for level, _, _ in bn.LOG)
    finally:
        _unload(name)


def test_two_installs_register_independently():
    first = "bnplugin_" + uuid.uuid4().hex[:12]
    second = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(first)
        count = len(bn.PluginCommand.registered)
        _load_entry(second)  # a separate copy has its own registration flag
        assert len(bn.PluginCommand.registered) == 2 * count
    finally:
        _unload(first)
        _unload(second)


def test_entry_point_reports_other_import_errors(monkeypatch):
    """A defect inside the plugin package (here: a module that cannot be imported) must not hide the plugin."""
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, f"{name}.{PACKAGE_DIR}.runner", None)
    try:
        with pytest.raises(ImportError) as caught:
            _load_entry(name)
        assert caught.value.name == f"{name}.{PACKAGE_DIR}.runner"
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


@pytest.mark.parametrize("symbol", ["MessageBoxButtonResult", "BackgroundTaskThread", "SettingsScope"])
def test_entry_point_reports_a_symbol_missing_from_an_older_binary_ninja(monkeypatch, symbol):
    """``from binaryninja import X`` with X missing raises ImportError(name="binaryninja"): it must not vanish."""
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.delattr(bn, symbol)
    try:
        with pytest.raises(ImportError) as caught:
            _load_entry(name)
        assert caught.value.name == "binaryninja"
        assert not isinstance(caught.value, ModuleNotFoundError)
        assert symbol in str(caught.value)
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


def test_entry_point_reports_a_missing_binary_ninja_submodule(monkeypatch):
    """Binary Ninja is there but one of its modules is not: a broken or too old installation, not "no BN"."""
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    real_import = __builtins__["__import__"] if isinstance(__builtins__, dict) else __builtins__.__import__

    def fake_import(module, globals=None, locals=None, fromlist=(), level=0):
        if module == "binaryninja" and level == 0 and fromlist:
            raise ModuleNotFoundError("No module named 'binaryninja._binaryninjacore'",
                                      name="binaryninja._binaryninjacore")
        return real_import(module, globals, locals, fromlist, level)

    monkeypatch.setattr("builtins.__import__", fake_import)
    try:
        with pytest.raises(ModuleNotFoundError) as caught:
            _load_entry(name)
        assert caught.value.name == "binaryninja._binaryninjacore"
        assert bn.PluginCommand.registered == []
    finally:
        monkeypatch.undo()
        _unload(name)


def test_entry_point_does_not_filter_import_errors_raised_while_registering(monkeypatch):
    """register() runs outside the guarded import: an ImportError it raises is a defect, never "no BN"."""
    name = "bnplugin_" + uuid.uuid4().hex[:12]

    def broken_register_group(self, group, title):
        raise ModuleNotFoundError("No module named 'binaryninja'", name="binaryninja")

    monkeypatch.setattr(bn.Settings, "register_group", broken_register_group)
    try:
        with pytest.raises(ModuleNotFoundError):
            _load_entry(name)
    finally:
        _unload(name)


def test_entry_point_imported_outside_a_package_does_nothing():
    """A tool that imports the file as a plain module: the relative import cannot work and is not an error."""
    name = "flirt_entry_" + uuid.uuid4().hex[:12]
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "__init__.py"),
                                                  submodule_search_locations=None)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
        assert not module.__package__
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


def test_entry_point_swallows_import_error_without_binary_ninja(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # makes "import binaryninja" raise ImportError
    try:
        module = _load_entry(name)
        assert module.__name__ == name
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)
