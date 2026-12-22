"""Static checks of the repository layout and the engineering rules (AST based)."""

from __future__ import annotations

import ast
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = "flirt_loader"
PACKAGE = os.path.join(ROOT, PACKAGE_DIR)
CORE = os.path.join(PACKAGE, "core")
TESTS = os.path.join(ROOT, "tests")
BN_MODULES = {"bn_adapter.py", "plugin.py"}
FORBIDDEN_MODULES = {
    "subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc",
    "requests", "ctypes", "pickle", "marshal", "shelve", "multiprocessing", "webbrowser", "asyncio",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_OS_NAMES = {"system", "popen", "startfile", "fork", "forkpty", "posix_spawn", "posix_spawnp", "remove", "unlink"}
# file access the pure core must not do (it gets bytes and returns data)
CORE_FILE_CALLS = {"open", "fdopen", "fstat", "stat", "lstat", "listdir", "scandir", "walk"}
CORE_PATH_METHODS = {"read_bytes", "read_text", "write_bytes", "write_text"}


def _forbidden_os(name):
    """os.system/popen/spawn*/exec*/startfile/fork/remove/unlink and relatives."""
    return name in FORBIDDEN_OS_NAMES or name.startswith(("spawn", "exec"))


def _python_files(base):
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = sorted(name for name in subdirectories if name != "__pycache__")
        for name in sorted(files):
            if name.endswith(".py"):
                yield os.path.join(directory, name)


def _parse(path):
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, alias.name, 0
        elif isinstance(node, ast.ImportFrom):
            yield node, node.module or "", node.level


PACKAGE_FILES = list(_python_files(PACKAGE))
CORE_FILES = list(_python_files(CORE))
TEST_FILES = list(_python_files(TESTS))


def test_layout():
    for relative in (
        "__init__.py", "plugin.json", "LICENSE", "README.md", "pyproject.toml", ".gitignore",
        f"{PACKAGE_DIR}/__init__.py", f"{PACKAGE_DIR}/core/__init__.py", f"{PACKAGE_DIR}/bn_adapter.py",
        f"{PACKAGE_DIR}/plugin.py", "tests/conftest.py", "tests/fake_binaryninja/binaryninja/__init__.py",
        "tests/test_adapter.py", "tests/test_manifest.py", "tests/test_registration.py",
    ):
        assert os.path.isfile(os.path.join(ROOT, relative)), relative
    for module in ("pat_parser", "sig_parser", "crc16", "matcher"):
        assert os.path.isfile(os.path.join(CORE, f"{module}.py")), module
        assert os.path.isfile(os.path.join(TESTS, f"test_core_{module}.py")), module


def test_entry_point_contract():
    with open(os.path.join(ROOT, "__init__.py"), encoding="utf-8") as handle:
        text = handle.read()
    assert text.startswith(
        "try:\n"
        f"    from .{PACKAGE_DIR}.plugin import register as _r\n"
        "except ImportError as _exc:\n"
    )
    # only Binary Ninja itself being absent (or an import outside any package) is tolerated: a symbol missing
    # from an older Binary Ninja raises ImportError with name == "binaryninja" too, and must surface
    assert text.endswith(
        '    if __package__ and not (isinstance(_exc, ModuleNotFoundError) and _exc.name == "binaryninja"):\n'
        "        raise\n"
        "else:\n"
        "    _r()\n"
    )
    # register() runs outside the try block: an ImportError raised while registering is never filtered
    tree = ast.parse(text)
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    assert [type(node) for node in handler.body] == [ast.ImportFrom]


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_imports_only_the_standard_library(path):
    for _, module, level in _imports(_parse(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", path
        assert top == "__future__" or top in sys.stdlib_module_names, (path, module)


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_only_glue_modules_import_binaryninja(path):
    uses_bn = any(module.split(".")[0] == "binaryninja" and not level for _, module, level in _imports(_parse(path)))
    if uses_bn:
        assert os.path.basename(path) in BN_MODULES and os.path.dirname(path) == PACKAGE


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_package_imports_are_relative(path):
    for node, module, level in _imports(_parse(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != PACKAGE_DIR, f"{path}:{node.lineno} imports the package by name"
        assert top in sys.stdlib_module_names or top in ("__future__", "binaryninja"), (path, module)


@pytest.mark.parametrize("path", PACKAGE_FILES + [os.path.join(ROOT, "__init__.py")], ids=os.path.basename)
def test_no_dynamic_code_execution_network_or_processes(path):
    tree = _parse(path)
    for node, module, level in _imports(tree):
        if not level:
            assert module.split(".")[0] not in FORBIDDEN_MODULES, (path, module)
        if isinstance(node, ast.ImportFrom) and not level and module == "os":
            assert not any(_forbidden_os(alias.name) for alias in node.names), (path, node.lineno)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_CALLS, (path, node.lineno)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "os":
                    assert not _forbidden_os(node.func.attr), (path, node.lineno)
                if node.func.value.id == "importlib":
                    assert node.func.attr != "import_module", (path, node.lineno)


def test_forbidden_os_names():
    for name in ("system", "popen", "spawnl", "spawnve", "posix_spawn", "execv", "execlpe", "startfile", "fork",
                 "forkpty", "remove", "unlink"):
        assert _forbidden_os(name), name
    for name in ("path", "fstat", "listdir", "getcwd", "environ", "stat"):
        assert not _forbidden_os(name), name


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_does_no_file_io(path):
    """The core gets bytes and returns data: no open(), io.open, os.fstat/listdir/... or pathlib reads/writes."""
    for node in ast.walk(_parse(path)):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            assert func.id != "open", (path, node.lineno)
        elif isinstance(func, ast.Attribute):
            assert func.attr not in CORE_PATH_METHODS, (path, node.lineno)
            if isinstance(func.value, ast.Name) and func.value.id in ("os", "io"):
                assert func.attr not in CORE_FILE_CALLS, (path, node.lineno)


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_has_no_mutable_module_state(path):
    """Module-level assignments in core are constants: no lists, dicts, sets or ``global`` statements."""
    tree = _parse(path)
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if all(isinstance(target, ast.Name) and target.id == "__all__" for target in targets):
                continue
            value = node.value
            assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
                path, node.lineno
            )
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), (path, node.lineno)


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_future_annotations(path):
    if os.path.basename(path) == "__init__.py":
        return
    tree = _parse(path)
    body = [node for node in tree.body if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant))]
    assert body and isinstance(body[0], ast.ImportFrom) and body[0].module == "__future__", path
    assert any(alias.name == "annotations" for alias in body[0].names), path


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=os.path.basename)
def test_python_310_compatible_constructs(path):
    tree = _parse(path)
    for _, module, _level in _imports(tree):
        assert module != "tomllib", path
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in ("typing", "typing_extensions"):
            assert not {alias.name for alias in node.names} & {"Self", "override", "TypeAlias", "LiteralString"}, path
        if isinstance(node, ast.Name):
            assert node.id not in ("ExceptionGroup", "BaseExceptionGroup"), path
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in {("datetime", "UTC"), ("itertools", "batched")}, path
        for newer in ("TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"):
            node_type = getattr(ast, newer, None)
            assert node_type is None or not isinstance(node, node_type), (path, newer)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), path


def test_text_files_are_utf8_without_bom_or_crlf():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".pat")) or name in ("LICENSE", ".gitignore"):
                with open(os.path.join(directory, name), "rb") as handle:
                    raw = handle.read()
                assert not raw.startswith(b"\xef\xbb\xbf"), name
                assert b"\r\n" not in raw, name
                raw.decode("utf-8")


def _readme():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        return handle.read()


def _section(readme, heading):
    """The text of the ``## heading`` section (up to the next ``## ``)."""
    marker = f"\n## {heading}\n"
    assert marker in readme, heading
    return readme.split(marker, 1)[1].split("\n## ", 1)[0]


def test_readme_documents_commands_and_settings():
    from flirt_loader import plugin

    readme = _readme()
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.split("\\")[-1] in readme, name
    settings = _section(readme, "Settings")
    for key, properties in plugin.SETTINGS:
        assert f"`{key}`" in readme, key
        assert f"| {properties['title']} |" in settings, key
    assert "`BN_INSTALL_DIR`" in _section(readme, "Development")
    assert "`FLIRT_LOADER_PERF`" in _section(readme, "Development")


def test_readme_explains_the_installation():
    readme = _readme()
    install = _flat(_section(readme, "Installation"))
    assert "Plugins > Manage Extensions" in install
    assert "user plugins folder" in install
    assert readme.index("\n## Installation\n") < readme.index("\n## Commands\n")


#: Wording that would claim priority or superiority over the credited tools.
SUPERIORITY_CLAIM = re.compile(
    r"\b(the )?(first|only) (tool|plugin|extension|implementation|one)\b|\bfirst[- ]ever\b|"
    r"\b(best|better|faster|superior|unlike)\b",
    re.IGNORECASE,
)


def _flat(text):
    """``text`` with every run of white space (line breaks included) collapsed to one space."""
    return " ".join(text.split())


def test_readme_credits_prior_art():
    prior_art = _flat(_section(_readme(), "Prior art"))
    for credited in ("NAMPA", "radare2", "rizin", "idb2pat", "Hex-Rays", "IDA SDK", "sigkit", "WARP",
                     "No code from these projects is used", "this implementation follows the public documentation"):
        assert credited in prior_art, credited
    # every credited project is named with its license
    for license_name in ("LGPL-3.0", "Apache-2.0", "MIT", "proprietary"):
        assert license_name in prior_art, license_name
    assert "not affiliated with or endorsed by" in prior_art
    assert "thank" in prior_art.lower()
    assert SUPERIORITY_CLAIM.search(prior_art) is None, SUPERIORITY_CLAIM.search(prior_art)


def test_readme_states_the_unsupported_sig_version():
    limitations = _flat(_section(_readme(), "Limitations"))
    assert "version 11" in limitations and "not supported" in limitations


def test_readme_license_section_carries_the_third_party_notices():
    readme = _readme()
    license_section = _flat(_section(readme, "License"))
    assert "Copyright (c) 2025 Hex-Rays SA" in license_section and "flirt_loader/core/arch.py" in license_section
    assert "Vector 35" in license_section and "tests/fixtures/PROVENANCE.md" in license_section
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in readme  # formal metadata only (LICENSE, plugin.json), no byline


def test_third_party_notices_and_fixture_provenance_exist():
    with open(os.path.join(CORE, "arch.py"), encoding="utf-8") as handle:
        arch = handle.read()
    assert "Copyright (c) 2025  Hex-Rays SA" in arch and "Permission is hereby granted" in arch
    with open(os.path.join(TESTS, "fixtures", "PROVENANCE.md"), encoding="utf-8") as handle:
        provenance = handle.read()
    for name in os.listdir(os.path.join(TESTS, "fixtures")):
        if name != "PROVENANCE.md":
            assert f"## {name}" in provenance, name
            assert os.path.getsize(os.path.join(TESTS, "fixtures", name)) <= 64 * 1024, name
            assert f"Size: {os.path.getsize(os.path.join(TESTS, 'fixtures', name))} bytes" in provenance, name


def test_code_shares_no_identifiers_with_the_credited_lgpl_implementations():
    """The radare2/NAMPA function and flag names are not used: this code is an independent implementation."""
    for path in PACKAGE_FILES + TEST_FILES:
        if os.path.abspath(path) == os.path.abspath(__file__):
            continue  # the names listed below
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        for name in ("max_2_bytes", "multiple_bytes", "ParseFlag", "FunctionFlag", "old_n_functions",
                     "ctypes_crc16", "IDASIG", "MORE_PUBLIC_NAMES", "READ_REFERENCED_FUNCTIONS",
                     "MORE_MODULES_WITH_SAME_CRC", "UNRESOLVED_COLLISION"):
            assert name not in text, (path, name)


def test_readme_has_no_ai_wording_or_personal_paths():
    readme = _readme()
    for word in ("Cl" + "aude", "Anthro" + "pic", "Chat" + "GPT", "generated by"):
        assert word.lower() not in readme.lower(), word
    assert re.search(r"[A-Za-z]:[\\/]Users|[A-Za-z]:[\\/]Tools|/home/", readme) is None


def test_no_shipped_file_contains_a_personal_path():
    pattern = re.compile(r"[A-Za-z]:[\\/](Users|Tools)[\\/]|/home/[a-z]|/Users/[A-Za-z]")
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".pat", ".yml")) or name in ("LICENSE", ".gitignore"):
                if os.path.abspath(os.path.join(directory, name)) == os.path.abspath(__file__):
                    continue  # this test's own patterns
                with open(os.path.join(directory, name), encoding="utf-8") as handle:
                    assert pattern.search(handle.read()) is None, name
