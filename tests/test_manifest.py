from __future__ import annotations

import json
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}


@pytest.fixture(scope="module")
def manifest():
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _license_text():
    with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8", newline="") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, expected in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], expected), key
        assert not isinstance(manifest[key], bool), key
    assert manifest["pluginmetadataversion"] == 2


def test_no_unexpected_keys(manifest):
    assert set(manifest) == set(REQUIRED)


def test_name(manifest):
    name = manifest["name"]
    assert name == "FLIRT Loader"
    assert 0 < len(name) <= 64
    assert not any(word in name.lower() for word in FORBIDDEN_NAME_WORDS)


def test_type_api_and_platforms(manifest):
    assert manifest["type"] and set(manifest["type"]) <= ALLOWED_TYPES
    assert manifest["type"] == ["helper"]
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == {"Darwin", "Linux", "Windows"}
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())
    assert all(text == "Install via the Extension Manager (Plugins > Manage Extensions)."
               for text in manifest["installinstructions"].values())


def test_descriptions(manifest):
    assert manifest["description"] == "Apply IDA FLIRT signatures in Binary Ninja"
    assert 0 < len(manifest["description"]) <= 50


def test_longdescription_replaces_the_readme_in_the_extension_manager(manifest):
    """100+ characters of Markdown are shown instead of the README (whose relative links would break there)."""
    from flirt_loader import plugin

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000
    assert "## Features" in long and "## Usage" in long
    assert "Plugins > FLIRT Loader" in long and "Settings > FLIRT Loader" in long
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.split("\\")[-1] in long, name
    assert "](" not in long  # no links: nothing that could break outside the repository
    assert "Hex-Rays" in long and "not affiliated with or endorsed by" in long
    assert "version 11" in long  # the unsupported newer format is stated
    from test_structure import SUPERIORITY_CLAIM

    assert SUPERIORITY_CLAIM.search(long) is None, SUPERIORITY_CLAIM.search(long)


def test_version(manifest):
    from flirt_loader import __version__

    assert manifest["version"] == "1.0.5" == __version__
    assert VERSION_RE.match(manifest["version"])


def test_author_dependencies_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601


def test_license_matches_file(manifest):
    text = _license_text()
    assert manifest["license"] == {"name": "MIT", "text": text}
    assert text.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert 'THE SOFTWARE IS PROVIDED "AS IS"' in text
    assert text.endswith("SOFTWARE.\n") and "\r" not in text


def test_root_files_exist():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", "pyproject.toml", ".gitignore"):
        assert os.path.isfile(os.path.join(ROOT, name)), name


def test_gitignore_entries():
    with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as handle:
        entries = set(handle.read().split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= entries


def test_pytest_configuration():
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
        text = handle.read()
    assert text.startswith("# FLIRT Loader is a Binary Ninja plugin, not an installable Python distribution.\n")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text
    assert "branch = true" in text
    assert 'include = ["flirt_loader/core/*"]' in text
    assert "fail_under = 90" in text


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
        return handle.read()


def test_gitattributes_forces_lf():
    with open(os.path.join(ROOT, ".gitattributes"), "rb") as handle:
        assert handle.read() == b"* text=auto eol=lf\n"


def test_ci_runs_the_tests_on_every_platform_and_python():
    ci = _read(".github", "workflows", "ci.yml")
    for item in ("ubuntu-latest", "windows-latest", '"3.10"', '"3.11"', '"3.12"', '"3.13"',
                 "python -m coverage run -m pytest tests/ -v", "python -m coverage report"):
        assert item in ci, item
    assert "macos" not in ci


def test_release_workflow_uses_the_vector35_action():
    assert "Vector35/plugin_actions@v1" in _read(".github", "workflows", "release.yml")
