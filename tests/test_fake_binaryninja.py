"""The fake Binary Ninja module behaves like the parts of the real API the tests rely on."""

from __future__ import annotations

import json

import pytest

import binaryninja as bn


def test_view_reads_and_writes_its_bytearray():
    bv = bn.FakeBinaryView(b"\x00\x01\x02\x03", start=0x1000)
    assert bv.read(0x1001, 2) == b"\x01\x02"
    assert bv.read(0x1003, 10) == b"\x03"
    assert bv.read(0x0FFF, 1) == b"" and bv.read(0x1004, 1) == b"" and bv.read(0x1000, 0) == b""
    assert bv.write(0x1002, b"\xaa\xbb\xcc") == 3
    assert bv.read(0x1000, 8) == b"\x00\x01\xaa\xbb\xcc"
    assert bv.write(0x2000, b"x") == 0
    assert (bv.start, bv.end, bv.length) == (0x1000, 0x1005, 5)
    (segment,) = bv.segments
    assert (segment.start, segment.end, segment.readable, segment.executable) == (0x1000, 0x1004, True, True)
    section = bv.add_section(".text", 0x1000, 4)
    assert bv.sections == {".text": section} and section.end == 0x1004
    assert bv.file.filename == "sample.bin" and bv.arch.name == "x86"


def test_comments_and_metadata():
    bv = bn.BinaryView(b"\x00")
    bv.set_comment_at(0, "c")
    assert bv.get_comment_at(0) == "c"
    bv.set_comment_at(0, "")
    assert bv.get_comment_at(0) == ""
    bv.store_metadata("k", {"a": [1, 2]})
    stored = bv.query_metadata("k")
    stored["a"].append(3)  # a copy, like the real API
    assert bv.query_metadata("k") == {"a": [1, 2]}
    with pytest.raises(KeyError):
        bv.query_metadata("missing")
    with pytest.raises(TypeError):
        bv.store_metadata("bad", object())
    bv.remove_metadata("k")
    bv.remove_metadata("k")
    assert bv.metadata == {}


def test_symbols_and_function_names():
    bv = bn.BinaryView(b"\x00" * 16)
    func = bv.add_function(4)
    assert func.name == "sub_4" and func.symbol.auto
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 4, "exported"))
    assert func.name == "exported" and func.symbol.auto
    func.name = "renamed"
    assert func.name == "renamed" and not func.symbol.auto
    bv.undefine_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 4, "other"))  # different name: kept
    assert func.name == "renamed"
    bv.undefine_user_symbol(bv.get_symbol_at(4))
    assert func.name == "exported"
    assert [symbol.name for symbol in bv.get_symbols()] == ["exported"]
    symbol = bn.Symbol("DataSymbol", 8, "short", "full", "raw")
    assert (symbol.type, symbol.short_name, symbol.full_name, symbol.raw_name, symbol.name) == (
        bn.SymbolType.DataSymbol, "short", "full", "raw", "raw"
    )
    assert symbol.binding == bn.SymbolBinding.NoBinding and "DataSymbol" in repr(symbol)
    assert "sub_" not in repr(func) and repr(bv.arch) == "<arch: x86>"


def test_functions_and_references():
    bv = bn.BinaryView(b"\x00" * 16)
    func = bv.add_function(0, instructions=[(0, 2), (2, 3)])
    assert func.get_instruction_containing_address(3) == 2 and func.get_instruction_containing_address(9) is None
    assert func.view is bv and func.arch is bv.arch and func.start == 0
    func.set_comment_at(1, "x")
    assert func.get_comment_at(1) == "x"
    func.set_comment_at(1, "")
    assert func.comments == {}
    bv.add_code_ref(2, 0x100)
    bv.add_data_ref(3, 0x200)
    assert bv.get_code_refs_from(2) == [0x100] and bv.get_code_refs_from(0, length=4) == [0x100]
    assert list(bv.get_data_refs_from(3)) == [0x200] and list(bv.get_data_refs_from(0, length=4)) == [0x200]
    assert bv.get_function_at(0) is func and bv.get_function_at(1) is None


def test_undoable_transaction_rolls_back_on_errors():
    bv = bn.BinaryView(b"\x00" * 16)
    func = bv.add_function(0)
    with bv.undoable_transaction():
        func.name = "kept"
    with pytest.raises(RuntimeError):
        with bv.undoable_transaction():
            func.name = "dropped"
            func.comment = "dropped"
            bv.store_metadata("k", 1)
            raise RuntimeError("abort")
    assert func.name == "kept" and func.comment == "" and bv.metadata == {}
    assert (bv.transactions, bv.rollbacks) == (2, 1)


def test_settings_validate_like_the_core():
    settings = bn.Settings()
    assert settings.instance_id == "default"
    settings.register_group("grp", "Group")
    assert settings.register_setting("grp.flag", json.dumps({"title": "t", "type": "boolean", "default": True, "description": "d"}))
    assert settings.register_setting("grp.num", json.dumps(
        {"title": "t", "type": "number", "default": 5, "description": "d", "minValue": 0, "maxValue": 9}
    ))
    assert settings.register_setting("grp.text", json.dumps({"title": "t", "type": "string", "default": "x", "description": "d"}))
    assert settings.register_setting("grp.list", json.dumps({"title": "t", "type": "array", "default": [], "description": "d"}))
    rejected = [
        ("nogroup", {"title": "t", "type": "boolean", "description": "d"}),
        ("grp.untitled", {"type": "boolean", "description": "d"}),
        ("grp.badtype", {"title": "t", "type": "float", "description": "d"}),
        ("grp.unknown", {"title": "t", "type": "boolean", "description": "d", "colour": 1}),
        ("grp.wrongdefault", {"title": "t", "type": "number", "default": True, "description": "d"}),
        ("grp.low", {"title": "t", "type": "number", "default": -1, "minValue": 0, "description": "d"}),
        ("grp.high", {"title": "t", "type": "number", "default": 10, "maxValue": 9, "description": "d"}),
        ("grp.scope", {"title": "t", "type": "boolean", "description": "d", "ignore": ["Nope"]}),
        ("grp.notobject", []),
    ]
    for key, properties in rejected:
        assert not settings.register_setting(key, json.dumps(properties)), key
    assert not settings.register_setting("grp.json", "{not json")
    assert len(bn.Settings.rejected) == len(rejected) + 1
    # a second registration of an existing key is refused (like Binary Ninja 6.0), the first one stays
    assert not settings.register_setting("grp.flag", json.dumps({"title": "t", "type": "boolean", "default": False,
                                                                 "description": "d"}))
    assert settings.contains("grp.flag") and bn.Settings.schema["grp.flag"]["default"] is True
    assert len(bn.Settings.rejected) == len(rejected) + 1
    assert settings.get_bool("grp.flag") is True and settings.get_integer("grp.num") == 5
    assert settings.get_string("grp.text") == "x" and settings.get_string_list("grp.list") == []
    assert settings.get_double("grp.num") == 5.0 and settings.get_json("grp.text") == '"x"'
    assert settings.set_bool("grp.flag", False) and settings.get_bool("grp.flag") is False
    assert settings.set_integer("grp.num", 7) and settings.get_integer("grp.num") == 7
    assert settings.set_double("grp.num", 2.5) and settings.get_double("grp.num") == 2.5
    assert settings.set_string("grp.text", "y") and settings.get_string("grp.text") == "y"
    assert settings.set_string_list("grp.list", ["a"]) and settings.get_string_list("grp.list") == ["a"]
    assert not settings.set_bool("grp.missing", True) and not settings.contains("grp.missing")
    assert settings.get_string("grp.missing") == "" and settings.get_string_list("grp.missing") == []


def test_settings_aliases_carry_values_saved_under_deprecated_keys():
    """Modelled on Binary Ninja 6.0 (checked with private, file-backed Settings instances of the real core)."""
    settings = bn.Settings()
    settings.register_group("new", "New")
    bn.Settings.values["old.limit"] = 7  # saved in the settings file before the setting was renamed
    schema = {"title": "t", "type": "number", "default": 5, "description": "d", "aliases": ["old.limit"]}
    assert settings.register_setting("new.limit", json.dumps(schema))
    assert bn.Settings.values == {"new.limit": 7}  # registering moves the value to the new key
    assert settings.get_integer("new.limit") == 7 and not settings.contains("old.limit")
    assert settings.set_integer("new.limit", 9) and settings.get_integer("new.limit") == 9
    bn.Settings.values["old.limit"] = 11  # an old settings file loaded again: its value wins, as in the core
    assert settings.get_integer("new.limit") == 11
    for aliases in ("old.x", ["nodot"], [3], ["new.limit"], ["new.self"]):
        key = "new.self" if aliases == ["new.self"] else "new.other"
        bad = dict(schema, aliases=aliases)
        assert not settings.register_setting(key, json.dumps(bad)), aliases


def test_commands_tasks_and_interaction():
    def action(bv):
        return None

    bn.PluginCommand.register("A", "a", action)
    bn.PluginCommand.register_for_address("B", "b", action)
    bn.PluginCommand.register_for_function("C", "c", action, lambda bv, f: True)
    assert [c.kind for c in bn.PluginCommand.registered] == ["view", "address", "function"]
    with pytest.raises(TypeError):
        bn.PluginCommand.register("D", "d", "not callable")  # type: ignore[arg-type]

    task = bn.BackgroundTaskThread("start", can_cancel=True)
    task.start()
    task.join()
    assert task.finished and task.can_cancel and not task.cancelled and bn.BackgroundTaskThread.started == [task]
    task.progress = "p"
    task.cancel()
    assert task.progress == "p" and task.cancelled

    bn.queue_response("open_filename", "a.sig")
    assert bn.get_open_filename_input("prompt", "*.sig") == "a.sig"
    assert bn.get_open_filename_input("prompt") is None
    assert bn.get_save_filename_input("p") is None and bn.get_directory_name_input("p") is None
    assert bn.get_text_line_input("p", "t") is None and bn.get_choice_input("p", "t", ["x"]) is None
    assert bn.show_message_box("t", "m") == bn.MessageBoxButtonResult.OKButton
    bn.show_markdown_report("t", "c")
    assert bn.REPORTS == [("t", "c", "")] and bn.MESSAGES[0][:2] == ("t", "m")
    assert bn.core_ui_enabled() is False and bn.user_directory() is None
    bv = bn.BinaryView(b"")
    bv.show_plain_text_report("t", "c")
    assert bv.reports == [("t", "c", "c")] and bv.segments == [] and bv.arch.name == "x86"
