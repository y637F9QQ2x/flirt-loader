from __future__ import annotations

import pytest

import binaryninja as bn
from _bn_fixtures import (
    COPY_AT,
    COUNTER_AT,
    HELPER_AT,
    IMPORT_AT,
    NAMED_AT,
    NOISE_AT,
    STRLEN_AT,
    WRAPPER_AT,
    build_view,
)
from _flirt_helpers import known_pat_text
from flirt_loader import bn_adapter as adapter
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.matcher import RefTarget
from flirt_loader.core.planner import CollisionNote, Plan, PlannedRename, plan_renames
from flirt_loader.core.report import COMMENT_PREFIX


@pytest.fixture
def signatures():
    return load_signatures(known_pat_text().encode(), source="known.pat")


def test_log_levels():
    adapter.log("debug", "d")
    adapter.log("info", "i")
    adapter.log("warn", "w")
    adapter.log("error", "e")
    adapter.log("bogus", "b")
    assert bn.LOG == [("debug", "d", "FLIRT Loader"), ("info", "i", "FLIRT Loader"), ("warn", "w", "FLIRT Loader"),
                      ("error", "e", "FLIRT Loader"), ("info", "b", "FLIRT Loader")]


def test_view_arch_name():
    assert adapter.view_arch_name(build_view()) == "x86"
    assert adapter.view_arch_name(bn.BinaryView(b"", arch=None)) is None

    class Broken:
        @property
        def arch(self):
            raise RuntimeError("no arch")

    assert adapter.view_arch_name(Broken()) is None


def test_eligibility_and_states():
    bv = build_view()
    states = adapter.collect_states(bv)
    assert sorted(states) == [STRLEN_AT, WRAPPER_AT, COPY_AT, NOISE_AT, NAMED_AT, HELPER_AT]
    assert IMPORT_AT not in states
    assert states[STRLEN_AT].name == "sub_401000" and states[STRLEN_AT].is_default
    assert states[NAMED_AT].name == "main" and not states[NAMED_AT].is_default

    class Broken:
        @property
        def symbol(self):
            raise RuntimeError("gone")

    assert adapter.is_eligible(Broken()) is False

    class BadName:
        start = 0x10
        symbol = None

        @property
        def name(self):
            raise RuntimeError("no name")

    view = bn.BinaryView(b"\x00")
    view._functions[0x10] = BadName()  # a function whose name cannot be read is skipped
    assert adapter.collect_states(view) == {}
    assert any("cannot be read" in line for _, line, _ in bn.LOG)


def test_read_function_bytes():
    bv = build_view()
    assert adapter.read_function_bytes(bv, STRLEN_AT, 4) == b"\x55\x8b\xec\x8b"
    assert adapter.read_function_bytes(bv, STRLEN_AT, 0) == b""
    assert adapter.read_function_bytes(bv, 0x10, 16) == b""  # unmapped
    adapter.read_function_bytes(bv, STRLEN_AT, 10 ** 9)
    assert bv.reads[-1] == (STRLEN_AT, adapter.MAX_FUNCTION_READ)


NOTHING = RefTarget((), False)


def test_reference_resolver():
    bv = build_view()
    resolve = adapter.make_ref_resolver(bv, bv.get_function_at(WRAPPER_AT))
    assert resolve(7) == RefTarget(("_helper",), True)  # a function name is authoritative
    assert resolve(7) is resolve(7)  # cached
    assert resolve(0) == NOTHING  # an instruction without references
    copy_resolve = adapter.make_ref_resolver(bv, bv.get_function_at(COPY_AT))
    assert copy_resolve(42) == RefTarget(("_total_copied",), False)  # an auto-defined data name is not
    assert copy_resolve(500) == NOTHING  # outside every instruction: the raw address is queried


@pytest.mark.parametrize(
    "symbol_type, auto, authoritative",
    [
        (bn.SymbolType.DataSymbol, True, False),
        (bn.SymbolType.LocalLabelSymbol, True, False),
        (bn.SymbolType.DataSymbol, False, True),
        (bn.SymbolType.ImportAddressSymbol, True, True),
        (bn.SymbolType.ImportedFunctionSymbol, True, True),
        (bn.SymbolType.FunctionSymbol, True, True),
    ],
)
def test_reference_name_authority(symbol_type, auto, authoritative):
    bv = build_view(counter_name="")
    symbol = bn.Symbol(symbol_type, COUNTER_AT, "_counter")
    (bv.define_auto_symbol if auto else bv.define_user_symbol)(symbol)
    resolve = adapter.make_ref_resolver(bv, bv.get_function_at(COPY_AT))
    assert resolve(42) == RefTarget(("_counter",), authoritative)


def test_reference_resolver_ignores_default_names_and_uses_function_names():
    bv = build_view(helper_name="")
    resolve = adapter.make_ref_resolver(bv, bv.get_function_at(WRAPPER_AT))
    assert resolve(7) == NOTHING  # sub_401300 says nothing

    class NamedFunction:
        name = "_helper_by_function"

    bv._functions[HELPER_AT] = NamedFunction()  # no symbol, but a named function object
    resolve = adapter.make_ref_resolver(bv, bv.get_function_at(WRAPPER_AT))
    assert resolve(7) == RefTarget(("_helper_by_function",), True)


def test_reference_resolver_survives_api_errors():
    bv = build_view()

    def broken(*args, **kwargs):
        raise RuntimeError("analysis not ready")

    bv.get_code_refs_from = broken
    resolve = adapter.make_ref_resolver(bv, bv.get_function_at(WRAPPER_AT))
    assert resolve(7) == NOTHING


def test_reference_resolver_caps_targets():
    bv = build_view()
    for index in range(40):
        bv.add_code_ref(WRAPPER_AT + 6, 0x500000 + index)
        bv.add_code_ref(WRAPPER_AT + 6, 0x500000 + index)  # duplicates are skipped
    resolve = adapter.make_ref_resolver(bv, bv.get_function_at(WRAPPER_AT))
    assert resolve(7) == RefTarget(("_helper",), True)


def test_generated_data_names_do_not_reject_modules(signatures):
    bv = build_view(counter_name="")
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.DataSymbol, COUNTER_AT, "str_made_up_by_analysis"))
    scan = adapter.scan_functions(bv, signatures, bv.functions)
    (copy,) = scan.matches[COPY_AT]
    assert copy.unresolved_refs == 1 and copy.verified_refs == 0
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, COUNTER_AT, "user_counter"))
    assert COPY_AT not in adapter.scan_functions(bv, signatures, bv.functions).matches


def test_functions_are_read_again_only_when_a_module_needs_more_bytes(monkeypatch, signatures):
    monkeypatch.setattr(adapter, "INITIAL_READ", 50)  # the _copy_bytes module needs 59 bytes
    bv = build_view()
    scan = adapter.scan_functions(bv, signatures, bv.functions)
    assert scan.matches[COPY_AT][0].name == "_copy_bytes"
    reads = [(address, length) for address, length in bv.reads]
    assert reads.count((COPY_AT, 59)) == 1
    assert (STRLEN_AT, 59) not in reads and (STRLEN_AT, 50) in reads
    assert all(length in (50, 59) for _, length in reads)


def test_scan_functions(signatures):
    bv = build_view()
    progress = []
    scan = adapter.scan_functions(bv, signatures, bv.functions, progress=lambda done, total: progress.append((done, total)))
    assert sorted(scan.matches) == [STRLEN_AT, WRAPPER_AT, COPY_AT, NAMED_AT]
    assert scan.matches[WRAPPER_AT][0].verified_refs == 1
    assert scan.matches[COPY_AT][0].verified_refs == 1
    assert scan.scanned == 6 and not scan.cancelled and scan.failed == 0
    assert progress[0] == (0, 7) and progress[-1] == (7, 7)
    assert all(length == signatures.needed_length for _, length in bv.reads)


def test_scan_without_reference_verification(signatures):
    bv = build_view(helper_name="_printf")  # a contradicting reference
    assert WRAPPER_AT not in adapter.scan_functions(bv, signatures, bv.functions).matches
    scan = adapter.scan_functions(bv, signatures, bv.functions, verify_references=False)
    assert scan.matches[WRAPPER_AT][0].unresolved_refs == 1


def test_scan_cancellation_and_failures(signatures):
    bv = build_view()
    scan = adapter.scan_functions(bv, signatures, bv.functions, should_cancel=lambda: True)
    assert scan.cancelled and scan.scanned == 0
    calls = []

    def cancel_after_two():
        calls.append(1)
        return len(calls) > 2

    scan = adapter.scan_functions(bv, signatures, bv.functions, should_cancel=cancel_after_two)
    assert scan.cancelled and scan.scanned == 2

    def broken_read(addr, length):
        raise RuntimeError("read failed")

    bv.read = broken_read
    scan = adapter.scan_functions(bv, signatures, bv.functions)
    assert scan.failed == 6 and scan.matches == {}
    assert any("could not match" in line for _, line, _ in bn.LOG)


def _plan(bv, signatures, **options):
    scan = adapter.scan_functions(bv, signatures, bv.functions)
    states = adapter.collect_states(bv)
    return plan_renames(states, scan.matches, min_confidence=options.pop("min_confidence", 0.3), **options)


def test_apply_plan(signatures):
    bv = build_view()
    plan = _plan(bv, signatures)
    assert {r.address: r.new_name for r in plan.renames} == {
        STRLEN_AT: "_my_strlen", WRAPPER_AT: "_wrapper", COPY_AT: "_copy_bytes"
    }
    outcome = adapter.apply_plan(bv, plan, source="known.pat")
    assert outcome.failures == [] and len(outcome.applied) == 3 and outcome.commented == 3
    assert bv.transactions == 1
    for address, name in ((STRLEN_AT, "_my_strlen"), (WRAPPER_AT, "_wrapper"), (COPY_AT, "_copy_bytes")):
        func = bv.get_function_at(address)
        assert func.name == name
        assert func.symbol.type == bn.SymbolType.LibraryFunctionSymbol and not func.symbol.auto
        assert func.comment.startswith(f"{COMMENT_PREFIX} {name} (signature match, ")
    assert bv.get_function_at(NAMED_AT).name == "main"
    records = adapter.load_records(bv)
    assert [r["address"] for r in records["renames"]] == [STRLEN_AT, WRAPPER_AT, COPY_AT]
    assert records["renames"][0] == {
        "address": STRLEN_AT, "name": "_my_strlen", "previous": "sub_401000", "previous_user": False,
        "previous_type": 0, "source": "known.pat",
    }
    assert records["comments"] == [STRLEN_AT, WRAPPER_AT, COPY_AT]


def test_apply_without_comments_and_replacing_names(signatures):
    bv = build_view()
    bv.get_function_at(STRLEN_AT).comment = "user note"
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, COPY_AT, "exported_copy"))
    plan = _plan(bv, signatures, rename_named=True)
    adapter.apply_plan(bv, plan, source="known.pat", add_comments=False)
    assert bv.get_function_at(STRLEN_AT).comment == "user note"
    # a FLIRT name is always marked as library code, also where it replaces an existing symbol
    assert bv.get_function_at(COPY_AT).symbol.type == bn.SymbolType.LibraryFunctionSymbol
    assert bv.get_function_at(NAMED_AT).name == "_my_strlen"
    record = [r for r in adapter.load_records(bv)["renames"] if r["address"] == NAMED_AT][0]
    assert record["previous"] == "main" and record["previous_user"] is True
    assert adapter.load_records(bv)["comments"] == []


def test_apply_records_failures_and_continues(signatures):
    bv = build_view()
    bv.fail_symbol_at = WRAPPER_AT
    bv.get_function_at(COPY_AT).fail_comment_writes = True
    plan = _plan(bv, signatures)
    plan.collisions.append(CollisionNote(NOISE_AT, "sub_401100", ("_a", "_b"), 1.0, "collision"))
    plan.collisions.append(CollisionNote(0x999999, "", ("_a", "_b"), 1.0, "collision"))
    bv.get_function_at(NOISE_AT).fail_comment_writes = True
    outcome = adapter.apply_plan(bv, plan, source="known.pat")
    assert [r.new_name for r in outcome.applied] == ["_my_strlen", "_copy_bytes"]
    assert len(outcome.failures) == 3
    assert "_wrapper" in outcome.failures[0]
    assert bv.get_function_at(STRLEN_AT).name == "_my_strlen"


def test_collision_comments(signatures):
    bv = build_view()
    plan = Plan(collisions=[CollisionNote(NOISE_AT, "sub_401100", ("_a", "_b"), 1.0, "collision")])
    outcome = adapter.apply_plan(bv, plan, source="s.sig")
    assert outcome.commented == 1
    assert bv.get_function_at(NOISE_AT).comment == f"{COMMENT_PREFIX} collision: _a, _b (s.sig)"
    assert adapter.load_records(bv)["comments"] == [NOISE_AT]


def test_metadata_failure_rolls_back(signatures):
    bv = build_view()
    plan = _plan(bv, signatures)

    def refuse(*args, **kwargs):
        raise RuntimeError("database read-only")

    bv.store_metadata = refuse
    with pytest.raises(RuntimeError):
        adapter.apply_plan(bv, plan, source="known.pat")
    assert bv.rollbacks == 1
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000"
    assert bv.get_function_at(STRLEN_AT).comment == ""


def test_remove_applied(signatures):
    bv = build_view()
    bv.get_function_at(STRLEN_AT).comment = "keep me"
    adapter.apply_plan(bv, _plan(bv, signatures, rename_named=True), source="known.pat")
    assert bv.get_function_at(NAMED_AT).name == "_my_strlen"
    bv.get_function_at(COPY_AT).name = "renamed_by_user"  # a later manual rename is kept
    restored, cleaned = adapter.remove_applied(bv)
    assert restored == 3 and cleaned == 4
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000"
    assert bv.get_function_at(STRLEN_AT).comment == "keep me"
    assert bv.get_function_at(WRAPPER_AT).name == "sub_401020"
    assert bv.get_function_at(NAMED_AT).name == "main"
    assert bv.get_function_at(NAMED_AT).symbol.type == bn.SymbolType.FunctionSymbol
    assert bv.get_function_at(COPY_AT).name == "renamed_by_user"
    assert adapter.METADATA_KEY not in bv.metadata
    assert adapter.remove_applied(bv) == (0, 0)


def test_remove_applied_handles_odd_records():
    bv = build_view()
    bv.store_metadata(adapter.METADATA_KEY, {
        "renames": [
            {"address": STRLEN_AT, "name": "sub_401000"},  # auto/default symbol: nothing of ours to remove
            {"address": NAMED_AT, "name": "main", "previous": "orig", "previous_user": True, "previous_type": 99},
            "junk",
            {"address": "x", "name": "y"},
        ],
        "comments": [0x777777, "junk", STRLEN_AT],
    })
    restored, cleaned = adapter.remove_applied(bv)
    assert (restored, cleaned) == (1, 0)
    assert bv.get_function_at(NAMED_AT).name == "orig"  # unknown symbol type falls back to FunctionSymbol
    assert bv.get_function_at(NAMED_AT).symbol.type == bn.SymbolType.FunctionSymbol

    def refuse(key):
        raise RuntimeError("cannot remove")

    bv.remove_metadata = refuse
    assert adapter.remove_applied(bv) == (0, 0)
    assert any("could not remove the undo records" in line for level, line, _ in bn.LOG if level == "debug")


@pytest.mark.parametrize("previous_type", [None, [1], {"x": 1}, "x", float("inf"), float("-inf"), float("nan")])
def test_remove_applied_tolerates_a_malformed_previous_type(previous_type):
    bv = build_view()
    bv.store_metadata(adapter.METADATA_KEY, {"renames": [
        {"address": NAMED_AT, "name": "main", "previous": "orig", "previous_user": True,
         "previous_type": previous_type},
    ]})
    assert adapter.remove_applied(bv) == (1, 0)
    assert bv.get_function_at(NAMED_AT).name == "orig"
    assert bv.get_function_at(NAMED_AT).symbol.type == bn.SymbolType.FunctionSymbol
    assert bv.rollbacks == 0


MALFORMED_RECORD_LISTS = [{"renames": None}, {"renames": 5}, {"comments": 7}, {"renames": [], "comments": None}]


@pytest.mark.parametrize("stored", [None, [], "text", {"renames": "x"}] + MALFORMED_RECORD_LISTS)
def test_load_records_tolerates_bad_metadata(stored):
    bv = build_view()
    if stored is not None:
        bv.metadata[adapter.METADATA_KEY] = stored
    records = adapter.load_records(bv)
    assert records["renames"] == [] and records["comments"] == []


@pytest.mark.parametrize("stored", MALFORMED_RECORD_LISTS)
def test_apply_and_remove_survive_malformed_record_lists(stored, signatures):
    bv = build_view()
    bv.metadata[adapter.METADATA_KEY] = stored
    assert adapter.remove_applied(bv) == (0, 0)
    bv.metadata[adapter.METADATA_KEY] = stored
    outcome = adapter.apply_plan(bv, _plan(bv, signatures), source="known.pat")
    assert outcome.applied and not outcome.failures
    assert [r["address"] for r in adapter.load_records(bv)["renames"]] == [r.address for r in outcome.applied]
    assert adapter.remove_applied(bv)[0] == len(outcome.applied)
    assert bv.rollbacks == 0


def test_records_are_capped(monkeypatch, signatures):
    monkeypatch.setattr(adapter, "MAX_RECORDS", 2)
    bv = build_view()
    adapter.apply_plan(bv, _plan(bv, signatures), source="known.pat")
    records = adapter.load_records(bv)
    assert len(records["renames"]) == 2 and len(records["comments"]) == 2


def test_planned_rename_can_target_a_missing_function():
    bv = build_view()
    plan = Plan(renames=[PlannedRename(0x401500, "sub_401500", "_ghost", 1.0, 0x401500, False)])
    outcome = adapter.apply_plan(bv, plan, source="s")
    assert outcome.applied and outcome.commented == 0
    assert bv.get_symbol_at(0x401500).name == "_ghost"
    assert COUNTER_AT  # the data symbol fixture is defined
