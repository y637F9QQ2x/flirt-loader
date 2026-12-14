"""Adapter additions: view facts, extents, reference fallbacks, overlay, demangling, functions, tags, records."""

from __future__ import annotations

import pytest

import binaryninja as bn
from _bn_fixtures import COPY_AT, COUNTER_AT, HELPER_AT, IMPORT_AT, NAMED_AT, STRLEN_AT, WRAPPER_AT, build_view
from _flirt_helpers import known_pat_text
from flirt_loader import bn_adapter as adapter
from flirt_loader.core.compat import ViewFacts
from flirt_loader.core.loader import load_signatures
from flirt_loader.core.matcher import FunctionExtent, RefTarget
from flirt_loader.core.planner import CollisionNote, FunctionState, Plan, PlannedRename

NOTHING = RefTarget((), False)


@pytest.fixture
def signatures():
    return load_signatures(known_pat_text().encode(), source="known.pat")


def rename(address, name, *, old=None, create=False, source="", via_module=False, origin=None):
    return PlannedRename(address, old or f"sub_{address:x}", name, 1.0, origin or address, via_module, create, source)


# ---------------------------------------------------------------------------
# facts, states, entry functions, analysis
# ---------------------------------------------------------------------------

def test_view_facts():
    assert adapter.view_facts(build_view()) == ViewFacts("x86", 4, "PE", "windows-x86")
    bv = bn.BinaryView(b"\x00", arch=None)
    bv.view_type = "Raw"
    assert adapter.view_facts(bv) == ViewFacts(None, 8, "Raw", None)

    class Broken:
        @property
        def arch(self):
            raise RuntimeError("no arch")

        @property
        def address_size(self):
            raise RuntimeError("no size")

        view_type = property(lambda self: (_ for _ in ()).throw(RuntimeError("no type")))
        platform = None

    assert adapter.view_facts(Broken()) == ViewFacts()


def test_state_at():
    bv = build_view()
    assert adapter.state_at(bv, STRLEN_AT) == FunctionState(STRLEN_AT, "sub_401000", True)
    assert adapter.state_at(bv, IMPORT_AT) is None  # an import stub
    assert adapter.state_at(bv, STRLEN_AT + 4) == FunctionState(STRLEN_AT + 4, "sub_401004", True)
    assert adapter.state_at(bv, 0x10) is None  # not in the view
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, STRLEN_AT + 8, "exported_helper"))
    assert adapter.state_at(bv, STRLEN_AT + 8) == FunctionState(STRLEN_AT + 8, "exported_helper", False)
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, STRLEN_AT + 12, "__imp_x"))
    assert adapter.state_at(bv, STRLEN_AT + 12) is None
    bv._segments[0].executable = False
    assert adapter.state_at(bv, STRLEN_AT + 4) is None  # data, not code

    def broken(addr, plat=None):
        raise RuntimeError("gone")

    bv.get_function_at = broken
    assert adapter.state_at(bv, STRLEN_AT) is None


def test_state_at_refuses_the_middle_of_an_existing_instruction():
    bv = build_view()
    start = 0x401500  # free code bytes of the fixture view
    func = bv.add_function(start, instructions=[(start, 3), (start + 3, 5), (start + 8, 2)])
    assert adapter.state_at(bv, start + 1) is None  # inside the first instruction
    assert adapter.state_at(bv, start + 2) is None
    assert adapter.state_at(bv, start + 5) is None  # inside the second
    assert adapter.state_at(bv, start + 9) is None  # inside the last
    # instruction boundaries of the function and the bytes after it stay allowed
    assert adapter.state_at(bv, start + 3) == FunctionState(start + 3, f"sub_{start + 3:x}", True)
    assert adapter.state_at(bv, start + 8) == FunctionState(start + 8, f"sub_{start + 8:x}", True)
    assert adapter.state_at(bv, start + 10) == FunctionState(start + 10, f"sub_{start + 10:x}", True)
    assert adapter.state_at(bv, start) == FunctionState(start, f"sub_{start:x}", True)  # the function itself
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, start + 3, "exported_inner"))
    assert adapter.state_at(bv, start + 3) == FunctionState(start + 3, "exported_inner", False)

    # bytes a function covers but whose instruction it does not know are allowed, as before
    gap = start + 0x40
    bv.add_function(gap, instructions=[(gap, 2), (gap + 8, 2)])
    assert [item.start for item in bv.get_functions_containing(gap + 4)] == [gap]
    assert adapter.state_at(bv, gap + 4) == FunctionState(gap + 4, f"sub_{gap + 4:x}", True)
    assert adapter.state_at(bv, gap + 1) is None

    # overlapping functions: one that does not know the instruction does not hide one that does
    outer, inner = start + 0x80, start + 0x70
    bv.add_function(outer, size=0x20)  # covers outer..outer+0x20, no instructions known
    bv.add_function(inner, instructions=[(inner, 4), (outer + 4, 4)])  # covers inner..outer+8
    assert {item.start for item in bv.get_functions_containing(outer + 6)} == {inner, outer}
    assert adapter.state_at(bv, outer + 6) is None
    assert adapter.state_at(bv, outer + 4) == FunctionState(outer + 4, f"sub_{outer + 4:x}", True)
    assert adapter.state_at(bv, outer + 0x10) == FunctionState(outer + 0x10, f"sub_{outer + 0x10:x}", True)

    # a view that reports no containing functions (None) and any error while asking
    original = bv.get_functions_containing
    bv.get_functions_containing = lambda addr, plat=None: None
    assert adapter.state_at(bv, start + 1) == FunctionState(start + 1, f"sub_{start + 1:x}", True)
    bv.get_functions_containing = original

    def broken(addr, arch=None):
        raise RuntimeError("no instructions yet")

    func.get_instruction_containing_address = broken
    assert adapter.state_at(bv, start + 3) is None
    assert adapter.state_at(bv, start + 0x200) == FunctionState(start + 0x200, f"sub_{start + 0x200:x}", True)

    def gone(addr, plat=None):
        raise RuntimeError("view closed")

    bv.get_functions_containing = gone
    assert adapter.state_at(bv, start + 0x200) is None


def test_entry_functions():
    bv = build_view()
    assert adapter.entry_functions(bv) == []
    bv.entry_addresses = [WRAPPER_AT, 0x999]
    assert [func.start for func in adapter.entry_functions(bv)] == [WRAPPER_AT]

    class OnlyEntryFunction:
        entry_functions = property(lambda self: (_ for _ in ()).throw(RuntimeError("old API")))
        entry_function = bv.get_function_at(STRLEN_AT)

    assert [func.start for func in adapter.entry_functions(OnlyEntryFunction())] == [STRLEN_AT]


def test_wait_for_analysis():
    bv = build_view()
    waited = []
    assert adapter.wait_for_analysis(bv, lambda: waited.append(1)) is None and bv.analysis_waits == 0
    bv.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.AnalyzeState, 3, 10)
    assert adapter.wait_for_analysis(bv, lambda: waited.append(1)) == (
        "Waited for Binary Ninja's analysis to finish before matching."
    )
    assert bv.analysis_waits == 1 and waited == [1]
    bv.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.HoldState)
    note = adapter.wait_for_analysis(bv)
    assert "is not running (HoldState)" in note and bv.analysis_waits == 1

    def refuse():
        raise RuntimeError("busy")

    bv.analysis_progress = bn.AnalysisProgress(bn.AnalysisState.DisassembleState)
    bv.update_analysis_and_wait = refuse
    assert "still running (busy)" in adapter.wait_for_analysis(bv)

    class NoProgress:
        analysis_progress = property(lambda self: (_ for _ in ()).throw(RuntimeError("old core")))

    assert adapter.wait_for_analysis(NoProgress()) is None


# ---------------------------------------------------------------------------
# extents and references
# ---------------------------------------------------------------------------

def test_function_extent():
    bv = build_view()
    starts = sorted(func.start for func in bv.functions)
    wrapper = bv.get_function_at(WRAPPER_AT)
    extent = adapter.function_extent(wrapper, starts)
    assert extent.size == 16
    assert extent.other_starts[:2] == (COPY_AT - WRAPPER_AT, 0x100 - 0x20)
    assert adapter.function_extent(bv.get_function_at(IMPORT_AT), starts) is None  # last, size unknown
    sized = bv.add_function(0x401500, size=0x30)
    assert adapter.function_extent(sized, starts) == FunctionExtent(0x30, ())
    sized.fail_address_ranges = True
    assert adapter.function_extent(sized, starts + [0x401600]) == FunctionExtent(None, (0x100,))

    class Odd:
        start = property(lambda self: (_ for _ in ()).throw(RuntimeError("deleted")))

    assert adapter.function_extent(Odd(), starts) is None

    class Chunked:
        start = 0x401000
        address_ranges = [bn.AddressRange(0x400000, 0x400010), bn.AddressRange(0x401000, 0x401020)]

    assert adapter.function_extent(Chunked(), [0x401000, 0x401040]) == FunctionExtent(None, (0x40,))


def test_resolver_uses_the_instruction_of_another_function():
    bv = build_view()
    strlen = bv.get_function_at(STRLEN_AT)
    # the wrapper's call operand lies 0x27 bytes after strlen starts, inside the wrapper
    resolve = adapter.make_ref_resolver(bv, strlen)
    assert resolve(WRAPPER_AT + 7 - STRLEN_AT) == RefTarget(("_helper",), True)


def test_resolver_decodes_a_rel32_field_without_references():
    bv = build_view()
    bv.code_refs.clear()  # the analysis knows nothing about the call
    resolve = adapter.make_ref_resolver(bv, bv.get_function_at(WRAPPER_AT))
    assert resolve(7) == RefTarget(("_helper",), False)  # decoded: confirms, never rejects


def test_resolver_trusts_a_relocated_pointer():
    bv = build_view()
    bv.data_refs.clear()
    copy = bv.get_function_at(COPY_AT)
    user = bn.Symbol(bn.SymbolType.DataSymbol, COUNTER_AT, "_user_counter")
    bv.define_user_symbol(user)
    assert adapter.make_ref_resolver(bv, copy)(42) == RefTarget(("_user_counter",), False)
    bv.relocations.append((COPY_AT + 42, COPY_AT + 46))
    assert adapter.make_ref_resolver(bv, copy)(42) == RefTarget(("_user_counter",), True)
    bv.endianness = bn.Endianness.BigEndian  # the stored value then points elsewhere
    assert adapter.make_ref_resolver(bv, copy)(42) == NOTHING


def test_resolver_ignores_fields_past_the_end():
    bv = build_view()
    resolve = adapter.make_ref_resolver(bv, bv.get_function_at(IMPORT_AT))
    assert resolve(bv.end - IMPORT_AT - 2) == NOTHING
    bv.arch = bn.Architecture("armv7")
    assert adapter.make_ref_resolver(bv, bv.get_function_at(IMPORT_AT))(bv.end - IMPORT_AT - 2) == NOTHING


def test_resolver_offers_planned_names():
    bv = build_view(helper_name="")
    wrapper = bv.get_function_at(WRAPPER_AT)
    assert adapter.make_ref_resolver(bv, wrapper)(7) == NOTHING
    resolve = adapter.make_ref_resolver(bv, wrapper, {HELPER_AT: "_helper"})
    assert resolve(7) == RefTarget(("_helper",), False)
    named = build_view()
    resolve = adapter.make_ref_resolver(named, named.get_function_at(WRAPPER_AT), {HELPER_AT: "_renamed"})
    assert resolve(7) == RefTarget(("_helper", "_renamed"), True)
    resolve = adapter.make_ref_resolver(named, named.get_function_at(WRAPPER_AT), {HELPER_AT: "_helper"})
    assert resolve(7) == RefTarget(("_helper",), True)


def test_scan_records_reference_sensitive_functions(signatures):
    bv = build_view()
    scan = adapter.scan_functions(bv, signatures, bv.functions)
    assert scan.ref_sensitive == {WRAPPER_AT, COPY_AT}
    assert adapter.scan_functions(bv, signatures, bv.functions, verify_references=False).ref_sensitive == set()


def test_scan_passes_the_extent(signatures, monkeypatch):
    bv = build_view()
    seen = []
    original = signatures.matcher.match_detailed

    def spy(data, **kwargs):
        seen.append(kwargs.get("extent"))
        return original(data, **kwargs)

    monkeypatch.setattr(signatures.matcher, "match_detailed", spy)
    adapter.scan_functions(bv, signatures, [bv.get_function_at(WRAPPER_AT)], starts=[WRAPPER_AT, COPY_AT])
    assert seen == [FunctionExtent(16, (0x20,))]


# ---------------------------------------------------------------------------
# demangling and applying names
# ---------------------------------------------------------------------------

def test_demangle_name():
    bv = build_view()
    assert adapter.demangle_name(bv, "_strlen") is None
    found = adapter.demangle_name(bv, "?foo@@YAHH@Z")
    assert (found.short_name, found.full_name, found.type.text) == ("foo", "foo(int)", "int __cdecl(int)")
    assert adapter.demangle_name(bv, "?bar@Widget@@QAEXXZ").short_name == "Widget::bar"
    assert adapter.demangle_name(bv, "_ZN2ns3getEv").full_name == "ns::get()"
    assert adapter.demangle_name(bv, "__ZN2ns3getEv").short_name == "ns::get"  # Mach-O extra underscore
    assert bn.DEMANGLE_CALLS[-1][2] == "_ZN2ns3getEv" and bn.DEMANGLE_CALLS[-1][3] is False
    assert adapter.demangle_name(bv, "?unknown@@") is None  # the demangler returns the name unchanged
    assert adapter.demangle_name(bn.BinaryView(b"", arch=None), "?foo@@YAHH@Z") is None


def test_demangle_name_handles_other_result_shapes(monkeypatch):
    bv = build_view()

    class QualifiedName:
        name = ["Outer", "inner"]

    class Result:
        type = None
        name = QualifiedName()

    monkeypatch.setattr(bn, "demangle_ms", lambda arch, name, options: Result())
    assert adapter.demangle_name(bv, "?x@@") == adapter.Demangled("Outer::inner", "Outer::inner", None)

    class BadType:
        def get_string_after_name(self):
            raise RuntimeError("no platform")

    monkeypatch.setattr(bn, "demangle_ms", lambda arch, name, options: (BadType(), "single"))
    found = adapter.demangle_name(bv, "?x@@")
    assert (found.short_name, found.full_name) == ("single", "single")

    def broken(arch, name, options):
        raise RuntimeError("demangler crashed")

    monkeypatch.setattr(bn, "demangle_ms", broken)
    assert adapter.demangle_name(bv, "?x@@") is None
    monkeypatch.delattr(bn, "demangle_gnu3")
    assert adapter.demangle_name(bv, "_Zfoo") is None


def test_apply_defines_demangled_library_symbols():
    bv = build_view()
    plan = Plan(renames=[rename(STRLEN_AT, "?foo@@YAHH@Z"), rename(COPY_AT, "_plain")])
    outcome = adapter.apply_plan(bv, plan, source="msvc.sig")
    assert not outcome.failures and outcome.typed == 0
    symbol = bv.get_symbol_at(STRLEN_AT)
    assert (symbol.short_name, symbol.full_name, symbol.raw_name) == ("foo", "foo(int)", "?foo@@YAHH@Z")
    assert symbol.type == bn.SymbolType.LibraryFunctionSymbol
    assert bv.get_function_at(STRLEN_AT).user_type is None  # prototypes are off by default
    assert adapter.remove_applied(bv) == (2, 2)
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000"
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "?foo@@YAHH@Z")]), source="s", demangle=False)
    assert bv.get_symbol_at(STRLEN_AT).short_name == "?foo@@YAHH@Z"


def test_apply_prototypes_only_for_function_types_without_user_types():
    bv = build_view()
    bv.get_function_at(WRAPPER_AT).user_type = "user's own"
    plan = Plan(renames=[rename(STRLEN_AT, "?foo@@YAHH@Z"), rename(WRAPPER_AT, "?bar@Widget@@QAEXXZ"),
                         rename(COPY_AT, "?value@@3HA"), rename(NAMED_AT, "_plain", old="main")])
    outcome = adapter.apply_plan(bv, plan, source="msvc.sig", apply_types=True)
    assert outcome.typed == 1
    assert bv.get_function_at(STRLEN_AT).user_type.text == "int __cdecl(int)"
    assert bv.get_function_at(WRAPPER_AT).user_type == "user's own"
    assert bv.get_function_at(COPY_AT).user_type is None  # a data type is not a prototype
    records = adapter.load_records(bv)["renames"]
    assert [record.get("type_applied") for record in records] == [True, None, None, None]


def test_apply_creates_functions_and_remove_deletes_them():
    bv = build_view()
    target = STRLEN_AT + 0x10
    plan = Plan(renames=[rename(target, "_inner", create=True, via_module=True, origin=STRLEN_AT)])
    outcome = adapter.apply_plan(bv, plan, source="lib.sig")
    assert outcome.created == 1 and not outcome.failures
    func = bv.get_function_at(target)
    assert func is not None and func.name == "_inner"
    assert func.comment == "[FLIRT] _inner (from module matched at 0x401000, 100%, lib.sig)"
    assert adapter.load_records(bv)["renames"][0]["created_function"] is True
    detailed = adapter.remove_applied_detailed(bv)
    assert (detailed.restored, detailed.functions, detailed.tags) == (1, 1, 1)
    assert bv.get_function_at(target) is None


def test_function_creation_failures_are_reported():
    bv = build_view()
    bv.fail_create_function = True
    outcome = adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT + 0x10, "_inner", create=True)]), source="s")
    assert outcome.applied == [] and "could not create a function" in outcome.failures[0]
    bv.fail_create_function = False
    bv.platform = None
    outcome = adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT + 0x10, "_inner", create=True)]), source="s")
    assert "no specified platform" in outcome.failures[0]
    # an existing function is reused, nothing is created
    outcome = adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_existing", create=True)]), source="s")
    assert outcome.created == 0 and outcome.applied
    assert "created_function" not in adapter.load_records(bv)["renames"][-1]


def test_tags_mark_names_and_collisions():
    bv = build_view()
    plan = Plan(renames=[rename(STRLEN_AT, "_strlen")],
                collisions=[CollisionNote(WRAPPER_AT, "sub_401020", ("_a", "_b"), 1.0, "collision")])
    outcome = adapter.apply_plan(bv, plan, source="lib.sig")
    assert outcome.tagged == 2
    assert set(bv.tag_types) == {adapter.TAG_MATCH, adapter.TAG_COLLISION}
    (tag,) = bv.get_function_at(STRLEN_AT).tags
    assert (tag.type.name, tag.data) == ("FLIRT", "_strlen (signature match, 100%, lib.sig)")
    (tag,) = bv.get_function_at(WRAPPER_AT).tags
    assert (tag.type.name, tag.data) == ("FLIRT collision", "collision: _a, _b (lib.sig)")
    # applying again replaces the plugin's tags instead of piling them up; user tags stay
    user_type = bv.create_tag_type("Important", "!")
    bv.get_function_at(STRLEN_AT).tags.append(bn.Tag(user_type, "mine"))
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_strlen2", old="_strlen")]), source="lib.sig")
    assert [t.data for t in bv.get_function_at(STRLEN_AT).tags] == [
        "mine", "_strlen2 (signature match, 100%, lib.sig)"
    ]
    assert adapter.records_summary(bv)["tags"] == 2
    detailed = adapter.remove_applied_detailed(bv)
    assert detailed.tags == 2 and [t.data for t in bv.get_function_at(STRLEN_AT).tags] == ["mine"]
    assert bv.get_function_at(WRAPPER_AT).tags == []


def test_tags_and_comments_can_be_turned_off():
    bv = build_view()
    plan = Plan(renames=[rename(STRLEN_AT, "_strlen")],
                collisions=[CollisionNote(WRAPPER_AT, "sub_401020", ("_a", "_b"), 1.0, "collision")])
    outcome = adapter.apply_plan(bv, plan, source="s", add_comments=False, add_tags=False)
    assert (outcome.tagged, outcome.commented) == (0, 0) and bv.tag_types == {}
    outcome = adapter.apply_plan(bv, plan, source="s", add_comments=False, add_tags=True)
    assert (outcome.tagged, outcome.commented) == (2, 0)
    assert bv.get_function_at(WRAPPER_AT).comment == ""


def test_an_existing_tag_type_is_reused():
    bv = build_view()
    existing = bv.create_tag_type(adapter.TAG_MATCH, "F")
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_strlen")]), source="s")
    assert bv.tag_types[adapter.TAG_MATCH] is existing


def test_rename_sources_are_recorded_per_file():
    bv = build_view()
    plan = Plan(renames=[rename(STRLEN_AT, "_a", source="a.sig"), rename(COPY_AT, "_b", source="b.sig"),
                         rename(WRAPPER_AT, "_c")])
    adapter.apply_plan(bv, plan, source="a.sig, b.sig")
    assert [r["source"] for r in adapter.load_records(bv)["renames"]] == ["a.sig", "b.sig", "a.sig, b.sig"]
    assert bv.get_function_at(COPY_AT).comment.endswith(", b.sig)")
    assert adapter.records_summary(bv)["sources"] == {"a.sig": 1, "b.sig": 1, "a.sig, b.sig": 1}


# ---------------------------------------------------------------------------
# records
# ---------------------------------------------------------------------------

def test_records_are_stored_in_chunks(monkeypatch, signatures):
    monkeypatch.setattr(adapter, "RECORDS_PER_CHUNK", 2)
    bv = build_view()
    plan = Plan(renames=[rename(STRLEN_AT, "_a"), rename(WRAPPER_AT, "_b"), rename(COPY_AT, "_c")])
    adapter.apply_plan(bv, plan, source="s")
    head = bv.metadata[adapter.METADATA_KEY]
    assert head == {"version": 2, "chunks": 2, "renames": 3, "comments": 3, "tags": 3, "sources": {"s": 3}}
    assert [len(bv.metadata[f"{adapter.METADATA_KEY}.{i}"]["renames"]) for i in range(2)] == [2, 1]
    records = adapter.load_records(bv)
    assert [r["name"] for r in records["renames"]] == ["_a", "_b", "_c"]
    # fewer records later: the stale chunk is removed
    adapter.remove_applied(bv, "s")
    assert not any(key.startswith(adapter.METADATA_KEY) for key in bv.metadata)
    adapter.apply_plan(bv, plan, source="s")
    adapter._store_records(bv, {"renames": records["renames"][:1], "comments": [], "tags": []})
    assert f"{adapter.METADATA_KEY}.1" not in bv.metadata and bv.metadata[adapter.METADATA_KEY]["chunks"] == 1


def test_capping_records_warns(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_RECORDS", 2)
    bv = build_view()
    plan = Plan(renames=[rename(STRLEN_AT, "_a"), rename(WRAPPER_AT, "_b"), rename(COPY_AT, "_c")])
    outcome = adapter.apply_plan(bv, plan, source="s")
    assert len(outcome.warnings) == 1 and "the 1 oldest name(s) can no longer be removed" in outcome.warnings[0]


def test_records_summary():
    bv = build_view()
    assert adapter.records_summary(bv) is None
    bv.metadata[adapter.METADATA_KEY] = {"renames": [{"address": 1, "name": "x", "source": "old.sig"}],
                                         "comments": [1]}
    assert adapter.records_summary(bv) == {"renames": 1, "comments": 1, "tags": 0, "sources": {"old.sig": 1}}
    bv.metadata[adapter.METADATA_KEY] = {"renames": [], "comments": []}
    assert adapter.records_summary(bv) is None
    bv.metadata[adapter.METADATA_KEY] = {"version": 2, "chunks": 1, "renames": "x", "sources": []}
    assert adapter.records_summary(bv) is None
    bv.metadata[adapter.METADATA_KEY] = {"version": 2, "chunks": 1, "renames": 0, "comments": 0, "tags": 4}
    assert adapter.records_summary(bv) == {"renames": 0, "comments": 0, "tags": 4, "sources": {}}
    bv.metadata[adapter.METADATA_KEY] = "junk"
    assert adapter.records_summary(bv) is None


@pytest.mark.parametrize("head", [{"version": 2, "chunks": True}, {"version": 2, "chunks": -1},
                                  {"version": 2, "chunks": 3}])
def test_load_records_tolerates_bad_chunk_heads(head):
    bv = build_view()
    bv.metadata[adapter.METADATA_KEY] = dict(head, renames=[{"address": 1, "name": "legacy"}])
    bv.metadata[f"{adapter.METADATA_KEY}.0"] = {"renames": [{"address": 2, "name": "chunked"}], "tags": [True, 5]}
    records = adapter.load_records(bv)
    if head["chunks"] == 3:  # chunks 1 and 2 are missing: what exists is still read
        assert [r["name"] for r in records["renames"]] == ["chunked"] and records["tags"] == [5]
    else:  # not a valid version 2 head: read as the single-entry layout
        assert [r["name"] for r in records["renames"]] == ["legacy"]


@pytest.mark.parametrize("chunks", [41, 10 ** 12, 2 ** 63])
def test_an_absurd_chunk_count_is_clamped(chunks):
    """A crafted view announcing billions of chunks must not make Remove or Apply loop over them."""
    bv = build_view()
    head = {"version": 2, "chunks": chunks, "renames": 1}
    queries = [0]
    real_query = bv.query_metadata

    def counting(key):
        queries[0] += 1
        return real_query(key)

    bv.query_metadata = counting
    bv.metadata[adapter.METADATA_KEY] = dict(head)
    bv.metadata[f"{adapter.METADATA_KEY}.0"] = {"renames": [{"address": STRLEN_AT, "name": "_gone"}]}
    records = adapter.load_records(bv)
    assert [r["name"] for r in records["renames"]] == ["_gone"]
    # the two summary entries (the current key and the 1.0.0 key) plus at most the chunks this version writes
    assert queries[0] <= adapter._max_chunks() + 2 and adapter._max_chunks() == 40
    assert adapter.remove_applied(bv) == (0, 0)
    assert not any(key.startswith(adapter.METADATA_KEY) for key in bv.metadata)
    bv.metadata[adapter.METADATA_KEY] = dict(head)
    outcome = adapter.apply_plan(bv, _two_names(), source="known.pat")
    assert outcome.applied and not outcome.failures
    assert bv.metadata[adapter.METADATA_KEY]["chunks"] <= adapter._max_chunks()
    assert adapter.remove_applied(bv)[0] == len(outcome.applied)


def test_load_records_drops_impossible_addresses():
    bv = build_view()
    bv.metadata[adapter.METADATA_KEY] = {
        "renames": [{"address": -1, "name": "a"}, {"address": 2 ** 70, "name": "b"}, {"address": True, "name": "c"},
                    {"address": 5, "name": "d"}],
        "comments": [-1, 2 ** 70, 5, 2 ** 64 - 1],
        "tags": [2 ** 64, 5],
    }
    records = adapter.load_records(bv)
    assert [r["name"] for r in records["renames"]] == ["d"]
    assert records["comments"] == [5, 2 ** 64 - 1] and records["tags"] == [5]


def _two_names():
    return Plan(renames=[rename(STRLEN_AT, "_my_strlen"), rename(COPY_AT, "_copy_bytes")])


def _newer_view():
    bv = build_view()
    bv.metadata[adapter.METADATA_KEY] = {"version": 3, "chunks": 1, "renames": 1, "layout": "future"}
    bv.metadata[f"{adapter.METADATA_KEY}.0"] = {"records": [{"address": STRLEN_AT, "name": "_future"}]}
    return bv


def test_undo_records_of_a_newer_version_are_left_alone():
    bv = _newer_view()
    stored = {key: dict(value) for key, value in bv.metadata.items()}
    assert adapter.records_summary(bv) is None
    assert adapter.remove_applied(bv) == (0, 0) and bv.transactions == 0
    assert bv.metadata == stored
    outcome = adapter.apply_plan(bv, _two_names(), source="known.pat")
    assert outcome.applied and not outcome.failures
    assert outcome.warnings == [adapter.NEWER_RECORDS_WARNING] and "newer FLIRT Loader" in outcome.warnings[0]
    assert bv.metadata == stored  # neither the head nor the chunk was overwritten
    assert bv.get_function_at(STRLEN_AT).name == "_my_strlen"  # the names themselves were applied


# ---------------------------------------------------------------------------
# undo records saved by version 1.0.0 (under LEGACY_METADATA_KEY)
# ---------------------------------------------------------------------------

def _as_saved_by_1_0_0(bv):
    """Move the current records to the 1.0.0 key: 1.0.0 wrote the same layout under ``flirt_loader.applied``."""
    for key in sorted(key for key in bv.metadata if key.startswith(adapter.METADATA_KEY)):
        bv.metadata[adapter.LEGACY_METADATA_KEY + key[len(adapter.METADATA_KEY):]] = bv.metadata.pop(key)


def test_the_state_key_follows_the_package_name():
    assert adapter.METADATA_KEY == "flirt_loader.state"
    assert adapter.LEGACY_METADATA_KEY == "flirt_loader.applied"


def test_records_saved_by_1_0_0_are_summarised_and_removed(monkeypatch):
    monkeypatch.setattr(adapter, "RECORDS_PER_CHUNK", 1)  # several chunks, as large 1.0.0 runs wrote them
    bv = build_view()
    adapter.apply_plan(bv, _two_names(), source="old.sig")
    _as_saved_by_1_0_0(bv)
    assert sorted(bv.metadata) == ["flirt_loader.applied", "flirt_loader.applied.0", "flirt_loader.applied.1"]
    assert adapter.records_summary(bv) == {"renames": 2, "comments": 2, "tags": 2, "sources": {"old.sig": 2}}
    assert [record["name"] for record in adapter.load_records(bv)["renames"]] == ["_my_strlen", "_copy_bytes"]
    outcome = adapter.remove_applied_detailed(bv)
    assert (outcome.restored, outcome.cleaned, outcome.tags) == (2, 2, 2)
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000" and not bv.get_function_at(COPY_AT).comment
    assert bv.metadata == {}  # the 1.0.0 entries are gone, nothing new was written


def test_the_next_apply_moves_records_saved_by_1_0_0(monkeypatch):
    monkeypatch.setattr(adapter, "RECORDS_PER_CHUNK", 1)
    bv = build_view()
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_old")]), source="old.sig")
    _as_saved_by_1_0_0(bv)
    adapter.apply_plan(bv, Plan(renames=[rename(COPY_AT, "_new")]), source="new.sig")
    assert not any(key.startswith(adapter.LEGACY_METADATA_KEY) for key in bv.metadata)
    head = bv.metadata[adapter.METADATA_KEY]
    assert head["renames"] == 2 and head["sources"] == {"old.sig": 1, "new.sig": 1}
    assert [record["name"] for record in adapter.load_records(bv)["renames"]] == ["_old", "_new"]
    assert adapter.remove_applied(bv, "old.sig") == (1, 1)  # per-file removal still sees the old file's names
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000" and bv.get_function_at(COPY_AT).name == "_new"
    assert adapter.remove_applied(bv) == (1, 1) and bv.metadata == {}


def test_records_under_both_keys_are_merged():
    """A view that 1.0.0 changed again after an upgrade holds both keys: nothing of either is lost."""
    bv = build_view()
    adapter.apply_plan(bv, Plan(renames=[rename(COPY_AT, "_current")]), source="b.sig")
    current = {key: bv.metadata.pop(key) for key in list(bv.metadata)}
    # 1.0.0 knows only its own key: its run records just its own names there
    adapter.apply_plan(bv, Plan(renames=[rename(WRAPPER_AT, "_from_1_0_0")]), source="c.sig")
    _as_saved_by_1_0_0(bv)
    bv.metadata.update(current)
    assert sorted(bv.metadata) == [adapter.LEGACY_METADATA_KEY, f"{adapter.LEGACY_METADATA_KEY}.0",
                                   adapter.METADATA_KEY, f"{adapter.METADATA_KEY}.0"]
    assert adapter.records_summary(bv) == {"renames": 2, "comments": 2, "tags": 2,
                                           "sources": {"b.sig": 1, "c.sig": 1}}
    assert [record["name"] for record in adapter.load_records(bv)["renames"]] == ["_current", "_from_1_0_0"]
    assert adapter.remove_applied(bv) == (2, 2)
    assert bv.get_function_at(COPY_AT).name.startswith("sub_") and bv.get_function_at(WRAPPER_AT).name.startswith("sub_")
    assert bv.metadata == {}


def test_a_newer_head_under_the_1_0_0_key_is_left_alone():
    bv = build_view()
    bv.metadata[adapter.LEGACY_METADATA_KEY] = {"version": 3, "chunks": 1, "renames": 1}
    stored = dict(bv.metadata)
    assert adapter.records_summary(bv) is None
    assert adapter.remove_applied(bv) == (0, 0) and bv.metadata == stored
    outcome = adapter.apply_plan(bv, _two_names(), source="known.pat")
    assert outcome.warnings == [adapter.NEWER_RECORDS_WARNING] and bv.metadata == stored


def test_a_failed_move_keeps_the_1_0_0_records():
    """Storing happens inside the run's undo transaction: if it fails, the old entries are restored."""
    bv = build_view()
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_old")]), source="old.sig")
    _as_saved_by_1_0_0(bv)
    saved = {key: value for key, value in bv.metadata.items()}

    def refuse(key, md, flags=None, isAuto=None):
        raise RuntimeError("metadata store failed")

    bv.store_metadata = refuse
    with pytest.raises(RuntimeError, match="metadata store failed"):
        adapter.apply_plan(bv, Plan(renames=[rename(COPY_AT, "_new")]), source="new.sig")
    assert bv.metadata == saved and bv.rollbacks == 1


def test_remove_reports_progress_inside_its_transaction(monkeypatch):
    bv = build_view()
    adapter.apply_plan(bv, _two_names(), source="s")  # 2 comments, 2 tags and 2 names: 6 records
    seen = []
    assert adapter.remove_applied_detailed(bv, progress=lambda done, total: seen.append((done, total))).pair == (2, 2)
    assert seen == [(0, 6)]
    monkeypatch.setattr(adapter, "REMOVE_PROGRESS_INTERVAL", 2)
    adapter.apply_plan(bv, _two_names(), source="s")
    seen.clear()
    adapter.remove_applied_detailed(bv, progress=lambda done, total: seen.append((done, total)))
    assert seen == [(0, 6), (2, 6), (4, 6)]

    def stop(done, total):
        if done == 4:  # comments and tags are already removed, the names not yet
            raise RuntimeError("stopped")

    adapter.apply_plan(bv, _two_names(), source="s")
    with pytest.raises(RuntimeError, match="stopped"):
        adapter.remove_applied_detailed(bv, progress=stop)
    assert bv.rollbacks == 1  # the whole removal was reverted
    strlen = bv.get_function_at(STRLEN_AT)
    assert strlen.name == "_my_strlen" and strlen.comment.startswith("[FLIRT] _my_strlen") and strlen.tags
    assert adapter.records_summary(bv)["renames"] == 2


def test_remove_only_one_source():
    bv = build_view()
    plan = Plan(renames=[rename(STRLEN_AT, "_a", source="a.sig"), rename(COPY_AT, "_b", source="b.sig")])
    adapter.apply_plan(bv, plan, source="a.sig, b.sig")
    outcome = adapter.remove_applied_detailed(bv, "a.sig")
    assert (outcome.restored, outcome.cleaned, outcome.tags) == (1, 1, 1)
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000" and bv.get_function_at(COPY_AT).name == "_b"
    assert bv.get_function_at(COPY_AT).comment.endswith("b.sig)") and bv.get_function_at(STRLEN_AT).comment == ""
    left = adapter.load_records(bv)
    assert [r["name"] for r in left["renames"]] == ["_b"] and left["comments"] == [COPY_AT] and left["tags"] == [COPY_AT]
    assert adapter.records_summary(bv)["sources"] == {"b.sig": 1}
    assert adapter.remove_applied(bv, "b.sig") == (1, 1)
    assert adapter.records_summary(bv) is None and not bv.metadata


def _cross_file_collision_view(first="a.sig", second="b.sig"):
    bv = build_view()
    note = CollisionNote(WRAPPER_AT, "sub_401040", ("_p", "_q"), 1.0, "collision", f"{first}, {second}")
    plan = Plan(renames=[rename(STRLEN_AT, "_a", source=first), rename(COPY_AT, "_b", source=second)],
                collisions=[note])
    adapter.apply_plan(bv, plan, source=f"{first}, {second}")
    assert bv.get_function_at(WRAPPER_AT).comment.endswith(f"({first}, {second})")
    return bv


@pytest.mark.parametrize("removed", ["a.sig", "b.sig"])
def test_remove_one_source_removes_a_cross_file_collision_either_way(removed):
    """A collision of a.sig and b.sig names both files: removing either one drops its comment and tag."""
    bv = _cross_file_collision_view()
    bv.get_function_at(WRAPPER_AT).comment = "mine\n" + bv.get_function_at(WRAPPER_AT).comment
    outcome = adapter.remove_applied_detailed(bv, removed)
    wrapper = bv.get_function_at(WRAPPER_AT)
    assert wrapper.comment == "mine"
    assert adapter._our_tags(wrapper) == []
    assert (outcome.restored, outcome.cleaned, outcome.tags) == (1, 2, 2)
    kept = "b.sig" if removed == "a.sig" else "a.sig"
    left = adapter.load_records(bv)
    assert [record["source"] for record in left["renames"]] == [kept]
    assert WRAPPER_AT not in left["comments"] and WRAPPER_AT not in left["tags"]


def test_remove_an_unrelated_source_keeps_a_cross_file_collision():
    bv = _cross_file_collision_view("vc32 (old).sig", "x-b.sig")
    adapter.apply_plan(bv, Plan(renames=[rename(HELPER_AT, "_h", source="old).sig")]), source="old).sig")
    before = bv.get_function_at(WRAPPER_AT).comment
    for unrelated in ("old).sig", "b.sig", "(old).sig", "vc32", "x-b"):
        adapter.remove_applied_detailed(bv, unrelated)
        assert bv.get_function_at(WRAPPER_AT).comment == before, unrelated
        assert len(adapter._our_tags(bv.get_function_at(WRAPPER_AT))) == 1, unrelated
    # a file name with parentheses is one whole item of the list
    adapter.remove_applied_detailed(bv, "vc32 (old).sig")
    assert bv.get_function_at(WRAPPER_AT).comment == ""
    assert adapter._our_tags(bv.get_function_at(WRAPPER_AT)) == []
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000" and bv.get_function_at(COPY_AT).name == "_b"
    adapter.remove_applied_detailed(bv, "x-b.sig")
    assert adapter.records_summary(bv) is None


def test_remove_counts_names_changed_afterwards():
    bv = build_view()
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_a"), rename(COPY_AT, "_b")]), source="s")
    bv.get_function_at(COPY_AT).name = "mine"
    outcome = adapter.remove_applied_detailed(bv)
    assert (outcome.restored, outcome.kept) == (1, 1) and bv.get_function_at(COPY_AT).name == "mine"


def test_remove_matches_the_raw_name_of_demangled_symbols():
    bv = build_view()
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "?foo@@YAHH@Z")]), source="s")
    assert bv.get_symbol_at(STRLEN_AT).short_name == "foo"
    assert adapter.remove_applied(bv) == (1, 1)
    assert bv.get_function_at(STRLEN_AT).name == "sub_401000"


def test_remove_skips_functions_that_are_gone():
    bv = build_view()
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT + 0x10, "_x", create=True)]), source="s")
    bv.remove_user_function(bv.get_function_at(STRLEN_AT + 0x10))
    outcome = adapter.remove_applied_detailed(bv)
    assert (outcome.restored, outcome.functions, outcome.cleaned, outcome.tags) == (1, 0, 0, 0)
    assert HELPER_AT  # fixture constant in use


# ---------------------------------------------------------------------------
# cancelling "Apply": the whole run is reverted
# ---------------------------------------------------------------------------

def _view_state(bv):
    return (
        {func.start: (func.name, func.comment, [tag.data for tag in func.tags]) for func in bv.functions},
        {address: symbol.name for address, symbol in bv._user_symbols.items()},
        dict(bv.metadata),
    )


def _many_creations(count):
    base = 0x401500  # free code bytes of the fixture view
    return Plan(renames=[rename(base + index, f"_n{index}", create=True, via_module=True, origin=STRLEN_AT)
                         for index in range(count)],
                collisions=[CollisionNote(WRAPPER_AT, "sub_401020", ("_a", "_b"), 1.0, "collision")])


def test_apply_can_be_cancelled_and_reverts_everything():
    bv = build_view()
    adapter.apply_plan(bv, Plan(renames=[rename(STRLEN_AT, "_earlier")]), source="old.sig")
    before = _view_state(bv)
    polls = []

    def should_cancel():
        polls.append(1)
        return len(polls) > 1  # false before the first name, true at the second poll

    count = adapter.APPLY_CANCEL_INTERVAL + 44
    outcome = adapter.apply_plan(bv, _many_creations(count), source="lib.sig", should_cancel=should_cancel)
    assert outcome.cancelled and outcome.applied == [] and outcome.created == 0 and not outcome.failures
    assert len(polls) == 2 and bv.rollbacks == 1
    assert _view_state(bv) == before  # no function, name, comment, tag or undo record of the run is left
    assert adapter.records_summary(bv)["renames"] == 1


def test_apply_polls_for_cancellation_only_every_few_hundred_names():
    bv = build_view()
    polls = []
    count = 2 * adapter.APPLY_CANCEL_INTERVAL + 10
    outcome = adapter.apply_plan(bv, _many_creations(count), source="lib.sig",
                                 should_cancel=lambda: polls.append(1) or False)
    assert not outcome.cancelled and len(outcome.applied) == count and outcome.created == count
    assert len(polls) == 3  # before names 0, 256 and 512 (the collision note is step 522: no poll)
    assert bv.rollbacks == 0 and bv.get_function_at(0x401500).name == "_n0"


def test_apply_cancelled_while_writing_collision_notes_reverts_the_names_too():
    bv = build_view()
    polls = []

    def should_cancel():
        polls.append(1)
        return len(polls) > 1

    plan = _many_creations(adapter.APPLY_CANCEL_INTERVAL)  # steps 0-255 are names, the collision note is 256
    before = _view_state(bv)
    outcome = adapter.apply_plan(bv, plan, source="lib.sig", should_cancel=should_cancel)
    assert outcome.cancelled and outcome.applied == [] and len(polls) == 2
    assert _view_state(bv) == before and bv.rollbacks == 1
