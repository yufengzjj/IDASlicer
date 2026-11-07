import json

import ida_bytes
import ida_funcs
import ida_nalt
import ida_name
import ida_typeinf
import ida_ua
import idautils
import pytest
import userdata_child

import idaslicer


def _displ_operand(func_ea):
    """The first operand in the function that addresses memory through a register."""
    pfn = ida_funcs.get_func(func_ea)
    for ea in idautils.Heads(pfn.start_ea, pfn.end_ea):
        insn = ida_ua.insn_t()
        ida_ua.decode_insn(insn, ea)
        for n, op in enumerate(insn.ops):
            if op.type == ida_ua.o_displ:
                return ea, n
    raise AssertionError("no displacement operand")


@pytest.fixture(scope="module")
def marks(db):
    """One piece of IDA's own analysis of every kind the auto export covers, where the sample has none."""
    e = {name: db.ea(name) for name in ("root", "leaf", "walk", "g_counter", "g_table")}
    e["table_entry"] = e["g_table"] + 8
    assert ida_typeinf.parse_decls(None, "enum SampleKind { SK_ONE = 1 }; struct SampleNode { void *next; int v; };", None, ida_typeinf.HTI_DCL) == 0
    assert ida_bytes.op_enum(e["g_counter"], 0, ida_typeinf.get_named_type_tid("SampleKind"), 0)
    e["stroff"] = _displ_operand(e["walk"])
    insn = ida_ua.insn_t()
    ida_ua.decode_insn(insn, e["stroff"][0])
    assert ida_bytes.op_stroff(insn, e["stroff"][1], [ida_typeinf.get_named_type_tid("SampleNode")], 0)  # ty:ignore[too-many-positional-arguments]
    assert ida_name.set_name(e["table_entry"], "aTableEntry", ida_name.SN_AUTO)
    assert ida_bytes.has_auto_name(ida_bytes.get_flags(e["table_entry"]))
    assert ida_typeinf.apply_tinfo(e["leaf"], idaslicer._parse_type("int __fastcall f(int a);"), ida_typeinf.TINFO_GUESSED)
    assert not ida_nalt.is_userti(e["leaf"])
    return e


def _operand_forms(data, ea):
    return [op[1:] for op in data["operands"] if op[0] == ea]


def test_export_auto_analysis(marks):
    data = idaslicer.export_user_data(auto=True)
    assert [form[:2] for form in _operand_forms(data, marks["g_table"])] == [[0, "offset"]]
    assert _operand_forms(data, marks["g_counter"]) == [[0, "enum", "SampleKind", 0]]
    ea, n = marks["stroff"]
    assert [n, "stroff", ["SampleNode"], 0] in _operand_forms(data, ea)
    assert [marks["table_entry"], "aTableEntry", False] in data["auto_names"]
    assert [marks["leaf"], idaslicer._applied_type(marks["leaf"])] in data["auto_types"]
    heads = {block.splitlines()[0] for block in idaslicer._type_blocks(data["types"])}
    assert {"enum SampleKind", "struct SampleNode"} <= heads
    assert data["not_exported"] == []

    user = idaslicer.export_user_data()
    assert not {"operands", "auto_names", "auto_types"} & user.keys()
    assert "SampleNode" not in "".join(user["types"])


def test_import_restores_auto_analysis(marks):
    walk = ida_funcs.get_func(marks["walk"])
    ranges = idaslicer._merge_intervals(
        [
            (walk.start_ea, walk.end_ea),
            (marks["leaf"], marks["leaf"] + 4),
            (marks["g_counter"], marks["g_counter"] + 4),
            (marks["g_table"], marks["g_table"] + 16),
        ]
    )
    before = idaslicer.export_user_data(ranges=ranges, auto=True)
    for ea, n, *_ in before["operands"]:
        ida_bytes.clr_op_type(ea, n)
    ida_name.del_global_name(marks["table_entry"])
    ida_nalt.del_tinfo(marks["leaf"])
    wiped = idaslicer.export_user_data(ranges=ranges, auto=True)
    assert wiped["operands"] == wiped["auto_names"] == wiped["auto_types"] == []

    done, problems = idaslicer.import_user_data(json.loads(idaslicer.format_user_data(before)))
    assert problems == []
    assert done["auto name"] == len(before["auto_names"])
    assert done["auto type at address"] == len(before["auto_types"])
    assert done["operand form"] == len(before["operands"])
    assert idaslicer.export_user_data(ranges=ranges, auto=True) == before


def test_operand_form_without_an_item_is_reported(marks):
    """The op_*() calls would make data of their own choosing on unexplored bytes."""
    ea = marks["g_counter"]
    data = idaslicer.export_user_data(ranges=[(ea, ea + 4)], auto=True)
    assert ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, 4)
    try:
        done, problems = idaslicer.import_user_data(data)
        assert done["operand form"] == 0
        assert problems == [f"operand form: {hex(ea)} operand 0: enum ['SampleKind', 0], but IDA made no item there"]
        assert ida_bytes.is_unknown(ida_bytes.get_flags(ea))
    finally:
        assert ida_bytes.create_dword(ea, 4)
        assert ida_bytes.op_enum(ea, 0, ida_typeinf.get_named_type_tid("SampleKind"), 0)


def test_slice_with_auto_analysis(marks, db, plugin, qt, tmp_path):
    origins = {}
    plugin._add_collected_ranges(idaslicer.collect_recursive_ranges(marks["root"], origins), origins)
    ranges = idaslicer._merge_intervals((e.start, e.end) for e in plugin.entries)
    for name in ("leaf", "walk", "g_counter", "g_table"):
        assert idaslicer._in_ranges(marks[name], ranges), name
    before = json.loads(json.dumps(idaslicer.export_user_data(ranges=ranges, auto=True)))

    sliced = tmp_path / "slice.i64"
    qt.files.files = [str(sliced)]
    plugin.perform_slice(plugin.entries, plugin.detect_file_type(), with_analysis=True, with_auto=True)
    kind, title, text = qt.box.calls[-1]
    assert (kind, title) == ("information", "Success"), qt.box.calls
    assert "User and auto analysis applied:" in text and "could not be applied" not in text, text

    after = userdata_child.run(sliced, tmp_path / "out.json", auto=True)["export"]
    for key in ("operands", "auto_names", "auto_types", "functions", "names", "applied_types"):
        assert after[key] == before[key], key


def test_slice_without_auto_analysis_lacks_it(marks, db, plugin, qt, tmp_path):
    """What the test above checks is not something the slice gets anyway."""
    origins = {}
    plugin._add_collected_ranges(idaslicer.collect_recursive_ranges(marks["root"], origins), origins)
    sliced = tmp_path / "slice.i64"
    qt.files.files = [str(sliced)]
    plugin.perform_slice(plugin.entries, plugin.detect_file_type(), with_analysis=True)
    assert qt.box.calls[-1][:2] == ("information", "Success"), qt.box.calls
    after = userdata_child.run(sliced, tmp_path / "out.json", auto=True)["export"]
    assert not [n for n in after["auto_names"] if n[0] == marks["table_entry"]]
    assert not [op for op in after["operands"] if op[2] in ("enum", "stroff")]
