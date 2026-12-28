import os
import pickle
import pydoc
import shutil
import subprocess
import sys

import ida_bytes
import ida_ida
import ida_loader
import ida_nalt
import ida_segment
import ida_typeinf
import pytest
from inspect_idb import inspect

import idaslicer

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(os.path.dirname(HERE), "obj_minis", "elf_arm64.i64")


def values(start, end):
    return [ida_bytes.get_byte(a) if ida_bytes.is_loaded(a) else None for a in range(start, end)]


@pytest.fixture
def worker_runs(monkeypatch):
    """Runs the worker for real, exactly as perform_slice asked: the interpreter
    it picked under this venv's sys.prefix, the scrubbed env, the pickle, the script."""
    calls = []
    real_popen = subprocess.Popen

    def popen(argv, **kw):
        calls.append((argv, kw))
        kw.pop("creationflags", None)
        return real_popen(argv, **kw)

    monkeypatch.setattr(idaslicer.subprocess, "Popen", popen)
    return calls


def test_detect_file_type(db, plugin):
    assert plugin.detect_file_type() == "elf_arm64"


def test_perform_slice(db, plugin, qt, worker_runs):
    origins = {}
    plugin._add_collected_ranges(idaslicer.collect_recursive_ranges(db.ea("root"), origins), origins)
    entries = plugin.entries
    plugin.perform_slice(entries, plugin.detect_file_type())

    assert qt.box.calls[-1][:2] == ("information", "Success"), qt.box.calls
    ((argv, kw),) = worker_runs
    assert os.path.samefile(argv[0], sys.executable)
    assert not [k for k in kw["env"] if k != "IDADIR" and ("IDA" in k.upper() or k in ("PYTHONPATH", "PYTHONHOME"))]
    assert not os.path.exists(argv[1]) and not os.path.exists(argv[2]), "temp files left behind"

    # Offered next to the open database, which idalib names `<input>.i64`.
    out = inspect(db.path.with_name(db.path.name + "_slice.i64"), [(e.start, e.end) for e in entries])
    assert out["imagebase"] == ida_nalt.get_imagebase()
    assert out["input_file"].endswith("elf_arm64"), "no program name keeps the template's"
    segs = {(s["start"], s["end"]): s for s in out["segments"]}
    for e, got in zip(entries, out["ranges"]):
        seg = segs[(e.start, e.end)]
        assert (seg["perm"], seg["type"], seg["class"], seg["align"]) == (e.perm, e.seg_type, idaslicer.get_seg_class(e.seg_type), e.align), e.name
        assert seg["bitness"] == ida_segment.getseg(e.start).bitness, e.name
        assert got == values(e.start, e.end), e.name
    bss = next(got for e, got in zip(entries, out["ranges"]) if e.seg_type == ida_segment.SEG_BSS)
    assert set(bss) == {None}
    for name in ["root", "leaf", "via_ptr2", "g_table", "g_n2", "g_bss", "g_msg"]:
        assert out["names"].get(name) == db.ea(name), name


@pytest.mark.parametrize(
    "returncode, stdout, box",
    [
        (0, "Successfully processed segments.\n", ("information", "Success")),
        (2, f"{idaslicer.WORKER_PROBLEM}a: could not add segment\n", ("warning", "Slice incomplete")),
        (1, "Traceback ...\n", ("critical", "Error")),
    ],
)
def test_perform_slice_reports_worker_result(db, plugin, qt, monkeypatch, returncode, stdout, box):
    monkeypatch.setattr(idaslicer, "_run_worker", lambda argv, env: (returncode, stdout))
    leaf = db.ea("leaf")
    plugin.perform_slice([idaslicer.SlicerEntry("a", leaf, leaf + 4, 5, ida_segment.SEG_CODE, 0)], "elf_arm64")
    assert qt.box.calls[-1][:2] == box
    if returncode == 2:
        assert "a: could not add segment" in qt.box.calls[-1][2]


def test_perform_slice_without_template(db, plugin, qt, worker_runs):
    leaf = db.ea("leaf")
    plugin.perform_slice([idaslicer.SlicerEntry("a", leaf, leaf + 4, 5, ida_segment.SEG_CODE, 0)], "pe_x86")
    assert qt.box.calls[-1][:2] == ("warning", "Error")
    assert "Template not found" in qt.box.calls[-1][2]
    assert not worker_runs


def test_perform_slice_save_dialog_cancelled(db, plugin, qt, worker_runs, no_slice):
    qt.files.files = [""]
    leaf = db.ea("leaf")
    plugin.perform_slice([idaslicer.SlicerEntry("a", leaf, leaf + 4, 5, ida_segment.SEG_CODE, 0)], "elf_arm64")
    assert not worker_runs and not qt.box.calls
    assert not no_slice.exists()


def test_perform_slice_refuses_the_open_database(db, plugin, qt, worker_runs):
    idb = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    qt.files.files = [idb.replace("\\", "/")]
    leaf = db.ea("leaf")
    plugin.perform_slice([idaslicer.SlicerEntry("a", leaf, leaf + 4, 5, ida_segment.SEG_CODE, 0)], "elf_arm64")
    assert qt.box.calls[-1][:2] == ("warning", "Error")
    assert not worker_runs and not os.path.exists(idb)


def test_perform_slice_sends_the_compiler(db, plugin, qt, monkeypatch):
    sent = []

    def run(argv, env):
        with open(argv[2], "rb") as f:
            sent.append(pickle.load(f))
        return 0, ""

    monkeypatch.setattr(idaslicer, "_run_worker", run)
    leaf = db.ea("leaf")
    plugin.perform_slice([idaslicer.SlicerEntry("a", leaf, leaf + 4, 5, ida_segment.SEG_CODE, 0)], "elf_arm64")
    ((_, cc_id, imagebase, source, program_name, _, analysis),) = sent
    assert cc_id == ida_ida.inf_get_cc_id()
    assert imagebase == ida_nalt.get_imagebase()
    assert source == [ida_nalt.get_root_filename(), ida_nalt.retrieve_input_file_md5().hex()]
    assert program_name == ""
    assert analysis is None


def test_perform_slice_names_the_program(db, plugin, qt, worker_runs):
    leaf = db.ea("leaf")
    entry = idaslicer.SlicerEntry("a", leaf, leaf + 4, 5, ida_segment.SEG_CODE, 0)
    plugin.perform_slice([entry], "elf_arm64", program_name=r" D:\elsewhere\my_prog.exe ")
    assert qt.box.calls[-1][:2] == ("information", "Success"), qt.box.calls
    out = db.path.with_name("my_prog.i64")
    assert inspect(out)["input_file"] == "my_prog.exe"

    # A name that would offer the open database offers a `_slice` beside it.
    idb = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    name = os.path.basename(idb).removesuffix(".i64") + ".exe"
    plugin.perform_slice([entry], "elf_arm64", program_name=name)
    assert qt.box.calls[-1][:2] == ("information", "Success"), qt.box.calls
    assert inspect(idb.removesuffix(".i64") + "_slice.i64")["input_file"] == name


@pytest.fixture
def wait_box(monkeypatch):
    """Every update that reaches the wait box."""
    shown = []
    monkeypatch.setattr(idaslicer, "_UI_INTERVAL", 0)
    monkeypatch.setattr(idaslicer.ida_kernwin, "replace_wait_box", shown.append)
    return shown


def test_perform_slice_shows_progress(db, plugin, qt, worker_runs, wait_box):
    leaf = db.ea("leaf")
    plugin.perform_slice([idaslicer.SlicerEntry("a", leaf, leaf + 4, 5, ida_segment.SEG_CODE, 0)], "elf_arm64")
    assert qt.box.calls[-1][:2] == ("information", "Success"), qt.box.calls
    assert "Reading ranges...\n0 of 1" in wait_box
    assert "Creating the slice database...\nAdding segments: 0 of 1" in wait_box
    assert wait_box[-1] == "Creating the slice database...\nSaving the database"


@pytest.fixture
def no_slice(db):
    """The slice's output path, with what earlier tests wrote there removed."""
    out = db.path.with_name(db.path.name + "_slice.i64")
    for p in out.parent.glob(out.stem + ".*"):
        p.unlink()
    return out


def test_perform_slice_cancelled_while_reading(db, plugin, qt, monkeypatch, worker_runs, wait_box, no_slice):
    monkeypatch.setattr(idaslicer.ida_kernwin, "user_cancelled", lambda: True)
    leaf = db.ea("leaf")
    plugin.perform_slice([idaslicer.SlicerEntry("a", leaf, leaf + 4, 5, ida_segment.SEG_CODE, 0)], "elf_arm64")
    assert not worker_runs and not qt.box.calls
    assert not no_slice.exists()


def test_perform_slice_cancelled_in_the_worker(db, plugin, qt, monkeypatch, worker_runs, wait_box, no_slice):
    out = no_slice
    # Cancel once the worker has the database open, so it has files to leave behind.
    monkeypatch.setattr(idaslicer.ida_kernwin, "user_cancelled", lambda: any("Adding segments" in s for s in wait_box))
    leaf = db.ea("leaf")
    plugin.perform_slice([idaslicer.SlicerEntry("a", leaf, leaf + 4, 5, ida_segment.SEG_CODE, 0)], "elf_arm64")
    (argv, _), *killed = worker_runs
    if sys.platform == "win32":
        assert [a[0] for a, _ in killed] == ["taskkill"]
    assert not qt.box.calls
    assert not [p for p in out.parent.iterdir() if p.stem == out.stem], "slice files left behind"
    assert not os.path.exists(argv[1]) and not os.path.exists(argv[2]), "temp files left behind"


@pytest.mark.parametrize("template", sorted(f.removesuffix(".i64") for f in os.listdir(os.path.dirname(TEMPLATE)) if f.endswith(".i64")))
def test_template_matches_its_name(template, tmp_path):
    """perform_slice picks the template by detect_file_type()'s name, so each
    must hold that file type and processor, and nothing at the addresses a slice uses."""
    path = tmp_path / f"{template}.i64"
    shutil.copy(os.path.join(os.path.dirname(TEMPLATE), path.name), path)
    res = inspect(path)
    ftype = {ida_ida.f_ELF: "elf", ida_ida.f_PE: "pe", ida_ida.f_MACHO: "macho"}[res["filetype"]]
    proc = {"metapc": ("x86", "x64"), "arm": ("arm32", "arm64")}[res["procname"].lower()][res["is_64"]]
    assert f"{ftype}_{proc}" == template
    assert all(s["end"] <= 1 for s in res["segments"]), res["segments"]
    assert res["names"] == {}
    if ftype == "pe":
        assert res["cc_id"] == ida_typeinf.COMP_MS


def _run_worker(tmp_path, out, entries_data, cc_id=None, imagebase=None):
    data = tmp_path / "data.pickle"
    data.write_bytes(pickle.dumps((str(out), cc_id, imagebase, None, "", entries_data, None)))
    script = tmp_path / "worker.py"
    script.write_text(idaslicer.WORKER_SCRIPT)
    return subprocess.run([sys.executable, str(script), str(data)], capture_output=True, text=True, timeout=300, check=False)


def test_worker_keeps_going_past_a_bad_range(tmp_path):
    out = tmp_path / "slice.i64"
    shutil.copy(TEMPLATE, out)
    good = {
        "name": "good",
        "start": 0x100000,
        "end": 0x100010,
        "perm": 5,
        "seg_type": ida_segment.SEG_CODE,
        "align": ida_segment.saRelDble,
        "seg_class": "CODE",
        "names": [[4, "good_mid"]],
        "content": bytes(range(16)),
        "inited": [(0, 4), (8, 8)],
    }
    empty = dict(good, name="empty", start=0x200000, end=0x200000, names=[], content=b"", inited=[])
    r = _run_worker(tmp_path, out, [empty, good])
    assert r.returncode == idaslicer.WORKER_EXIT_PROBLEMS, r.stdout + r.stderr
    problems = [line for line in r.stdout.splitlines() if line.startswith(idaslicer.WORKER_PROBLEM)]
    assert len(problems) == 1 and problems[0].startswith(f"{idaslicer.WORKER_PROBLEM}empty:")

    res = inspect(out, [(0x100000, 0x100010)])
    assert res["ranges"] == [[0, 1, 2, 3, None, None, None, None, *range(8, 16)]]
    seg = next(s for s in res["segments"] if s["start"] == 0x100000)
    assert (seg["name"], seg["end"], seg["perm"], seg["class"]) == ("good", 0x100010, 5, "CODE")
    assert res["names"]["good_mid"] == 0x100004


def test_worker_takes_the_source_compiler(tmp_path):
    """An MSVC name in a GNU template only demangles once the compiler is set."""
    out = tmp_path / "slice.i64"
    shutil.copy(TEMPLATE, out)
    entry = {
        "name": "??0bad_array_new_length@std@@QEAA@XZ_0x100000",
        "start": 0x100000,
        "end": 0x100010,
        "perm": 5,
        "seg_type": ida_segment.SEG_CODE,
        "align": ida_segment.saRelDble,
        "seg_class": "CODE",
        "names": [[0, "??0bad_array_new_length@std@@QEAA@XZ"], [8, "_ZNSt20bad_array_new_lengthC2Ev"]],
        "content": bytes(16),
    }
    r = _run_worker(tmp_path, out, [entry], ida_typeinf.COMP_MS)
    assert r.returncode == 0, r.stdout + r.stderr

    res = inspect(out)
    assert res["cc_id"] == ida_typeinf.COMP_MS
    assert res["shown_names"]["??0bad_array_new_length@std@@QEAA@XZ"] == "std::bad_array_new_length::bad_array_new_length(void)"
    assert res["shown_names"]["_ZNSt20bad_array_new_lengthC2Ev"] == "std::bad_array_new_length::bad_array_new_length(void)"


def test_worker_keeps_64bit_code_in_pe_x64(tmp_path):
    """On x86, add_segm makes a 32-bit segment even in a 64-bit database."""
    out = tmp_path / "slice.i64"
    shutil.copy(os.path.join(os.path.dirname(TEMPLATE), "pe_x64.i64"), out)
    entry = {
        "name": "code",
        "start": 0x140001000,
        "end": 0x140001010,
        "perm": 5,
        "seg_type": ida_segment.SEG_CODE,
        "align": ida_segment.saRelPara,
        "bitness": 2,
        "seg_class": "CODE",
        "content": b"\x90" * 16,
    }
    r = _run_worker(tmp_path, out, [entry])
    assert r.returncode == 0, r.stdout + r.stderr
    seg = next(s for s in inspect(out)["segments"] if s["start"] == 0x140001000)
    assert seg["bitness"] == 2


def test_worker_hard_failure(tmp_path):
    r = _run_worker(tmp_path, tmp_path / "missing" / "slice.i64", [])
    assert r.returncode == 1


@pytest.fixture
def no_window(monkeypatch):
    for name in ("show_wait_box", "replace_wait_box", "hide_wait_box", "user_cancelled"):
        monkeypatch.setattr(idaslicer.ida_kernwin, name, lambda *a: pytest.fail("used the UI"))
    monkeypatch.setattr(idaslicer, "_UI_INTERVAL", 0)


def _contents(db, path, *names):
    out = inspect(path, [(db.ea(n), db.ea(n) + 4) for n in names])
    segs = [(s["start"], s["end"]) for s in out["segments"]]
    return {n: any(s <= db.ea(n) < e for s, e in segs) for n in names}, out


def test_slice_database(db, qt, tmp_path, no_window):
    path = tmp_path / "one.i64"
    got = idaslicer.slice_database(str(path), [db.ea("root") + 4])
    assert got["ok"] and got["functions"] == 1 and not qt.box.calls, got
    has, out = _contents(db, path, "root", "leaf")
    assert has == {"root": True, "leaf": False}
    assert out["ranges"][0] == values(db.ea("root"), db.ea("root") + 4)
    assert out["names"]["root"] == db.ea("root")

    with pytest.raises(FileExistsError):
        idaslicer.slice_database(str(path), [db.ea("leaf")])
    assert idaslicer.slice_database(str(path), [db.ea("leaf")], overwrite=True)["ok"]
    assert _contents(db, path, "root", "leaf")[0] == {"root": False, "leaf": True}


def test_slice_database_depth(db):
    def functions(depth):
        return {db.label(f) for f in idaslicer.get_recursive_functions(db.ea("root"), {}, depth=depth)}

    every = functions(None)
    assert functions(0) == {"root"} < functions(1) <= every
    assert functions(100) == every


def test_slice_database_in_two_steps(db, tmp_path, no_window, worker_runs):
    path = tmp_path / "later.i64"
    msg = db.ea("g_msg")
    got = idaslicer.slice_database(str(path), [db.ea("leaf")], [(msg, msg + 4)], wait=False)
    assert got["ok"] is None and not worker_runs
    subprocess.run(got["run"], check=True, capture_output=True)
    assert _contents(db, path, "leaf", "g_msg", "root")[0] == {"leaf": True, "g_msg": True, "root": False}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["later.i64"], "job files left behind"


def test_slice_database_refuses(db, tmp_path):
    out = str(tmp_path / "x.i64")
    with pytest.raises(ValueError, match="open database"):
        idaslicer.slice_database(ida_loader.get_path(ida_loader.PATH_TYPE_IDB), [db.ea("leaf")])
    with pytest.raises(ValueError, match="no template for pe_x86"):
        idaslicer.slice_database(out, [db.ea("leaf")], file_type="pe_x86")
    with pytest.raises(ValueError, match="in no segment"):
        idaslicer.slice_database(out, [ida_ida.inf_get_max_ea() + 0x1000])
    with pytest.raises(ValueError, match="nothing is named nowhere"):
        idaslicer.slice_database(out, ["nowhere"])
    with pytest.raises(ValueError, match="open already"):
        idaslicer.slice_database(out, ["leaf"], database=str(tmp_path / "other.i64"))
    with pytest.raises(ValueError, match="nothing to slice"):
        idaslicer.slice_database(out)
    assert not os.path.exists(out)


def test_slice_with_a_patched_byte_that_had_no_value(db, tmp_path):
    bss = db.ea("g_bss")
    ida_bytes.patch_bytes(bss, b"AB")
    try:
        got = idaslicer.slice_database(str(tmp_path / "bss.i64"), ranges=[(bss, bss + 4)])
        assert got["ok"], got
        assert inspect(got["path"], [(bss, bss + 4)])["ranges"] == [[0x41, 0x42, None, None]]
    finally:
        ida_bytes.del_value(bss)
        ida_bytes.del_value(bss + 1)


def _python(*argv, cwd):
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")} | {"PYTHONPATH": os.path.dirname(HERE)}
    return subprocess.run([sys.executable, *argv], capture_output=True, text=True, check=False, env=env, cwd=cwd)


def test_outside_ida(db, tmp_path):
    source = tmp_path / "source.i64"
    assert idaslicer.slice_database(str(source), ["root"], depth=None)["ok"]
    before = source.read_bytes()

    r = _python("-m", "idaslicer", "source.i64", "out.i64", "--func", "root", "--func", hex(db.ea("leaf")), cwd=tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "2 function(s)" in r.stdout
    assert _contents(db, tmp_path / "out.i64", "root", "leaf")[0] == {"root": True, "leaf": True}

    r = _python("-m", "idaslicer", "source.i64", "out.i64", "--func", "root", cwd=tmp_path)
    assert r.returncode == 1 and "is there already" in r.stderr
    code = "import idaslicer; print(idaslicer.slice_database('py.i64', ['leaf'], database='source.i64'))"
    r = _python("-c", code, cwd=tmp_path)
    assert "'ok': True" in r.stdout, r.stdout + r.stderr
    assert source.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.i64", "py.i64", "source.i64"]


def test_help_is_the_guide(db):
    text = pydoc.plain(pydoc.render_doc(idaslicer))
    for want in ("python -m idaslicer", "wait=False", "slice_database(", "database   the .i64", "export_user_data("):
        assert want in text
    assert "SlicerTable" not in text and "_scan_worklist" not in text
    assert set(idaslicer.__all__) <= set(vars(idaslicer))
