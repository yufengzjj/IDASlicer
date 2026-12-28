"""Cut functions and data out of a large IDA database into a small one that keeps their addresses, names, types and comments.

In a script inside IDA, on the database that is open (it is only read; no window opens, the panel's list stays as it is):

    import idaslicer
    got = idaslicer.slice_database("D:/work/f.i64", ["main"], depth=1)   # main, what it calls one call down, and their data
    got["ok"], got["report"]

In Python outside IDA, on a database no one has open (the Python that IDA uses, with this package installed in it):

    idaslicer.slice_database("D:/work/f.i64", [0x401000], database="D:/work/big.i64")

or from a shell:

    python -m idaslicer big.i64 f.i64 --func main --depth 1

Where the host stops a script after a few seconds, pass wait=False and run the command it returns outside IDA:

    got = idaslicer.slice_database("D:/work/f.i64", [0x401000], depth=1, wait=False)
    got["run"]   # ["...python.exe", "...", ...]

Patched bytes go in with their patched values. export_user_data() and import_user_data() carry what a person added to the analysis
(names, types, comments, patches, decompiler edits) from one database of a binary to another.
"""

import bisect
import collections
import contextlib
import copy
import functools
import hashlib
import itertools
import json
import os
import pickle
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import types
from collections.abc import Callable, Iterable
from typing import NamedTuple, TypedDict

try:
    import ida_idaapi
except ImportError:
    import idapro  # noqa: F401 -- outside IDA, it brings the ida_* modules

import ida_auto
import ida_bytes
import ida_fixup
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_loader
import ida_moves
import ida_nalt
import ida_name
import ida_netnode
import ida_offset
import ida_pro
import ida_range
import ida_segment
import ida_typeinf
import ida_ua
import ida_xref
import idaapi
import idautils
import idc

try:
    from PySide6 import QtCore, QtWidgets
except ImportError:
    # idalib's PySide6 refuses to import outside the GUI. Only the panel classes need Qt,
    # and any name does as an empty class to define them.
    class _NoQt(types.ModuleType):
        def __getattr__(self, name):
            if name.startswith("__"):
                raise AttributeError(name)
            setattr(self, name, type(name, (), {}))
            return getattr(self, name)

    QtCore, QtWidgets = _NoQt("QtCore"), _NoQt("QtWidgets")

try:
    import ida_domain
except ImportError:
    ida_domain = None

# What help() shows.
__all__ = ["export_user_data", "import_user_data", "slice_database"]

WORKER_SCRIPT = """
import sys
import json
import pickle
import os
import time
import traceback

def progress(text):
    print("IDASLICER-PROGRESS: " + text, flush=True)

def import_analysis(plugin_dir, data):
    sys.path.insert(0, plugin_dir)
    import ida_auto
    import idaslicer

    done, problems = idaslicer.import_user_data(data)
    progress("Analysing the slice")
    ida_auto.auto_wait()
    return {"done": dict(done), "problems": problems}

def run_worker(data_path):
    try:
        import ida_domain
        import ida_ida
        import ida_nalt
        import ida_segment
        import ida_name
        import ida_netnode
        import ida_typeinf
    except ImportError:
        print(traceback.format_exc())
        sys.exit(1)

    # One line per range that did not make it in whole. The database is still
    # saved, and exit code 2 tells the plugin to report the slice as incomplete.
    problems = []
    try:
        with open(data_path, 'rb') as f:
            out_path, cc_id, imagebase, source, program_name, entries_data, analysis = pickle.load(f)

        progress("Opening the template database")
        with ida_domain.Database.open(out_path) as db:
            # IDA demangles with the compiler's demangler: in a GNU template an
            # MSVC name shows as `__0foo_std__QEAA_XZ`.
            if cc_id is not None and ida_ida.inf_get_cc_id() != cc_id:
                cc = ida_ida.compiler_info_t()
                ida_ida.inf_get_cc(cc)
                cc.id = cc_id
                if not ida_typeinf.set_compiler(cc, ida_typeinf.SETCOMP_OVERRIDE):
                    problems.append(f"compiler: could not set it to {cc_id}, so names may not demangle")
            # The slice keeps the source's addresses, so it keeps its image base
            # too; an analysis export moves addresses by the image-base difference.
            if imagebase is not None:
                ida_nalt.set_imagebase(imagebase)
            # The template's own input file says nothing about the slice.
            if source is not None:
                node = ida_netnode.netnode("$ idaslicer source", 0, True)
                node.supset(0, source[0])
                node.supset(1, source[1])
            if program_name:
                ida_nalt.set_root_filename(program_name)
            name_counts = {}
            shown = 0.0
            for i, entry_data in enumerate(entries_data):
                if time.monotonic() - shown >= 0.2:
                    shown = time.monotonic()
                    progress(f"Adding segments: {i} of {len(entries_data)}")
                name = entry_data['name']
                if name in name_counts:
                    name_counts[name] += 1
                    unique_name = f"{name}{name_counts[name]}"
                else:
                    name_counts[name] = 0
                    unique_name = name

                start, end = entry_data['start'], entry_data['end']
                try:
                    seg = db.segments.add(0, start, end, unique_name, entry_data['seg_class'])
                    if not seg:
                        problems.append(f"{unique_name}: could not add segment {hex(start)}-{hex(end)}")
                        continue
                    db.segments.set_permissions(seg, entry_data['perm'])
                    # IDA's API asks for update() after segment fields change;
                    # set_permissions() does not call it.
                    seg_obj = ida_segment.getseg(start)
                    if seg_obj is not None:
                        if entry_data.get('bitness') is not None:
                            ida_segment.set_segm_addressing(seg_obj, entry_data['bitness'])
                        if entry_data.get('seg_type') is not None:
                            seg_obj.type = entry_data['seg_type']
                        if entry_data.get('align') is not None:
                            seg_obj.align = entry_data['align']
                        seg_obj.update()
                    content = entry_data['content']
                    if content:
                        # Only the runs that had a value in the source: the rest
                        # is filler, and BSS must stay without a value.
                        runs = entry_data.get('inited')
                        if runs is None:
                            runs = [(0, len(content))]
                        for off, n in runs:
                            db.bytes.set_bytes_at(start + off, content[off:off + n])
                    for off, nm in entry_data.get('names', []):
                        ida_name.set_name(start + off, nm, ida_name.SN_NOWARN | ida_name.SN_NOCHECK)
                except Exception as e:
                    problems.append(f"{unique_name}: {type(e).__name__}: {e}")

            if analysis is not None:
                progress("Importing the analysis")
                try:
                    report = import_analysis(*analysis)
                except Exception as e:
                    traceback.print_exc()
                    report = {"done": {}, "problems": [f"{type(e).__name__}: {e}"]}
                print("IDASLICER-ANALYSIS: " + json.dumps(report), flush=True)

            # Database is saved when db.__exit__ is called
            progress("Saving the database")
    except Exception as e:
        traceback.print_exc()
        sys.exit(1)

    for p in problems:
        print("IDASLICER-PROBLEM: " + p)
    if problems:
        sys.exit(2)
    print("Successfully processed segments.")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(1)
    try:
        run_worker(sys.argv[1])
    finally:
        if "--delete" in sys.argv:
            os.remove(sys.argv[1])
            os.remove(sys.argv[0])
"""
# Must match what WORKER_SCRIPT prints and exits with.
WORKER_PROBLEM = "IDASLICER-PROBLEM: "
WORKER_PROGRESS = "IDASLICER-PROGRESS: "
WORKER_ANALYSIS = "IDASLICER-ANALYSIS: "
WORKER_EXIT_PROBLEMS = 2
# Must match the netnode WORKER_SCRIPT writes: a slice's source binary, file
# name at supval 0 and input-file MD5 (hex, "" when unknown) at supval 1.
SOURCE_NODE = "$ idaslicer source"


def source_binary() -> tuple[str, str | None]:
    """Name and MD5 (hex) of the binary this database's analysis belongs to: the
    one a slice was cut from, else the database's own input file."""
    node = ida_netnode.netnode(SOURCE_NODE, 0, False)  # ty:ignore[too-many-positional-arguments]
    if node.index() != ida_netnode.BADNODE:
        return node.supstr(0) or "", node.supstr(1) or None
    md5 = ida_nalt.retrieve_input_file_md5()
    return ida_nalt.get_root_filename(), md5.hex() if md5 else None


# --- Data Model ---


def _merge_intervals(
    intervals: Iterable[tuple[int, int]],
    touching: bool = True,
    split_at: Callable[[int], bool] | None = None,
) -> list[tuple[int, int]]:
    """Merge contiguous/overlapping intervals into runs; leave real gaps as-is.
    Accepts any iterable of ``(start, end)`` (list or set) -- it sorts a set() of them.
    With `touching=False` only real overlaps merge, and intervals that merely abut stay apart.
    `split_at(addr)` true keeps two intervals that only touch at `addr` apart;
    overlapping ones merge regardless.

    This runs *after* a scan finishes, on its results. It is not part of the
    scanner: the scan's `_Coverage` still owns termination, and nothing here
    feeds back into a worklist."""
    intervals = sorted(set(intervals))
    if not intervals:
        return []
    merged = []
    cs, ce = intervals[0]
    for s, e in intervals[1:]:
        if s < ce or (touching and s == ce and not (split_at and split_at(s))):
            ce = max(ce, e)
        else:
            merged.append((cs, ce))
            cs, ce = s, e
    merged.append((cs, ce))
    return merged


def _added_msg(added: int, extended: int) -> str:
    """Report what a scan did to the list. Merging means a discovery can land
    without creating a row -- it stretches an entry instead -- so "added 0" on
    its own would read as "nothing happened"."""
    if added and extended:
        return f"Added {added} ranges and extended {extended} existing ones."
    if extended:
        return f"Extended {extended} existing ranges."
    return f"Added {added} ranges to the slicer list."


def _is_seg_start(ea) -> bool:
    seg = ida_segment.getseg(ea)
    return seg is not None and seg.start_ea == ea


def _merge_entries(entries: list, touching: bool = True) -> list:
    """Collapse entries whose ranges touch or overlap into one entry per run.
    The entry that *starts* a run survives and is stretched to the run's end:
    its name and permissions already describe that start, and `_range_name`
    derives names from the start too, so the naming stays consistent. `sig` is
    recomputed because the range changed. `touching` as in `_merge_intervals`.

    Entries that only touch at a segment start stay apart: the second segment
    usually differs in permissions or type, and merging would give it the
    first one's."""
    by_start: dict[int, SlicerEntry] = {}
    for e in entries:
        by_start.setdefault(e.start, e)
    merged = []
    for start, end in _merge_intervals(((e.start, e.end) for e in entries), touching, _is_seg_start):
        head = by_start[start]
        if head.end != end:
            head.end = end
            head.update_sig()
        merged.append(head)
    return merged


def _export_entries(entries: list) -> list:
    """The entries as they should become segments: empty ranges dropped and
    overlapping ones merged, because two segments cannot share an address --
    `add_segm` would truncate one of them and its bytes would be lost. Entries
    that only touch keep their own attributes. Works on copies, so exporting
    never edits the list."""
    kept = [copy.copy(e) for e in entries if e.end > e.start]
    merged = _merge_entries(kept, touching=False)
    if len(merged) != len(entries):
        print(f"[IDASlicer] Export: skipped {len(entries) - len(kept)} empty range(s), merged {len(kept) - len(merged)} overlapping one(s).")
    return merged


def _worker_python() -> str:
    """The interpreter IDAPython runs on, which has `ida_domain` installed.
    sys.executable is ida.exe inside IDA, so it is looked up under sys.prefix;
    when IDA runs IDAPython in a venv, python.exe sits under Scripts there."""
    if sys.platform == "win32":
        candidates = ("python.exe", os.path.join("Scripts", "python.exe"))
    else:
        candidates = (os.path.join("bin", "python3"),)
    for name in candidates:
        path = os.path.join(sys.prefix, name)
        if os.path.isfile(path):
            return path
    raise FileNotFoundError(f"No Python interpreter found under {sys.prefix}")


def _run_worker(argv: list[str], env: dict) -> tuple[int | None, str]:
    """Run the worker, showing the progress it reports in the wait box. Returns
    its exit code and its output without the progress lines; the code is None
    when the user cancelled, which kills the worker."""
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, creationflags=subprocess.CREATE_NO_WINDOW)
    lines = queue.Queue()

    def read():
        for line in proc.stdout or ():
            lines.put(line)
        lines.put(None)

    # The UI has to keep running while the worker works: a blocking read would freeze it.
    threading.Thread(target=read, daemon=True).start()
    output = []
    status = "Starting the worker"
    shown = 0.0
    while True:
        try:
            line = lines.get(timeout=0.1)
        except queue.Empty:
            line = ""
        if line is None:
            break
        if line.startswith(WORKER_PROGRESS):
            status = line.removeprefix(WORKER_PROGRESS).strip()
        elif line:
            output.append(line)
        if _ui and time.monotonic() - shown >= _UI_INTERVAL:
            shown = time.monotonic()
            ida_kernwin.replace_wait_box(f"Creating the slice database...\n{status}")
            if ida_kernwin.user_cancelled():
                _kill_tree(proc)
                return None, "".join(output)
    return proc.wait(), "".join(output)


def _kill_tree(proc: subprocess.Popen):
    """Kill the worker and what it started: on Windows a venv's python.exe is a
    launcher that runs the real interpreter as its child."""
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, check=False, creationflags=subprocess.CREATE_NO_WINDOW)
    proc.kill()
    proc.wait()


def _remove_database(path: str, timeout: float = 5.0):
    """Delete a database and the files IDA unpacks it into, which a killed IDA
    leaves behind, waiting up to `timeout` seconds for it to let go of them."""
    base = os.path.splitext(path)[0]
    deadline = time.monotonic() + timeout
    for p in (path, *(base + ext for ext in (".id0", ".id1", ".id2", ".nam", ".til"))):
        while True:
            try:
                os.remove(p)
            except FileNotFoundError:
                pass
            except PermissionError as e:
                if time.monotonic() < deadline:
                    time.sleep(0.1)
                    continue
                print(f"[IDASlicer] Could not delete {p}: {e}")
            except OSError as e:
                print(f"[IDASlicer] Could not delete {p}: {e}")
            break


class SlicerEntry:
    def __init__(self, name, start, end, perm, seg_type, align, sig="", recursive=False, ref=None):
        self.name = name
        self.start = start
        self.end = end
        self.perm = perm  # rwx
        self.seg_type = seg_type
        self.align = align
        # True if this range was discovered by a recursive reference scan. Such
        # entries are re-scanned when their range is edited.
        self.recursive = recursive
        # Address of the instruction or pointer whose reference pulled this range
        # in, or None when nothing referenced it: a scan seed, a hand-added range,
        # or an entry saved before this field existed. Provenance only, never read
        # by the scanner.
        self.ref = ref
        self.sig = sig
        if not self.sig:
            self.update_sig()

    def update_sig(self):
        size = self.end - self.start
        if size > 0:
            content = ida_bytes.get_bytes(self.start, size)
            if content:
                self.sig = hashlib.md5(content).hexdigest()
            else:
                self.sig = "error"
        else:
            self.sig = ""

    def to_dict(self):
        return {
            "name": self.name,
            "start": self.start,
            "end": self.end,
            "perm": self.perm,
            "seg_type": self.seg_type,
            "align": self.align,
            "sig": self.sig,
            "recursive": self.recursive,
            "ref": self.ref,
        }

    @staticmethod
    def from_dict(d):
        return SlicerEntry(
            d.get("name", ""),
            d.get("start", 0),
            d.get("end", 0),
            d.get("perm", 0),
            d.get("seg_type", 0),
            d.get("align", 0),
            d.get("sig", ""),
            d.get("recursive", False),
            d.get("ref"),
        )

    def size(self):
        return self.end - self.start


def _record_origin(origins: dict, addr: int, ref_from: int | None):
    """Note that `addr` was pulled into the scan by the reference at `ref_from`.

    `origins` maps a discovered start address to the address that referenced it.
    It is provenance only: the scanner never reads it back, so it cannot affect
    which ranges are collected or when the worklists terminate.

    First discovery wins -- an address is usually reachable from several places,
    and the reference that actually pulled it in is the informative one. The None
    guard is not cosmetic: setdefault(addr, None) would plant a key and lock out
    the real referrer found later."""
    if ref_from is None:
        return
    origins.setdefault(addr, ref_from)


def _demangled(name: str) -> str:
    """`name` demangled the way IDA shows it, or unchanged if it is not mangled."""
    return ida_name.demangle_name(name, ida_ida.inf_get_short_demnames()) or name


def _display_name(name: str, start: int) -> str:
    """An entry name for the panel: `_range_name` appends `_{hex(start)}` to the
    symbol, and a mangled symbol no longer demangles with that attached."""
    base = name.removesuffix(f"_{hex(start)}")
    return _demangled(base) + name[len(base) :]


def _ref_label(ea: int | None) -> str:
    """Render a referrer address for the Ref column: an address, plus where it
    sits if that can be said more usefully than a bare number."""
    if ea is None:
        return ""
    func = ida_funcs.get_func(ea)
    if func:
        name = ida_funcs.get_func_name(func.start_ea)
        off = ea - func.start_ea
        if name:
            name = _demangled(name)
            return f"{hex(ea)} ({name}+{hex(off)})" if off else f"{hex(ea)} ({name})"
    name = ida_name.get_name(ea)
    return f"{hex(ea)} ({_demangled(name)})" if name else hex(ea)


_ADDR_QUERY = re.compile(r"0x([0-9a-f]+)", re.IGNORECASE)


def _parse_addr_query(text: str) -> int | None:
    """The address a search string names, such as "0x1000", or None."""
    m = _ADDR_QUERY.fullmatch(text.strip())
    return int(m[1], 16) if m else None


def get_seg_class(seg_type):
    if seg_type == ida_segment.SEG_CODE:
        return "CODE"
    elif seg_type == ida_segment.SEG_BSS:
        return "BSS"
    return "DATA"


def _default_bitness() -> int:
    """The open database's segment bitness code: 0, 1 or 2 for 16, 32 or 64 bits."""
    if ida_ida.inf_is_64bit():
        return 2
    return 1 if ida_ida.inf_is_32bit_exactly() else 0


def _seg_bitness(ea: int) -> int:
    """Bitness code of the segment holding ea. A range must carry it: on x86,
    add_segm makes a 32-bit segment even in a 64-bit database."""
    s = ida_segment.getseg(ea)
    return s.bitness if s is not None else _default_bitness()


# Schema version for the pickled .seg payload (a plain dict). Bump when the
# field set changes incompatibly.
SEG_FILE_VERSION = 1


class _SegUnpickler(pickle.Unpickler):
    """A .seg holds only dicts, lists, tuples, bytes, str, int, bool and None.
    Pickle loads those without looking up a class, except that protocols 0-2
    store bytes through `_codecs.encode`, which is harmless. Refusing every
    other lookup keeps a crafted .seg from running code when it is imported."""

    def find_class(self, module, name):
        if (module, name) == ("_codecs", "encode"):
            return super().find_class(module, name)
        raise pickle.UnpicklingError(f"{module}.{name} is not allowed in a .seg file")


def _truncate_filename_name(name, suffix, max_bytes=255):
    """Truncate only the variable `name` portion so that `name + suffix` fits
    within `max_bytes` (UTF-8), keeping the metadata `suffix` intact so the
    filename remains parseable on import."""
    budget = max_bytes - len(suffix.encode("utf-8"))
    if budget <= 0:
        return ""
    encoded = name.encode("utf-8")
    if len(encoded) <= budget:
        return name
    # 'ignore' drops any trailing incomplete multi-byte sequence
    return encoded[:budget].decode("utf-8", errors="ignore")


def _read_range(ea: int, size: int) -> tuple[bytes | None, list[tuple[int, int]]]:
    """The bytes of [ea, ea + size), and the (offset, length) runs of them that
    have a value. Bytes without one (BSS, extern) still read back as filler, so
    only the runs may be written out: writing the filler would turn memory that
    starts zeroed into garbage. With no run at all the content is b"", which a
    .seg and the worker both take as a range declared without bytes. Returns
    (None, []) if nothing can be read."""
    if size <= 0:
        return None, []
    got = ida_bytes.get_bytes_and_mask(ea, size)
    if not got:
        return None, []
    content, mask = got
    if len(mask) != (size + 7) // 8:
        # Not the documented bitmap: treat every byte as having a value.
        return content, [(0, len(content))]
    bits = int.from_bytes(mask, "little") & ((1 << size) - 1)
    runs = []
    off = 0
    while bits >> off:
        x = bits >> off
        off += (x & -x).bit_length() - 1  # skip bytes without a value
        x = bits >> off
        n = (x ^ (x + 1)).bit_length() - 1  # count the bytes with one
        runs.append((off, n))
        off += n
    return (content if runs else b""), runs


# Scanner tuning and analysis export options, edited via the panel's Settings
# button and persisted globally in idaslicer_config.json.
#
# Module-level rather than plugin attributes because the scanner is a tree of
# free functions that never receives the plugin instance -- threading these
# through collect_recursive_ranges -> _drain_functions -> _scan_worklist ->
# check_* would touch a dozen signatures to deliver two values.
class Settings(TypedDict):
    max_explore_len: int
    skip_named_data: bool
    export_all_types: bool


DEFAULT_SETTINGS: Settings = {
    "max_explore_len": 128,
    "skip_named_data": False,
    "export_all_types": False,
}
SETTINGS = DEFAULT_SETTINGS.copy()


def _apply_stored_settings(stored):
    """Copy validated values out of a loaded config into SETTINGS.

    Validated rather than trusted: idaslicer_config.json is hand-editable, and a
    bad type here would not surface until it blew up deep inside a scan. The
    bool check on max_explore_len is not redundant -- bool is an int subclass, so
    a JSON `true` would otherwise sail through as a length."""
    if not isinstance(stored, dict):
        return
    val = stored.get("max_explore_len")
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        SETTINGS["max_explore_len"] = val
    for key in ("skip_named_data", "export_all_types"):
        val = stored.get(key)
        if isinstance(val, bool):
            SETTINGS[key] = val


def _marks_object(flags) -> bool:
    # Not has_any_name: IDA keeps a dummy name after its last xref is gone, and
    # such a name says nothing about where an object starts.
    return ida_bytes.has_name(flags) or ida_bytes.has_xref(flags)


def _ends_unexplored_run(flags) -> bool:
    return not ida_bytes.is_unknown(flags) or _marks_object(flags)


def get_loose_data_range(ea, max_explore_len=0):
    """The data from `ea` up to the next referenced address, real name, code,
    or segment end, item by item: without type information, the next
    referenced address is the best guess at where the object ends. Capped at
    `max_explore_len` bytes, except where `ea` has no value (BSS): such a range
    costs nothing to carry, and cutting it short would leave the object
    partly outside the slice."""
    end_ea = ea
    seg = ida_segment.getseg(ea)
    seg_end = seg.end_ea if seg else idaapi.BADADDR
    capped = ida_bytes.is_loaded(ea)
    while True:
        if end_ea == idaapi.BADADDR or end_ea >= seg_end or not ida_bytes.is_mapped(end_ea):
            break
        flags = ida_bytes.get_flags(end_ea)
        if end_ea != ea and (_marks_object(flags) or ida_bytes.is_code(flags)):
            break
        if not capped and ida_bytes.is_unknown(flags):
            # One search instead of a step per byte: every unexplored byte is an
            # item of its own, and a BSS can hold millions of them.
            next_ea = ida_bytes.next_that(end_ea, seg_end, _ends_unexplored_run)
            if next_ea == idaapi.BADADDR:
                next_ea = seg_end
        else:
            next_ea = ida_bytes.get_item_end(end_ea)
        if next_ea <= end_ea or next_ea == idaapi.BADADDR:
            break
        end_ea = next_ea
        if max_explore_len <= 0 or (capped and end_ea - ea >= max_explore_len):
            break
    return ida_range.range_t(ea, end_ea)


def _merge_code_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge per-instruction intervals into contiguous code runs.leave gaps as it is"""
    if not intervals:
        return []
    intervals.sort()
    merged = []
    cs, ce = intervals[0]
    for s, e in intervals[1:]:
        if s <= ce:  # contiguous / overlapping instructions
            ce = max(ce, e)
        else:
            merged.append((cs, ce))
            cs, ce = s, e
    merged.append((cs, ce))
    return merged


def reconstruct_func_range(start_ea) -> list[tuple[int, int]]:
    """Best-effort reconstruction of a function's extent when IDA has NOT
    defined a function at `start_ea` -- e.g. a control-flow-flattened or
    obfuscated routine that has data (jump tables / inline constants) embedded
    between its code blocks, which makes IDA refuse to create a function.

    Floods intra-procedural control flow from `start_ea`: follows fall-through
    and local jump targets, but NOT calls (BL/CALL target other functions) and
    does not cross into a different already-defined function (tail calls).

    Returns a LIST of (start, end) ranges -- the reached code blocks, without
    embedded pure-data gaps bridged."""
    visited = set()
    stack = [start_ea]
    intervals = []

    def _is_other_func_start(ea):
        f = ida_funcs.get_func(ea)
        return f is not None and f.start_ea == ea and f.start_ea != start_ea

    while stack:
        ea = stack.pop()
        if ea == idaapi.BADADDR or ea in visited or not ida_bytes.is_mapped(ea):
            continue
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            continue
        insn = ida_ua.insn_t()  # ty:ignore[missing-argument]
        size = ida_ua.decode_insn(insn, ea)
        if size <= 0:
            continue
        visited.add(ea)
        intervals.append((ea, ea + size))

        # Follow jump targets that stay within this procedure. Skip calls and
        # jumps that land on the start of another defined function (tail calls).
        for to, xtype in _far_refs(ea):
            if xtype in (ida_xref.fl_JN, ida_xref.fl_JF) and not _is_other_func_start(to):
                stack.append(to)

        # IDA marks the next instruction as reached by flow only when this one
        # can fall through: not after RET, an unconditional or indirect jump, or
        # a call that does not return.
        nxt = ea + size
        if ida_bytes.is_flow(ida_bytes.get_flags(nxt)) and not _is_other_func_start(nxt):
            stack.append(nxt)

    return _merge_code_intervals(intervals)


class _ScanResult(NamedTuple):
    ranges: list
    added: int
    extended: int
    cancelled: bool


class ScanCancelled(Exception):
    """The user cancelled a scan or an export. `ranges` is what a scan had collected by then."""

    def __init__(self, ranges=None):
        super().__init__("cancelled")
        self.ranges = ranges or []


_UI_INTERVAL = 0.1
_last_cancel_check = 0.0
_status = None
_ui = True


@contextlib.contextmanager
def _without_ui():
    """No wait box and no question whether the user cancelled while the block runs."""
    global _ui
    saved, _ui = _ui, False
    try:
        yield
    finally:
        _ui = saved


@contextlib.contextmanager
def _progress(status):
    """Show `status()` in the wait box while the block runs, at each UI query of `_check_cancel`."""
    global _status
    saved, _status = _status, status
    try:
        yield
    finally:
        _status = saved


def _check_cancel():
    """Raise ScanCancelled if the user pressed Cancel on the wait box. Asks the
    UI at most every 0.1 s, since this sits in the scanner's inner loops."""
    global _last_cancel_check
    if not _ui:
        return
    now = time.monotonic()
    if now - _last_cancel_check < _UI_INTERVAL:
        return
    _last_cancel_check = now
    if _status is not None:
        ida_kernwin.replace_wait_box(_status())
    if ida_kernwin.user_cancelled():
        raise ScanCancelled()


class _Coverage:
    """Union of the ranges a scan has processed, as sorted, disjoint runs.

    A range is skipped once every byte of it has been scanned, even if no single
    processed range covers it. Each processed range adds at least one new byte
    to the union, which is what makes the worklists terminate."""

    def __init__(self):
        self.starts = []
        self.ends = []

    def covers(self, start: int, end: int) -> bool:
        i = bisect.bisect_right(self.starts, start) - 1
        return i >= 0 and end <= self.ends[i]

    def add(self, start: int, end: int):
        i = bisect.bisect_left(self.ends, start)
        j = bisect.bisect_right(self.starts, end)
        if i < j:
            start = min(start, self.starts[i])
            end = max(end, self.ends[j - 1])
        self.starts[i:j] = [start]
        self.ends[i:j] = [end]


class _FuncQueue:
    """Functions a scan still has to visit. `seen` spans the whole scan, so the
    call graph below a function is walked once, however many references reach
    it. Passing None instead of a queue turns call-following off."""

    def __init__(self):
        self.pending = collections.deque()
        self.seen = set()

    def add_closure(self, ea: int, origins: dict, ref_from: int | None = None):
        self.pending.extend(get_recursive_functions(ea, origins, ref_from, self.seen))

    def status(self, collected: list):
        return lambda: f"Scanning references...\n{len(self.seen)} functions found, {len(self.pending)} waiting, {len(collected)} ranges collected"


def _inside_func(func, start: int, end: int) -> bool:
    """True if [start, end) lies within one chunk of `func`, entry or tail."""
    if func.end_ea == idaapi.BADADDR:
        return False
    chunk = ida_funcs.get_fchunk(start)
    return chunk is not None and end <= chunk.end_ea and ida_funcs.func_contains(func, start)


def _data_target_range(ea: int, max_explore_len: int) -> ida_range.range_t:
    """The range to collect for a reference to data at `ea`: from the head of
    the item it lands in -- code handed a pointer into a struct or array may
    reach the fields before it too -- through the whole item, and on to where
    `get_loose_data_range` thinks the object ends. IDA often types only the
    first field of a struct or the first element of a table."""
    head = ida_bytes.get_item_head(ea)
    size = max(ida_bytes.get_item_size(head), 1)
    if max_explore_len <= 0:
        return ida_range.range_t(head, head + size)
    loose = get_loose_data_range(head, max(max_explore_len, size))
    return ida_range.range_t(head, max(head + size, loose.end_ea))


def check_func_range(
    ranges,
    ref: int,
    cur_func: ida_funcs.func_t,
    funcs_to_export: _FuncQueue | None,
    processed_ranges: _Coverage,
    origins: dict,
    ref_from: int | None = None,
):
    """check the possible func range(or just a commom code chunk)

    `ref_from` is the address whose reference reached `ref`, recorded as the
    provenance of every range this adds. The reconstructed blocks all inherit it:
    only the block holding `ref` is reached by the reference itself, but the rest
    come in as a consequence of it, which is what the Ref column reports."""
    func = ida_funcs.get_func(ref)
    if func and func.start_ea != cur_func.start_ea:
        if ref == func.start_ea:
            if funcs_to_export is not None:
                funcs_to_export.add_closure(func.start_ea, origins, ref_from)
        else:
            if func.start_ea <= ref < func.end_ea:
                r = ida_range.range_t(ref, func.end_ea)
                if not processed_ranges.covers(ref, func.end_ea):
                    _record_origin(origins, ref, ref_from)
                    ranges.append(r)
            else:
                for s, e in reconstruct_func_range(ref):
                    r = ida_range.range_t(s, e)
                    if not processed_ranges.covers(s, e):
                        _record_origin(origins, s, ref_from)
                        ranges.append(r)
    elif not func:
        for s, e in reconstruct_func_range(ref):
            r = ida_range.range_t(s, e)
            if not processed_ranges.covers(s, e):
                _record_origin(origins, s, ref_from)
                ranges.append(r)


_CALLS = (ida_xref.fl_CN, ida_xref.fl_CF)


def _far_refs(ea) -> list[tuple[int, int]]:
    """IDA's far xrefs from `ea` as (target, type), plus a branch target operand
    that no xref points at: `fl_CN` on a call, `fl_JN` otherwise. In a dyld shared
    cache most calls and tail calls into a module loaded later carry no xref, and
    objc analysis points an `objc_msgSend` call at the method it resolved -- often
    in OBJC_UNDEF -- instead of the stub."""
    refs = [(x.to, x.type) for x in idautils.XrefsFrom(ea, ida_xref.XREF_FAR)]
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return refs
    insn = ida_ua.insn_t()  # ty:ignore[missing-argument]
    if ida_ua.decode_insn(insn, ea) == 0:
        return refs
    xtype = None
    for op in insn.ops:
        if op.type == idaapi.o_void:
            break
        if op.type in (idaapi.o_near, idaapi.o_far) and _code_head(op.addr) is not None and all(t != op.addr for t, _ in refs):
            if xtype is None:
                xtype = ida_xref.fl_CN if ida_idp.is_call_insn(ea) else ida_xref.fl_JN
            refs.append((op.addr, xtype))
    return refs


def check_c_ref_range(
    ranges,
    addr: int,
    cur_range: tuple[int, int],
    cur_func: ida_funcs.func_t,
    funcs_to_export: _FuncQueue | None,
    processed_ranges: _Coverage,
    origins: dict,
):
    """check code ref at addr"""
    for to, xtype in _far_refs(addr):
        if cur_range[0] <= to < cur_range[1]:
            continue
        if xtype in _CALLS:
            # A call into something that is not code (OBJC_UNDEF) has nothing to collect.
            if funcs_to_export is not None and _code_head(to) is not None:
                funcs_to_export.add_closure(to, origins, addr)
            continue
        check_func_range(ranges, to, cur_func, funcs_to_export, processed_ranges, origins, addr)


def check_orphan_jumps(
    ranges,
    cur_range: tuple[int, int],
    cur_func: ida_funcs.func_t,
    funcs_to_export: _FuncQueue | None,
    processed_ranges: _Coverage,
    origins: dict,
):
    """Follow jumps from inside a function's chunk to code that no function
    owns -- the function's own control flow that IDA left out of its chunks,
    e.g. after its bounds were set by hand. `_scan_worklist` checks only the
    last instruction of such a chunk for everything else."""
    for head in idautils.Heads(*cur_range):
        for to, xtype in _far_refs(head):
            if xtype not in (ida_xref.fl_JN, ida_xref.fl_JF) or cur_range[0] <= to < cur_range[1]:
                continue
            if ida_funcs.get_func(to) is None:
                check_func_range(ranges, to, cur_func, funcs_to_export, processed_ranges, origins, head)


def _is_call(ea) -> bool:
    # A call followed by another function's start is a noreturn call IDA took
    # for one that returns, not a split function.
    return any(xtype in _CALLS for _, xtype in _far_refs(ea))


def check_fall_through(
    ranges,
    cur_range: tuple[int, int],
    cur_func: ida_funcs.func_t,
    funcs_to_export: _FuncQueue | None,
    processed_ranges: _Coverage,
    origins: dict,
):
    """Follow code that runs off the end of `cur_range` without a jump, which
    the XREF_FAR walks never see. Without symbols IDA may end a function where
    execution goes on -- after a leading `nop` it took for padding -- and start
    another there. That code is the rest of this function, so it is collected
    in both modes, like a chunk."""
    end = cur_range[1]
    if not ida_bytes.is_flow(ida_bytes.get_flags(end)):
        return
    last = ida_bytes.prev_head(end, cur_range[0])
    func = ida_funcs.get_func(end)
    if func is None:
        check_func_range(ranges, end, cur_func, funcs_to_export, processed_ranges, origins, last)
        return
    if func.start_ea == end != cur_func.start_ea and not _is_call(last) and not processed_ranges.covers(end, func.end_ea):
        _record_origin(origins, end, last)
        ranges.append(ida_range.range_t(end, func.end_ea))


def get_ref_from_insn(ea):
    insn = ida_ua.insn_t()  # ty:ignore[missing-argument]
    if ida_ua.decode_insn(insn, ea) == 0:
        return None

    # Not ADRP: its operand is only the 4 KB page, and the offset that makes it
    # an address is on a later instruction.
    if insn.get_canon_mnem() not in ("ADR", "ADRL", "LDR"):
        return None
    for op in insn.ops:
        if op.type in (idaapi.o_mem, idaapi.o_imm, idaapi.o_far, idaapi.o_near):
            if op.addr != 0 and op.addr != idaapi.BADADDR:
                return op.addr
            if op.value != 0 and op.value != idaapi.BADADDR:
                return op.value
    return None


def _insn_data_refs(ea) -> list[int]:
    """Every data target IDA recorded on the instruction at `ea`, whatever the
    mnemonic or architecture: an ADRP shared by several globals carries a xref
    to only one of them, and the rest sit on the ADD/STR/LDRB/LDP that use it.
    Decoding the operand is only a fallback, for an ADR/ADRL/LDR that IDA left
    without a xref."""
    refs = [x.to for x in idautils.XrefsFrom(ea, ida_xref.XREF_DATA)]
    if not refs and ida_bytes.is_code(ida_bytes.get_flags(ea)):
        o_ref = get_ref_from_insn(ea)
        if o_ref is not None:
            refs.append(o_ref)
    return refs


def _code_head(ea) -> int | None:
    """Start of the instruction `ea` falls in, or None if it is not code. Judged
    by the item head, so a pointer into the middle of an instruction (an ARM32
    Thumb pointer is the address + 1) still counts as one to code."""
    head = ida_bytes.get_item_head(ea)
    return head if ida_bytes.is_code(ida_bytes.get_flags(head)) else None


def _same_func(ea, func) -> bool:
    """True if `ea` belongs to `func`. Its chunks are all collected already, so
    a reference back into it must not start a call-graph walk -- in
    non-recursive mode that walk would pull in the whole closure."""
    f = ida_funcs.get_func(ea)
    return f is not None and f.start_ea == func.start_ea


def check_o_ref_range(
    ranges,
    cur_range: tuple[int, int],
    cur_func: ida_funcs.func_t,
    funcs_to_export: _FuncQueue | None,
    processed_ranges: _Coverage,
    origins: dict,
    skip_named_data: bool | None = None,
    max_explore_len: int | None = None,
):
    """check code opraand ref in cur_range"""
    # None means "whatever the panel is set to". Resolved here rather than in the
    # signature because default arguments are bound once at import, which would
    # freeze the setting at its startup value.
    if skip_named_data is None:
        skip_named_data = SETTINGS["skip_named_data"]
    if max_explore_len is None:
        max_explore_len = SETTINGS["max_explore_len"]
    for head in idautils.Heads(*cur_range):
        for o_ref in _insn_data_refs(head):
            if cur_range[0] <= o_ref < cur_range[1]:
                continue
            if o_ref == idaapi.BADADDR or not ida_bytes.is_mapped(o_ref):
                continue
            o_flags = ida_bytes.get_flags(o_ref)
            code_head = _code_head(o_ref)
            if code_head is not None:
                if funcs_to_export is not None and not _same_func(code_head, cur_func):
                    funcs_to_export.add_closure(code_head, origins, head)
            elif not (skip_named_data and ida_bytes.has_name(o_flags)):
                r = _data_target_range(o_ref, max_explore_len)
                if not processed_ranges.covers(r.start_ea, r.end_ea):
                    _record_origin(origins, r.start_ea, head)
                    ranges.append(r)


def _segment_has_fixups(seg) -> bool:
    if ida_fixup.exists_fixup(seg.start_ea):
        return True
    return ida_fixup.get_next_fixup_ea(seg.start_ea) < seg.end_ea


def _data_pointers(start: int, end: int, ptr_size: int) -> dict[int, int]:
    """Candidate pointers stored in the data at [start, end), as {target: address
    it was found at}. Two sources, because each misses what the other sees:

    - IDA's data xrefs cover the offsets it typed, at any width. Inside an array
      or struct they sit on the element or member, not on the item head, hence
      the walk over every 4-aligned address.
    - Raw values from pointer-aligned slots cover pointers IDA never typed. A
      lone pointer-sized item is read wherever it sits, aligned or not. Where
      the image records a fixup for each of its pointers, only slots with one
      are read: a PE with base relocations does so throughout, other formats
      in the segments that have any. (In a DLL based at 0x100000000, an RVA
      followed by a dword 1 reads as a pointer into the image.)

    Code, strings and bytes without a value are skipped: the last hold no
    pointer, and reading them would make a large BSS cost a slot per 8 bytes."""
    byteorder = "big" if ida_ida.inf_is_be() else "little"
    pe_relocated = ida_ida.inf_get_filetype() == ida_ida.f_PE and ida_fixup.get_first_fixup_ea() != idaapi.BADADDR
    fixups_required = {}
    found = {}
    ea = start
    while ea < end:
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.is_unknown(flags):
            # Each unexplored byte is an item of its own; take the whole run.
            item_end = ida_bytes.next_head(ea, end)
        else:
            item_end = ida_bytes.get_item_end(ea)
            flags = ida_bytes.get_flags(ida_bytes.get_item_head(ea))
        if item_end == idaapi.BADADDR or item_end > end:
            item_end = end
        if item_end <= ea:
            break
        if not (ida_bytes.is_code(flags) or ida_bytes.is_strlit(flags)):
            data, runs = _read_range(ea, item_end - ea)
            if data:
                seg = ida_segment.getseg(ea)
                if seg is not None and seg.start_ea not in fixups_required:
                    fixups_required[seg.start_ea] = pe_relocated or _segment_has_fixups(seg)
                need_fixup = seg is not None and fixups_required[seg.start_ea]
                for off, n in runs:
                    lo, hi = ea + off, ea + off + n
                    first = lo if hi - lo == ptr_size == item_end - ea else (lo + ptr_size - 1) // ptr_size * ptr_size
                    for slot in range(first, hi - ptr_size + 1, ptr_size):
                        if need_fixup and not ida_fixup.exists_fixup(slot):
                            continue
                        found.setdefault(int.from_bytes(data[slot - ea : slot - ea + ptr_size], byteorder), slot)
            if runs and not ida_bytes.is_unknown(flags):
                for a in [ea, *range((ea + 4) // 4 * 4, item_end, 4)]:
                    for x in idautils.XrefsFrom(a, ida_xref.XREF_DATA):
                        found.setdefault(x.to, a)
        ea = item_end
    return found


def check_d_ref_range(
    ranges,
    cur_range: tuple[int, int],
    cur_func: ida_funcs.func_t,
    funcs_to_export: _FuncQueue | None,
    processed_ranges: _Coverage,
    origins: dict,
    skip_named_data: bool | None = None,
    max_explore_len: int | None = None,
):
    """check data ref"""
    if skip_named_data is None:
        skip_named_data = SETTINGS["skip_named_data"]
    if max_explore_len is None:
        max_explore_len = SETTINGS["max_explore_len"]
    ptr_size = ida_ida.inf_get_app_bitness() // 8
    for ptr, src in _data_pointers(cur_range[0], cur_range[1], ptr_size).items():
        if (
            not (cur_range[0] <= ptr < cur_range[1]) and ptr != 0 and ptr != idaapi.BADADDR and ida_bytes.is_mapped(ptr)
            # need the name have to include ranges in SEG_XTRN
            # and ida_segment.segtype(ptr) != ida_segment.SEG_XTRN
        ):
            flags = ida_bytes.get_flags(ptr)
            # The referrer is `src`, the address the pointer was read from,
            # not the item it points at.
            code_head = _code_head(ptr)
            if code_head is not None:
                if funcs_to_export is not None and not _same_func(code_head, cur_func):
                    funcs_to_export.add_closure(code_head, origins, src)
            elif not (skip_named_data and ida_bytes.has_name(flags)):
                r = _data_target_range(ptr, max_explore_len)
                if not processed_ranges.covers(r.start_ea, r.end_ea):
                    _record_origin(origins, r.start_ea, src)
                    ranges.append(r)


def get_recursive_functions(start_ea, origins: dict, ref_from: int | None = None, seen: set | None = None, depth: int | None = None) -> list[int]:
    """Start addresses of the functions reachable from `start_ea`, `start_ea`'s
    own function included. A call to code that no function owns is returned too,
    without walking into it: `_scan_func_ranges` reconstructs and scans it.

    Functions already in `seen` are neither returned nor walked again, and
    everything returned is added to it.

    Records each function's referrer into `origins` as it goes: the call graph is
    walked here, so this is the only place that knows which instruction reached a
    given callee. `ref_from` is the referrer of `start_ea` itself (None at a seed).
    `depth` is how many calls down to go; None is no limit."""
    if seen is None:
        seen = set()
    to_export = []
    stack = collections.deque([(start_ea, 0)])
    _record_origin(origins, start_ea, ref_from)

    while stack:
        _check_cancel()
        ea, level = stack.popleft()
        func = ida_funcs.get_func(ea)
        func_ea = func.start_ea if func else ea
        if func_ea in seen:
            continue
        seen.add(func_ea)
        to_export.append(func_ea)
        if level == depth:
            continue

        for head in idautils.FuncItems(func_ea):
            for to, xtype in _far_refs(head):
                called_func = ida_funcs.get_func(to)
                if called_func and called_func.start_ea != func_ea:
                    if called_func.start_ea not in seen:
                        _record_origin(origins, called_func.start_ea, head)
                        stack.append((called_func.start_ea, level + 1))
                elif not called_func and xtype in _CALLS and to not in seen and _code_head(to) is not None:
                    _record_origin(origins, to, head)
                    seen.add(to)
                    to_export.append(to)

    return to_export


def _referenced_addrs(start: int, end: int):
    """Addresses in [start, end) that something refers to."""
    ea = start if ida_bytes.has_xref(ida_bytes.get_flags(start)) else ida_bytes.next_that(start, end, ida_bytes.has_xref)
    while ea != idaapi.BADADDR and ea < end:
        yield ea
        ea = ida_bytes.next_that(ea, end, ida_bytes.has_xref)


def get_caller_cluster(ea) -> list[int]:
    """The code of IDA's "Xrefs graph to" at `ea`: the function there and every
    function that refers to it, followed up transitively, as start addresses
    (BFS order, `ea`'s own first). A reference to any address in a function
    counts, and so does falling through into its start. Data on the way -- a
    function pointer table, a vtable -- is passed through: whatever refers to a
    data item refers to the code it points at. Code no function owns is a node
    too, extended by `reconstruct_func_range`."""
    cluster = []
    seen = set()
    work = collections.deque([ea])
    with _progress(lambda: f"Finding callers...\n{len(cluster)} functions found, {len(work)} references waiting"):
        while work:
            _check_cancel()
            ref = work.popleft()
            flags = ida_bytes.get_flags(ref)
            func = ida_funcs.get_func(ref)
            node = func.start_ea if func else ida_bytes.get_item_head(ref)
            if node in seen:
                continue
            seen.add(node)

            if func:
                cluster.append(node)
                targets = [h for h in idautils.FuncItems(node) if ida_bytes.has_xref(ida_bytes.get_flags(h))]
                if ida_bytes.is_flow(ida_bytes.get_flags(node)):
                    prev = ida_bytes.prev_head(node, 0)
                    if prev != idaapi.BADADDR and not _is_call(prev):
                        work.append(prev)
            elif ida_bytes.is_code(flags):
                cluster.append(node)
                targets = [a for s, e in reconstruct_func_range(node) for a in _referenced_addrs(s, e)]
            else:
                targets = _referenced_addrs(node, node + max(ida_bytes.get_item_size(node), 1))
            for target in targets:
                work.extend(x.frm for x in idautils.XrefsTo(target, ida_xref.XREF_FAR))
    return cluster


class _NoFunc:
    """Sentinel passed as `cur_func` when scanning a range that is not inside a
    function. Its `start_ea` (BADADDR, or an address no function contains) never
    matches a real function start, so nothing is wrongly skipped; `end_ea` of
    BADADDR is what marks it as no real function."""

    def __init__(self, start_ea: ida_idaapi.ea_t = idaapi.BADADDR):
        self.start_ea = start_ea
        self.end_ea = idaapi.BADADDR
        self.flags = 0


_NO_FUNC = _NoFunc()


def _scan_worklist(
    all_ranges: Iterable,
    cur_func,
    collected: list,
    funcs_to_export: _FuncQueue | None,
    processed_ranges: _Coverage,
    origins: dict,
):
    """Drain a worklist of ranges, recording each into `collected` and appending
    newly discovered code/data ranges (back onto the worklist) and referenced
    functions (onto `funcs_to_export`, unless it is None). `cur_func` is the
    function the seed ranges belong to (or `_NO_FUNC` for loose ranges).

    `origins` is filled in by the check_* helpers as they discover ranges; it is
    write-only here, so provenance cannot influence what gets collected."""
    work = collections.deque(all_ranges)
    while work:
        _check_cancel()
        r = work.popleft()
        start, end = r.start_ea, r.end_ea
        if start >= end:
            continue
        if processed_ranges.covers(start, end):
            continue

        collected.append((start, end))

        flags = ida_bytes.get_flags(start)
        if ida_bytes.is_code(flags):
            if _inside_func(cur_func, start, end):
                check_c_ref_range(work, ida_bytes.prev_head(end, start), (start, end), cur_func, funcs_to_export, processed_ranges, origins)
                check_orphan_jumps(work, (start, end), cur_func, funcs_to_export, processed_ranges, origins)
            else:
                for head in idautils.Heads(start, end):
                    check_c_ref_range(work, head, (start, end), cur_func, funcs_to_export, processed_ranges, origins)
            check_fall_through(work, (start, end), cur_func, funcs_to_export, processed_ranges, origins)
            check_o_ref_range(work, (start, end), cur_func, funcs_to_export, processed_ranges, origins)
        else:
            check_d_ref_range(work, (start, end), cur_func, funcs_to_export, processed_ranges, origins)

        processed_ranges.add(start, end)


def _scan_func_ranges(func, collected: list, funcs_to_export: _FuncQueue | None, processed_ranges: _Coverage, origins: dict):
    """Scan a single function's ranges via the shared worklist driver."""
    all_ranges = []
    if func.end_ea == ida_idaapi.BADADDR:
        for s, e in reconstruct_func_range(func.start_ea):
            if not processed_ranges.covers(s, e):
                all_ranges.append(ida_range.range_t(s, e))
    else:
        ranges = ida_range.rangeset_t()  # ty:ignore[missing-argument]
        ida_funcs.get_func_ranges(ranges, func)
        all_ranges = [ranges.getrange(i) for i in range(ranges.nranges())]
    all_ranges.sort(key=lambda r: (0 if r.start_ea == func.start_ea else 1, r.start_ea))
    # These chunks come from IDA's function extents, not from a reference, so no
    # check_* helper recorded them. Attribute them to whatever referenced the
    # function -- already in `origins` from the call-graph walk, and absent for a
    # seed. The chunk starting at func.start_ea keeps its own entry either way.
    seed_ref = origins.get(func.start_ea)
    for r in all_ranges:
        _record_origin(origins, r.start_ea, seed_ref)
    _scan_worklist(all_ranges, func, collected, funcs_to_export, processed_ranges, origins)


def _drain_functions(funcs_to_export: _FuncQueue, collected: list, processed_ranges: _Coverage, origins: dict):
    """Scan every function on the queue, which grows as references are discovered."""
    processed_funcs = set()
    while funcs_to_export.pending:
        _check_cancel()
        ea = funcs_to_export.pending.popleft()
        if ea in processed_funcs:
            continue
        func = ida_funcs.get_func(ea) or _NoFunc(ea)
        processed_funcs.add(func.start_ea)
        _scan_func_ranges(func, collected, funcs_to_export, processed_ranges, origins)


@contextlib.contextmanager
def _keep_partial(collected: list):
    """Re-raise a cancel with the ranges collected so far attached."""
    try:
        yield
    except ScanCancelled:
        raise ScanCancelled(collected) from None


# The collectors below take `origins` as a caller-owned dict rather than
# returning it, so their (start, end) return value stays what every caller
# already expects. Pass {} when the provenance is not wanted. Each raises
# ScanCancelled, carrying what it had collected, if the user cancels.


def collect_function_ranges(ea, origins: dict | None = None) -> list:
    """Non-recursive counterpart of `collect_recursive_ranges`: the function at
    `ea` -- or, where IDA defined none, the blocks `reconstruct_func_range`
    finds -- plus the data it references. No call is followed, and no function
    whose address is taken or stored."""
    if origins is None:
        origins = {}
    collected = []
    with _keep_partial(collected):
        _scan_func_ranges(ida_funcs.get_func(ea) or _NoFunc(ea), collected, None, _Coverage(), origins)
    return collected


def collect_recursive_ranges(start_ea, origins: dict | None = None) -> list:
    """Collect the range of the function at `start_ea` plus all code/data ranges
    it references, recursively following the discovered functions/ranges.

    Returns a list of (start_ea, end_ea) tuples. `origins`, if given, is filled
    with {discovered start: referring address}; `start_ea` is the seed and so
    never appears in it."""
    if origins is None:
        origins = {}
    queue = _FuncQueue()
    collected = []
    with _keep_partial(collected), _progress(queue.status(collected)):
        queue.add_closure(start_ea, origins)
        _drain_functions(queue, collected, _Coverage(), origins)
    return collected


def collect_recursive_ranges_from_range(start, end, origins: dict | None = None) -> list:
    """Like `collect_recursive_ranges`, but seeded from an arbitrary range
    instead of a function. Used when an existing range is edited: the new range
    is scanned for references and everything reachable is collected.

    The seed range itself is included in the result."""
    if origins is None:
        origins = {}
    processed_ranges = _Coverage()
    queue = _FuncQueue()
    collected = []
    cur_func = ida_funcs.get_func(start) or _NoFunc(start)
    with _keep_partial(collected), _progress(queue.status(collected)):
        _scan_worklist([ida_range.range_t(start, end)], cur_func, collected, queue, processed_ranges, origins)
        _drain_functions(queue, collected, processed_ranges, origins)
    return collected


def collect_recursive_ranges_from_ranges(seed_ranges, origins: dict | None = None) -> list:
    """Like `collect_recursive_ranges_from_range`, but seeded from several loose
    ranges at once (e.g. the blocks returned by `reconstruct_func_range` for a
    function IDA never defined). The seeds are treated as not belonging to any
    function (`_NO_FUNC`); each is scanned for references and everything
    reachable is collected. The seed ranges themselves are included."""
    if origins is None:
        origins = {}
    processed_ranges = _Coverage()
    queue = _FuncQueue()
    collected = []
    seeds = [ida_range.range_t(s, e) for s, e in seed_ranges if s < e]
    with _keep_partial(collected), _progress(queue.status(collected)):
        _scan_worklist(seeds, _NO_FUNC, collected, queue, processed_ranges, origins)
        _drain_functions(queue, collected, processed_ranges, origins)
    return collected


def collect_recursive_ranges_from_callers(ea, origins: dict | None = None) -> list:
    """Like `collect_recursive_ranges`, but seeded from every function in
    `get_caller_cluster(ea)`: the code at `ea`, what refers to it, transitively,
    and everything all of those reference."""
    if origins is None:
        origins = {}
    queue = _FuncQueue()
    collected = []
    with _keep_partial(collected), _progress(queue.status(collected)):
        for start in get_caller_cluster(ea):
            queue.add_closure(start, origins)
        _drain_functions(queue, collected, _Coverage(), origins)
    return collected


# --- User analysis backup ---

USERDATA_FORMAT = "idaslicer-userdata"
USERDATA_VERSION = 1
# A type is stored as a one-line declaration of this name: parse_decl() reads a
# type back only from a whole declaration.
_DECL_NAME = "__idaslicer_t"
# IDA prints a pointer to a noreturn function as `void (__cdecl __noreturn *p)(...)`,
# which its parser rejects; it does take the function `void __cdecl __noreturn p(...)`.
_FUNC_PTR_DECL = re.compile(rf"\(([^()*]*)\*{_DECL_NAME}\)")
_PARAM_NAME = re.compile(r"(?<=[\s*&])[A-Za-z_]\w*(?=@<|[,)\[])")
# print_decls() opens every type with a `/* <ordinal> */` line.
_TYPE_BLOCK = re.compile(r"(?m)^/\* (\d+) \*/$")
_FORWARD_DECL = re.compile(r"(?:struct|union|enum) [^{}]+;")
# A member line of _export_types() output whose name ends the declarator: not a function pointer.
_MEMBER = re.compile(r"(?m)^(?P<head>  \S.*?[\s*&])(?P<name>[A-Za-z_]\w*)(?P<dims>(?:\[\d*\])*)(?P<tail>(?: : \d+)?;.*)$")
_PROBLEMS_SHOWN = 20


class _TextSink(ida_typeinf.text_sink_t):
    def __init__(self):
        super().__init__()
        self.parts = []

    def _print(self, s):
        self.parts.append(s)
        return 0


def _hr_items(kind: str, m):
    """(key, value) pairs of a Hex-Rays map such as user_labels_t; most of them have no items()."""
    if m is None:
        return
    first, second, nxt, end = (getattr(ida_hexrays, f"{kind}_{n}") for n in ("first", "second", "next", "end"))
    it = getattr(ida_hexrays, f"{kind}_begin")(m)
    while it != end(m):
        yield first(it), second(it)
        it = nxt(it)


# Without NOREGEX, IDA prints C++ names shortened by its regexes
# (`std::__1::basic_string<char>` as `std::string`), which name other types or none.
def _type_decl(tif) -> str:
    return tif._print(_DECL_NAME, ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_SEMI | ida_typeinf.PRTYPE_NOREGEX)


def _parse_type(decl: str):
    tif = ida_typeinf.tinfo_t()  # ty:ignore[missing-argument]
    if ida_typeinf.parse_decl(tif, None, decl, ida_typeinf.PT_SIL) is not None:  # ty:ignore[invalid-argument-type]
        return tif
    func_decl, n = _FUNC_PTR_DECL.subn(rf"\1{_DECL_NAME}", decl, count=1)
    if n and ida_typeinf.parse_decl(tif, None, func_decl, ida_typeinf.PT_SIL) is not None:
        ptr = ida_typeinf.tinfo_t()
        if ptr.create_ptr(tif):
            return ptr
    return _parse_shared_param_names(decl)


def _parse_shared_param_names(decl: str):
    # IDA keeps a function type whose parameters share a name, but its parser rejects it.
    seen, renamed = set(), {}

    def rename(m):
        if m[0] not in seen:
            seen.add(m[0])
            return m[0]
        # IDA drops the leading underscores of a parameter name.
        renamed[new := f"idaslicer_param{len(renamed)}"] = m[0]
        return new

    text = _PARAM_NAME.sub(rename, decl)
    tif, details = ida_typeinf.tinfo_t(), ida_typeinf.func_type_data_t()  # ty:ignore[missing-argument]
    if not renamed or ida_typeinf.parse_decl(tif, None, text, ida_typeinf.PT_SIL) is None or not tif.get_func_details(details):  # ty:ignore[invalid-argument-type]
        return None
    for arg in details:
        arg.name = renamed.get(arg.name, arg.name)
    return tif if tif.create_func(details) else None


@functools.cache
def _reserved_word(name: str) -> bool:
    return ida_typeinf.parse_decl(ida_typeinf.tinfo_t(), None, f"struct {_DECL_NAME} {{ int {name}; }};", ida_typeinf.PT_SIL) is None  # ty:ignore[missing-argument, invalid-argument-type]


def _parseable_members(match: re.Match) -> str:
    name, dims = match["name"], match["dims"].replace("[]", "[0]")
    return f"{match['head']}{f'__identifier({name})' if _reserved_word(name) else name}{dims}{match['tail']}"


def _store_decl(block: str) -> bool:
    """Add one local type with parse_decl(), which takes a qualified name such
    as `Swift::Double` that parse_decls() rejects. True when stored as written."""
    til = ida_typeinf.get_idati()
    tif = ida_typeinf.tinfo_t()  # ty:ignore[missing-argument]
    name = ida_typeinf.parse_decl(tif, til, block, ida_typeinf.PT_SIL)
    as_written = bool(name)
    if not name:
        # IDA's types allow what its parser does not: a member named like a
        # keyword (`default`), taken as `__identifier(default)`, and an unsized
        # array before the last member, which `[0]` gives as well.
        name = ida_typeinf.parse_decl(tif, til, _MEMBER.sub(_parseable_members, block), ida_typeinf.PT_SIL)
    if not name:
        return False
    # parse_decl() does not mark a forward declaration as one, and storing it
    # would replace the type's definition.
    if _FORWARD_DECL.fullmatch(block) and ida_typeinf.get_type_ordinal(til, name):
        return True
    return tif.set_named_type(til, name, ida_typeinf.NTF_REPLACE) == ida_typeinf.TERR_OK and as_written


def _applied_type(ea: int) -> str:
    tif = ida_typeinf.tinfo_t()  # ty:ignore[missing-argument]
    ida_nalt.get_tinfo(tif, ea)
    return _type_decl(tif)


def _char(v) -> int:
    # number_format_t's char fields read back as 1-character strings.
    return ord(v) if isinstance(v, str) else v


def _loc_to_json(loc) -> list | None:
    t = loc.atype()
    if t == ida_typeinf.ALOC_STACK:
        return ["stack", loc.stkoff()]
    if t == ida_typeinf.ALOC_REG1 and loc.regoff() == 0:
        return ["reg1", loc.reg1()]
    if t == ida_typeinf.ALOC_REG2:
        return ["reg2", loc.reg1(), loc.reg2()]
    if t == ida_typeinf.ALOC_STATIC:
        return ["ea", loc.get_ea()]
    return None


def _loc_from_json(j: list, delta: int):
    loc = ida_hexrays.vdloc_t()  # ty:ignore[missing-argument]
    if j[0] == "stack":
        loc.set_stkoff(j[1])
    elif j[0] == "reg1":
        loc.set_reg1(j[1])
    elif j[0] == "reg2":
        loc.set_reg2(j[1], j[2])
    elif j[0] == "ea":
        loc.set_ea(j[1] + delta)
    else:
        return None
    return loc


def _no_progress(what: str, done: int, total: int):
    pass


def _export_progress(title: str):
    """A `progress` for export_user_data() that shows in the open wait box and raises ScanCancelled on Cancel."""

    def report(what: str, done: int, total: int):
        with _progress(lambda: f"{title}\n{what}: {done * 100 // max(total, 1)}%"):
            _check_cancel()

    return report


# Heads and names between two progress reports.
_REPORT_EVERY = 256


def _export_types(names: set[str] | None = None, progress=_no_progress) -> list[str]:
    """Every local type, or only the named ones together with what they depend on."""
    til = ida_typeinf.get_idati()
    if names is None:
        ordinals = list(range(1, ida_typeinf.get_ordinal_limit(til)))
    else:
        ordinals = sorted({o for o in (ida_typeinf.get_type_ordinal(til, n) for n in names) if o})
    if not ordinals:
        return []
    # print_decls() picks the dependencies, their order and the forward
    # declarations, but shortens C++ names in definitions, so each type is
    # printed again by itself; anonymous members then appear by name, and
    # print_decls() lists their types too.
    sink = _TextSink()  # ty:ignore[missing-argument]
    ida_typeinf.print_decls(sink, til, ordinals, ida_typeinf.PDF_INCL_DEPS | ida_typeinf.PDF_DEF_FWD)
    forward, *parts = _TYPE_BLOCK.split("".join(sink.parts))
    lines = []
    # One block each, so that an import can take them one by one.
    for decl in forward.split("\n"):
        if decl.strip():
            lines += [f"/* {ida_typeinf.get_type_ordinal(til, decl.split(' ', 1)[1].rstrip(';'))} */", decl]
    flags = ida_typeinf.PRTYPE_DEF | ida_typeinf.PRTYPE_MULTI | ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_SEMI
    flags |= ida_typeinf.PRTYPE_PRAGMA | ida_typeinf.PRTYPE_NOREGEX
    ordinals = list(map(int, parts[::2]))
    for i, ordinal in enumerate(ordinals):
        progress("Local types", i, len(ordinals))
        tif = ida_typeinf.tinfo_t()  # ty:ignore[missing-argument]
        tif.get_numbered_type(til, ordinal)
        lines += [f"/* {ordinal} */", *tif._print(ida_typeinf.get_numbered_type_name(til, ordinal), flags, 2).splitlines()]
    return lines


def _named_types(tif, out: set[str]):
    """Add the named types `tif` refers to directly."""
    name = tif.get_type_name()
    if name:
        out.add(name)
    elif tif.is_ptr():
        _named_types(tif.get_pointed_object(), out)
    elif tif.is_array():
        _named_types(tif.get_array_element(), out)
    elif tif.is_func():
        details = ida_typeinf.func_type_data_t()  # ty:ignore[missing-argument]
        if tif.get_func_details(details):
            _named_types(details.rettype, out)
            for arg in details:
                _named_types(arg.type, out)
    elif tif.is_udt():
        details = ida_typeinf.udt_type_data_t()  # ty:ignore[missing-argument]
        if tif.get_udt_details(details):
            for member in details:
                _named_types(member.type, out)


def _referenced_types(out: dict, progress=_no_progress) -> set[str]:
    """Names of the types the rest of an export_user_data() result refers to."""
    names = set()
    decls = [decl for _, decl in out["applied_types"] + out.get("auto_types", [])]
    for _, _, form, _, *extra in out.get("operands", []):
        if form == "enum":
            names.add(extra[0])
        elif form == "stroff":
            names.update(extra[0])
    for func in out["decompiler"] or []:
        decls += [v["type"] for v in func.get("lvars", {}).get("vars", []) if v["type"]]
        decls += [decl for _, _, decl in func.get("calls", [])]
        names.update(form[7] for form in func.get("numforms", []) if form[7])
    for i, decl in enumerate(decls):
        progress("Types in use", i, len(decls))
        tif = _parse_type(decl)
        if tif is not None:
            _named_types(tif, names)
    return names


def _type_blocks(lines: list[str]) -> list[str]:
    """The declarations in _export_types() output, without their ordinal lines."""
    return [b.strip() for b in _TYPE_BLOCK.split("\n".join(lines))[::2] if b.strip()]


def _in_ranges(ea: int, ranges: list[tuple[int, int]]) -> bool:
    """`ranges` sorted and disjoint."""
    i = bisect.bisect_right(ranges, (ea, ida_idaapi.BADADDR)) - 1
    return i >= 0 and ea < ranges[i][1]


def _export_functions(out: dict, ranges: list[tuple[int, int]], progress=_no_progress):
    seen = set()
    done, total = 0, sum(end - start for start, end in ranges)
    for start_ea, end_ea in ranges:
        for start in idautils.Functions(start_ea, end_ea):
            # Functions() also yields the function containing start_ea.
            if start in seen or not start_ea <= start < end_ea:
                continue
            seen.add(start)
            progress("Functions", done + start - start_ea, total)
            pfn = ida_funcs.get_func(start)
            if pfn is None:
                continue
            out["functions"].append([start, pfn.end_ea])
            for rpt in (False, True):
                text = ida_funcs.get_func_cmt(pfn, rpt)
                if text:
                    out["func_comments"].append([start, rpt, text])
        done += end_ea - start_ea


# Only the forms that tie a number to an address or a type. The others (hex, char, ...) only change how
# it is written; stack variables come back with IDA's frame analysis.
_OP_FORMS = {
    ida_bytes.FF_N_OFF: "offset",
    ida_bytes.FF_N_ENUM: "enum",
    ida_bytes.FF_N_STRO: "stroff",
}


def _export_operands(ea: int, flags: int, out: dict):
    """Each operand as [ea, n, form, data, *details]; `data` is None on an instruction, else the data
    item's [size, element size], for an import to make it where analysis left the bytes unexplored."""
    data = None if ida_bytes.is_code(flags) else [ida_bytes.get_item_size(ea), ida_bytes.get_data_elsize(ea, flags)]
    for n in range(ida_ida.UA_MAXOP):
        form = _OP_FORMS.get((flags >> ida_bytes.get_operand_type_shift(n)) & ida_bytes.MS_N_TYPE)
        if form is None:
            continue
        if form == "offset":
            ri = ida_nalt.refinfo_t()  # ty:ignore[missing-argument]
            if ida_nalt.get_refinfo(ri, ea, n):
                target = None if ri.target == ida_idaapi.BADADDR else ri.target
                out["operands"].append([ea, n, form, data, ri.flags, target, ri.base, ri.tdelta])
                continue
        elif form == "enum":
            tid, serial = ida_bytes.get_enum_id(ea, n)
            name = ida_typeinf.get_tid_name(tid)
            if name:
                out["operands"].append([ea, n, form, data, name, serial])
                continue
        else:
            path, delta = ida_bytes.get_stroff_path(ea, n)  # ty:ignore[too-many-positional-arguments]
            names = [ida_typeinf.get_tid_name(tid) for tid in path or []]
            if names and all(names):
                out["operands"].append([ea, n, form, data, names, delta])
                continue
        out["not_exported"].append(f"{hex(ea)}: the {form} form of operand {n}")


def _export_type(ea: int, key: str, out: dict):
    decl = _applied_type(ea)
    if _parse_type(decl) is not None:
        out[key].append([ea, decl])
    else:
        # E.g. an unnamed custom calling convention, printed as `callcnv_200`.
        out["not_exported"].append(f"{hex(ea)}: type {decl}, which IDA cannot parse back")


def _export_heads(out: dict, ranges: list[tuple[int, int]], auto: bool = False, progress=_no_progress):
    names, auto_names = {}, {}
    done, total = 0, sum(end - start for start, end in ranges)
    for start_ea, end_ea in ranges:
        for i, ea in enumerate(idautils.Heads(start_ea, end_ea)):
            if i % _REPORT_EVERY == 0:
                progress("Names and types", done + ea - start_ea, total)
            flags = ida_bytes.get_flags(ea)
            if ida_bytes.has_user_name(flags) or (auto and ida_bytes.has_auto_name(flags)):
                # A local label has no global name, and Names() leaves it out.
                name = [ea, ida_name.get_ea_name(ea, ida_name.GN_LOCAL), not ida_name.get_ea_name(ea, 0)]
                (names if ida_bytes.has_user_name(flags) else auto_names)[ea] = name
            # Functions, data, and call instructions given a call type.
            if ida_nalt.is_userti(ea):
                _export_type(ea, "applied_types", out)
            elif auto and ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), ea):  # ty:ignore[missing-argument]
                _export_type(ea, "auto_types", out)
            if auto:
                _export_operands(ea, flags, out)
        done += end_ea - start_ea
    # Names on bytes that are not item heads, e.g. unexplored ones.
    # IDA's list is sorted by address, and may hold millions.
    named = range(ida_name.get_nlist_size())
    spans = [range(*(bisect.bisect_left(named, ea, key=ida_name.get_nlist_ea) for ea in r)) for r in ranges]
    for n, i in enumerate(itertools.chain.from_iterable(spans)):
        if n % _REPORT_EVERY == 0:
            progress("Other names", n, sum(map(len, spans)))
        ea, name = ida_name.get_nlist_ea(i), ida_name.get_nlist_name(i)
        if ea in names or ea in auto_names:
            continue
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.has_user_name(flags):
            names[ea] = [ea, name, False]
        elif auto and ida_bytes.has_auto_name(flags):
            auto_names[ea] = [ea, name, False]
    out["names"] = [names[ea] for ea in sorted(names)]
    if auto:
        out["auto_names"] = [auto_names[ea] for ea in sorted(auto_names)]


def _export_patches(out: dict, ranges: list[tuple[int, int]]):
    """Each run as [address, original bytes, patched bytes]; the original is empty where the bytes had no value."""
    runs = []

    def visit(ea, fpos, original, value):
        # IDA gives an original out of a byte's range where there was no value (BSS).
        kept = [original] if original <= 0xFF else []
        if runs and runs[-1][0] + len(runs[-1][2]) == ea and bool(runs[-1][1]) == bool(kept):
            runs[-1][1].extend(kept)
            runs[-1][2].append(value)
        else:
            runs.append([ea, kept, [value]])
        return 0

    for start_ea, end_ea in ranges:
        ida_bytes.visit_patched_bytes(start_ea, end_ea, visit)
    out["patches"] = [[ea, bytes(orig).hex(), bytes(val).hex()] for ea, orig, val in runs]


def _export_bookmarks(out: dict, ranges: list[tuple[int, int]]):
    for slot in range(ida_moves.MAX_MARK_SLOT + 1):
        ea = idc.get_bookmark(slot)
        if ea is not None and ea != ida_idaapi.BADADDR and _in_ranges(ea, ranges):
            out["bookmarks"].append([slot, ea, idc.get_bookmark_desc(slot) or ""])


def _export_lvars(ea: int, out: dict) -> dict | None:
    info = ida_hexrays.lvar_uservec_t()  # ty:ignore[missing-argument]
    if not ida_hexrays.restore_user_lvar_settings(info, ea):
        return None
    lvars = []
    for s in info.lvvec:
        loc = _loc_to_json(s.ll.location)
        if loc is None:
            out["not_exported"].append(f"{hex(ea)}: decompiler variable {s.name!r} sits in a location this format cannot describe")
            continue
        lvars.append(
            {
                "loc": loc,
                "defea": s.ll.defea,
                "name": s.name,
                "type": None if s.type.empty() else _type_decl(s.type),
                "cmt": s.cmt,
                "size": s.size,
                "flags": s.flags,
            }
        )
    lmaps = []
    for src, dst in _hr_items("lvar_mapping", info.lmaps):
        src_loc, dst_loc = _loc_to_json(src.location), _loc_to_json(dst.location)
        if src_loc is not None and dst_loc is not None:
            lmaps.append([src_loc, src.defea, dst_loc, dst.defea])
    return {"vars": lvars, "lmaps": lmaps, "stkoff_delta": info.stkoff_delta, "flags": info.ulv_flags}


def _export_udcalls(ea: int) -> list:
    """Call types set in the decompiler ("Set call type")."""
    calls = ida_hexrays.udcall_map_new()
    if not ida_hexrays.restore_user_defined_calls(calls, ea):
        return []
    return [[cea, c.name, _type_decl(c.tif)] for cea, c in _hr_items("udcall_map", calls)]


def _export_decompiler(func_starts: list[int], out: dict, progress=_no_progress) -> list | None:
    if not ida_hexrays.init_hexrays_plugin():
        return None
    funcs = []
    for i, ea in enumerate(func_starts):
        progress("Decompiler edits", i, len(func_starts))
        item = {}
        lvars = _export_lvars(ea, out)
        if lvars is not None:
            item["lvars"] = lvars
        parts = {
            "comments": [[k.ea, k.itp, str(v)] for k, v in _hr_items("user_cmts", ida_hexrays.restore_user_cmts(ea))],
            "labels": [[k, v] for k, v in _hr_items("user_labels", ida_hexrays.restore_user_labels(ea))],
            "numforms": [
                [k.ea, k.opnum, v.flags, _char(v.opnum), _char(v.props), v.serial, _char(v.org_nbytes), v.type_name]
                for k, v in _hr_items("user_numforms", ida_hexrays.restore_user_numforms(ea))
            ],
            "iflags": [[k.ea, k.op, v] for k, v in _hr_items("user_iflags", ida_hexrays.restore_user_iflags(ea))],
            "unions": [[k, list(v)] for k, v in _hr_items("user_unions", ida_hexrays.restore_user_unions(ea))],
            "calls": _export_udcalls(ea),
        }
        item.update({k: v for k, v in parts.items() if v})
        if item:
            funcs.append({"ea": ea, **item})
    return funcs


def export_user_data(all_types: bool | None = None, ranges: list[tuple[int, int]] | None = None, auto: bool = False, progress=_no_progress) -> dict:
    """What the user added to the analysis -- patched bytes, names, types,
    function comments, bookmarks and decompiler edits -- for import_user_data()
    to apply to a fresh database of the same binary. IDA does
    not record which local types the user wrote, so only those the rest of the
    export refers to go out, with what they depend on; `all_types` (default:
    the export_all_types setting) exports every one. `ranges` (sorted, disjoint
    `(start, end)` pairs) limits the export to what lies in them, functions by
    their start. `auto` adds what IDA's own analysis made: operand forms, and
    the names and types IDA gave. `progress(what, done, total)` is called
    throughout and may raise to stop the export."""
    if all_types is None:
        all_types = SETTINGS["export_all_types"]
    input_file, input_md5 = source_binary()
    out = {
        "format": USERDATA_FORMAT,
        "version": USERDATA_VERSION,
        "input_file": input_file,
        "input_md5": input_md5,
        "imagebase": ida_nalt.get_imagebase(),
        "not_exported": [],
        "types": [],
        "patches": [],
        "functions": [],
        "names": [],
        "applied_types": [],
        "func_comments": [],
        "bookmarks": [],
        "decompiler": None,
    }
    if auto:
        out.update({"operands": [], "auto_names": [], "auto_types": []})
    if ranges is None:
        ranges = [(ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea())]
    _export_patches(out, ranges)
    _export_functions(out, ranges, progress)
    _export_heads(out, ranges, auto, progress)
    _export_bookmarks(out, ranges)
    out["decompiler"] = _export_decompiler([start for start, _ in out["functions"]], out, progress)
    out["types"] = _export_types(None if all_types else _referenced_types(out, progress), progress)
    return out


def _import_decompiler(item: dict, delta: int, check):
    ea = item["ea"] + delta
    lv = item.get("lvars")
    if lv is not None:
        info = ida_hexrays.lvar_uservec_t()  # ty:ignore[missing-argument]
        for v in lv["vars"]:
            s = ida_hexrays.lvar_saved_info_t()  # ty:ignore[missing-argument]
            s.ll = ida_hexrays.lvar_locator_t(_loc_from_json(v["loc"], delta), v["defea"] + delta)
            s.name, s.cmt, s.size, s.flags = v["name"], v["cmt"], v["size"], v["flags"]
            if v["type"]:
                tif = _parse_type(v["type"])
                if check(tif is not None, "decompiler variable type", f"{hex(ea)} {v['name']}: {v['type']}"):
                    s.type = tif
            info.lvvec.push_back(s)
        for src_loc, src_def, dst_loc, dst_def in lv["lmaps"]:
            src = ida_hexrays.lvar_locator_t(_loc_from_json(src_loc, delta), src_def + delta)
            dst = ida_hexrays.lvar_locator_t(_loc_from_json(dst_loc, delta), dst_def + delta)
            ida_hexrays.lvar_mapping_insert(info.lmaps, src, dst)
        info.stkoff_delta, info.ulv_flags = lv["stkoff_delta"], lv["flags"]
        ida_hexrays.save_user_lvar_settings(ea, info)
    if "comments" in item:
        cmts = ida_hexrays.user_cmts_new()
        for cea, itp, text in item["comments"]:
            loc = ida_hexrays.treeloc_t()  # ty:ignore[missing-argument]
            loc.ea, loc.itp = cea + delta, itp
            ida_hexrays.user_cmts_insert(cmts, loc, ida_hexrays.citem_cmt_t(text))  # ty:ignore[missing-argument]
        ida_hexrays.save_user_cmts(ea, cmts)
    if "labels" in item:
        labels = ida_hexrays.user_labels_new()
        for num, text in item["labels"]:
            ida_hexrays.user_labels_insert(labels, num, text)
        ida_hexrays.save_user_labels(ea, labels)
    if "numforms" in item:
        numforms = ida_hexrays.user_numforms_new()
        for nea, opnum, flags, nf_opnum, props, serial, org_nbytes, type_name in item["numforms"]:
            fmt = ida_hexrays.number_format_t()  # ty:ignore[missing-argument]
            fmt.flags, fmt.opnum, fmt.props, fmt.serial = flags, chr(nf_opnum), chr(props), serial
            fmt.org_nbytes, fmt.type_name = chr(org_nbytes), type_name
            ida_hexrays.user_numforms_insert(numforms, ida_hexrays.operand_locator_t(nea + delta, opnum), fmt)
        ida_hexrays.save_user_numforms(ea, numforms)
    if "iflags" in item:
        iflags = ida_hexrays.user_iflags_new()
        for iea, op, value in item["iflags"]:
            ida_hexrays.user_iflags_insert(iflags, ida_hexrays.citem_locator_t(iea + delta, op), value)
        ida_hexrays.save_user_iflags(ea, iflags)
    if "unions" in item:
        unions = ida_hexrays.user_unions_new()
        for uea, path in item["unions"]:
            vec = ida_pro.intvec_t()  # ty:ignore[missing-argument]
            for i in path:
                vec.push_back(i)
            ida_hexrays.user_unions_insert(unions, uea + delta, vec)
        ida_hexrays.save_user_unions(ea, unions)
    if "calls" in item:
        calls = ida_hexrays.udcall_map_new()
        for cea, name, decl in item["calls"]:
            call = ida_hexrays.udcall_t()  # ty:ignore[missing-argument]
            if check(ida_hexrays.parse_user_call(call, decl, True), "decompiler call type", f"{hex(cea + delta)}: {decl}"):
                call.name = name
                ida_hexrays.udcall_map_insert(calls, cea + delta, call)
        ida_hexrays.save_user_defined_calls(ea, calls)
    ida_hexrays.mark_cfunc_dirty(ea)
    check(True, "decompiler function", hex(ea))


def shift_by_image_base(data: dict) -> bool | None:
    """Whether an export's addresses should move by the image-base difference:
    yes for a database rebuilt or rebased since, no for one made in a slice by
    an older IDASlicer, which kept the source's addresses but not its image
    base. Decided by which choice puts more exported function starts on
    function starts here; None when that does not settle it."""
    delta = ida_nalt.get_imagebase() - data["imagebase"]
    if delta == 0:
        return True

    def hits(d):
        return sum(1 for start, _ in data.get("functions", []) if (pfn := ida_funcs.get_func(start + d)) is not None and pfn.start_ea == start + d)

    shifted, kept = hits(delta), hits(0)
    if shifted > 2 * kept:
        return True
    if kept > 2 * shifted:
        return False
    return None


def _within_ranges(data: dict, ranges: list[tuple[int, int]], delta: int) -> tuple[dict, int]:
    """`data` without the items that land outside `ranges` once moved by
    `delta`, patches cut to them, and how many items were left out. Local
    types have no address and stay."""
    where = {
        "functions": lambda item: item[0],
        "names": lambda item: item[0],
        "applied_types": lambda item: item[0],
        "func_comments": lambda item: item[0],
        "bookmarks": lambda item: item[1],
        "decompiler": lambda item: item["ea"],
        "operands": lambda item: item[0],
        "auto_names": lambda item: item[0],
        "auto_types": lambda item: item[0],
    }
    out, skipped = dict(data), 0
    for key, address in where.items():
        if data.get(key) is None:
            continue
        out[key] = [item for item in data[key] if _in_ranges(address(item) + delta, ranges)]
        skipped += len(data[key]) - len(out[key])
    out["patches"] = []
    for ea, original, patched in data.get("patches", []):
        original, patched, start = bytes.fromhex(original), bytes.fromhex(patched), ea + delta
        cut = [(max(s, start), min(e, start + len(patched))) for s, e in ranges]
        cut = [(lo - start, hi - start) for lo, hi in cut if lo < hi]
        out["patches"] += [[ea + lo, original[lo:hi].hex(), patched[lo:hi].hex()] for lo, hi in cut]
        skipped += not cut
    return out, skipped


def _merge_segments(start: int, end: int) -> bool:
    """Grow the segment at `start` over `[start, end)`: segments wholly inside are removed, one
    reaching past `end` now starts there. False when there was nothing to merge."""
    seg = ida_segment.getseg(start)
    if seg is None or seg.end_ea >= end:
        return False
    first = seg.start_ea
    later = []
    nxt = ida_segment.get_next_seg(first)
    while nxt is not None and nxt.start_ea < end:
        later.append((nxt.start_ea, nxt.end_ea))
        nxt = ida_segment.get_next_seg(nxt.start_ea)
    # KEEP on every step: without it IDA drops the instructions, functions and names of the bytes
    # that change segment, also past `end`.
    keep = ida_segment.SEGMOD_KEEP | ida_segment.SEGMOD_SILENT
    for s, e in later:
        if e <= end:
            ida_segment.del_segm(s, keep)
        else:
            ida_segment.set_segm_start(s, end, keep)
    return ida_segment.set_segm_end(first, end, keep)


def _clear_func_bounds(start: int, end: int) -> collections.Counter:
    """Make room for the entry chunk `[start, end)` of the function at `start`: delete the functions
    that start inside it, cut back the ones reaching into it from before, detach the tail chunks
    that overlap it and merge the segments it spans (a function cannot cross a segment boundary).
    Returns what it did, by kind."""
    done = collections.Counter()
    chunks = []  # (start, owner entry, is tail); func_t pointers do not survive the edits below
    chunk = ida_funcs.get_fchunk(start) or ida_funcs.get_next_fchunk(start)
    while chunk is not None and chunk.start_ea < end:
        tail = bool(chunk.flags & ida_funcs.FUNC_TAIL)
        chunks.append((chunk.start_ea, chunk.owner if tail else chunk.start_ea, tail))
        chunk = ida_funcs.get_next_fchunk(chunk.start_ea)
    # No function starts inside another's entry chunk in the exported database, so one here is
    # analysis that was undone there, e.g. after a branch taken for a call.
    deleted = {owner for _, owner, tail in chunks if not tail and owner > start}
    for owner in sorted(deleted):
        if ida_funcs.del_func(owner):
            done["function inside deleted"] += 1
    for chunk_start, owner, tail in chunks:
        if tail and owner not in deleted:
            pfn = ida_funcs.get_func(owner)
            if pfn is not None and ida_funcs.remove_func_tail(pfn, chunk_start):
                done["function tail detached"] += 1
        elif not tail and owner < start and ida_funcs.set_func_end(owner, start):
            done["function cut back"] += 1
    if _merge_segments(start, end):
        done["segments merged"] += 1
    return done


def _set_operand(ea: int, n: int, form: str, extra: list, delta: int) -> bool:
    if form == "offset":
        flags, target, base, tdelta = extra
        ri = ida_nalt.refinfo_t()  # ty:ignore[missing-argument]
        # A base of 0 is no address: a plain offset counts from 0 in any image.
        ri.init(flags, base + delta if base else 0, ida_idaapi.BADADDR if target is None else target + delta, tdelta)
        return ida_offset.op_offset_ex(ea, n, ri)
    if form == "enum":
        tid = ida_typeinf.get_named_type_tid(extra[0])
        return tid != ida_idaapi.BADADDR and ida_bytes.op_enum(ea, n, tid, extra[1])
    if form == "stroff":
        names, sdelta = extra
        path = [ida_typeinf.get_named_type_tid(name) for name in names]
        insn = ida_ua.insn_t()  # ty:ignore[missing-argument]
        return ida_idaapi.BADADDR not in path and ida_ua.decode_insn(insn, ea) > 0 and ida_bytes.op_stroff(insn, n, path, sdelta)  # ty:ignore[too-many-positional-arguments]
    return False


def _import_operands(data: dict, delta: int, check):
    operands = data.get("operands", [])
    if operands:
        ida_auto.auto_wait()
    for ea, n, form, item, *extra in operands:
        ea += delta
        what = f"{hex(ea)} operand {n}: {form} {extra}"
        flags = ida_bytes.get_flags(ea)
        # Data nothing in the slice refers to, e.g. a pointer the source knew from its fixups, stays
        # unexplored; the op_*() calls would make data of their own choosing there.
        if item is not None and ida_bytes.is_unknown(flags):
            size, elsize = item
            dataflag = ida_bytes.get_flags_by_size(elsize)
            made = dataflag != 0 and ida_bytes.create_data(ea, dataflag, size, ida_netnode.BADNODE)
            if not check(made, "data item made for an operand", f"{what}: cannot make {size} bytes of {elsize}-byte data"):
                continue
        elif not ida_bytes.is_head(flags):
            where = "it lies inside an item IDA made" if not ida_bytes.is_unknown(flags) else "IDA made no instruction there"
            check(False, "operand form", f"{what}, but {where}")
            continue
        check(_set_operand(ea, n, form, extra, delta), "operand form", what)


def import_user_data(data: dict, shift: bool = True, ranges: list[tuple[int, int]] | None = None) -> tuple[collections.Counter, list[str]]:
    """Apply an export_user_data() result to the open database; what the file
    holds wins over what is there. With `shift`, addresses move by the change
    in image base (see shift_by_image_base). `ranges` (sorted, disjoint, in
    this database's addresses) limits it to what lands in them. Returns how
    many items of each kind were applied, and what failed."""
    delta = ida_nalt.get_imagebase() - data["imagebase"] if shift else 0
    done = collections.Counter()
    problems = []
    if ranges is not None:
        data, done["outside the listed ranges, skipped"] = _within_ranges(data, ranges, delta)

    def check(ok, kind: str, what: str) -> bool:
        if ok:
            done[kind] += 1
        else:
            problems.append(f"{kind}: {what}")
        return bool(ok)

    # First, so that everything after sees the patched code and data.
    for ea, original, patched in data.get("patches", []):
        ea += delta
        original, patched = bytes.fromhex(original), bytes.fromhex(patched)
        here = [ida_bytes.get_original_byte(ea + i) if ida_bytes.is_loaded(ea + i) else -1 for i in range(len(patched))]
        found = bytes(b for b in here if 0 <= b <= 0xFF)
        if check(
            found == original,
            "patch",
            f"{hex(ea)}: the original bytes are {found.hex() or 'without a value'} here, not {original.hex() or 'without one'}",
        ):
            ida_bytes.patch_bytes(ea, patched)

    # Only declarations that differ from the database's own are parsed: IDA
    # prints some types its parser rejects (`short float` in the ARM SVE types),
    # and a rejected declaration still replaces the type with what parsed.
    # Hex-Rays adds those types on its first decompilation, so let it first.
    if ida_hexrays.init_hexrays_plugin():
        for start in itertools.islice(idautils.Functions(), 10):
            if ida_hexrays.decompile(start, ida_hexrays.hexrays_failure_t()) is not None:  # ty:ignore[missing-argument]
                break
    current = set(_type_blocks(_export_types()))
    changed = [b for b in _type_blocks(data.get("types") or []) if b not in current]
    if changed and ida_typeinf.parse_decls(None, "\n".join(changed), None, ida_typeinf.HTI_DCL) == 0:  # ty:ignore[invalid-argument-type]
        done["local type"] += len(changed)
    elif changed:
        failed = [b for b in changed if ida_typeinf.parse_decls(None, b, None, ida_typeinf.HTI_DCL) != 0 and not _store_decl(b)]  # ty:ignore[invalid-argument-type]
        done["local type"] += len(changed) - len(failed)
        # What _store_decl() rewrote counts only if the type now prints as it did.
        # IDA also prints `typedef ... wchar_t;`, a keyword to its parser, which
        # the other declarations can bring in unchanged; and older exports print
        # anonymous members inside the type that holds them as well as on their own.
        present = set(_type_blocks(_export_types())) if failed else set()
        for block in failed:
            head = block.splitlines()[0]
            check(block in present or "::$" in head, "local type", f"IDA cannot parse {head}, so it may be incomplete")

    # add_func() fails on bytes that are not code yet, as in a fresh slice.
    unexplored = [start + delta for start, _ in data.get("functions", []) if ida_bytes.is_unknown(ida_bytes.get_flags(start + delta))]
    for start in unexplored:
        ida_auto.auto_make_proc(start)
    if unexplored:
        ida_auto.auto_wait()
    for start, end in data.get("functions", []):
        start, end = start + delta, end + delta
        done.update(_clear_func_bounds(start, end))
        pfn = ida_funcs.get_func(start)
        if pfn is None or pfn.start_ea != start:
            check(ida_funcs.add_func(start, end), "function", f"cannot create {hex(start)}-{hex(end)}")  # ty:ignore[too-many-positional-arguments]
        elif pfn.end_ea != end:
            check(ida_funcs.set_func_end(start, end), "function", f"cannot move the end of {hex(start)} to {hex(end)}")

    for key, kind, auto in (("names", "name", 0), ("auto_names", "auto name", ida_name.SN_AUTO)):
        for ea, name, local in data.get(key, []):
            ea += delta
            flags = ida_name.SN_NOCHECK | ida_name.SN_NOWARN | auto | (ida_name.SN_LOCAL if local else 0)
            holder = ida_idaapi.BADADDR if local else ida_name.get_name_ea(ida_idaapi.BADADDR, name)
            # IDA's analysis here may have named its items in another order, e.g. aText and aText_0 swapped.
            if (
                holder not in (ida_idaapi.BADADDR, ea)
                and not ida_bytes.has_user_name(ida_bytes.get_flags(holder))
                and ida_name.set_name(holder, "", ida_name.SN_NOWARN)
            ):
                done["IDA's own name taken from another address"] += 1
            if ida_name.set_name(ea, name, flags):
                done[kind] += 1
            elif ida_name.set_name(ea, name, flags | ida_name.SN_FORCE):
                done[kind] += 1
                problems.append(f"{kind}: {name} is taken, so {hex(ea)} is now {ida_name.get_ea_name(ea, ida_name.GN_LOCAL)}")
            else:
                problems.append(f"{kind}: cannot name {hex(ea)} {name}")

    for key, kind, how in (
        ("applied_types", "type at address", ida_typeinf.TINFO_DEFINITE),
        ("auto_types", "auto type at address", ida_typeinf.TINFO_GUESSED),
    ):
        for ea, decl in data.get(key, []):
            ea += delta
            tif = _parse_type(decl)
            # On a call instruction apply_tinfo() sets the type yet reports failure.
            ok = tif is not None and (ida_typeinf.apply_tinfo(ea, tif, how) or _applied_type(ea) == decl)
            check(ok, kind, f"{hex(ea)}: {decl}")

    # After the functions and the types at addresses, which make instructions and data items.
    _import_operands(data, delta, check)

    for ea, rpt, text in data.get("func_comments", []):
        pfn = ida_funcs.get_func(ea + delta)
        check(pfn is not None and ida_funcs.set_func_cmt(pfn, text, rpt), "function comment", hex(ea + delta))

    for slot, ea, desc in data.get("bookmarks", []):
        idc.put_bookmark(ea + delta, 0, 0, 0, slot, desc)
        done["bookmark"] += 1

    funcs = data.get("decompiler") or []
    if funcs and not ida_hexrays.init_hexrays_plugin():
        problems.append(f"decompiler: not available, so the decompiler edits of {len(funcs)} function(s) were skipped")
    else:
        for item in funcs:
            _import_decompiler(item, delta, check)
    return done, problems


def format_user_data(data: dict) -> str:
    """JSON with one list item per line, so two exports diff line by line."""
    parts = []
    for key, value in data.items():
        if isinstance(value, list) and value:
            items = ",\n".join("  " + json.dumps(v, ensure_ascii=False) for v in value)
            parts.append(f" {json.dumps(key)}: [\n{items}\n ]")
        else:
            parts.append(f" {json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}")
    return "{\n" + ",\n".join(parts) + "\n}\n"


def write_atomic(path: str, text: str):
    """Through a temporary file, so a crash while writing leaves the previous file intact."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def load_user_data(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or data.get("format") != USERDATA_FORMAT:
        raise ValueError(f"{path} is not an IDASlicer analysis export")
    if data.get("version") != USERDATA_VERSION:
        raise ValueError(f"{path} has format version {data.get('version')}; this plugin reads version {USERDATA_VERSION}")
    return data


def _userdata_counts(data: dict) -> str:
    labels = {
        "patches": "patched byte runs",
        "functions": "functions",
        "names": "names",
        "applied_types": "types at addresses",
        "func_comments": "function comments",
        "bookmarks": "bookmarks",
    }
    parts = [f"{len(data[key])} {label}" for key, label in labels.items()]
    parts.append(f"{sum(bool(_TYPE_BLOCK.fullmatch(line)) for line in data['types'])} local types")
    dec = data["decompiler"]
    parts.append("no decompiler" if dec is None else f"decompiler edits in {len(dec)} functions")
    return ", ".join(parts)


def _slicer_list_path() -> str | None:
    """Where this database's slicer list lives: next to the database, so each
    slice keeps its own even though every slice from one template has the same input file."""
    idb = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    return os.path.splitext(idb)[0] + ".slicer.json" if idb else None


def _same_path(a: str, b: str) -> bool:
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


# --- UI Components ---


def _qt_flags(*flags):
    """OR Qt flags together without tripping IDA's PyQt5 shim.

    When something in the session imports PyQt5, IDA's shim (PyQt5/utils.py)
    replaces __or__ on every PySide6 enum that is not already an IntEnum/IntFlag.
    The replacement warns (RuntimeWarning) even when both operands are the same
    enum type, so a plain `A | B` is enough to trigger it. Despite the name of
    the shim's warn_once_per_module(), the dedupe is Python's default filter,
    which keys on source line -- so every OR site reports separately.

    Only enums whose base is Flag need this. Checked against IDA 9.3's bundled
    PySide6 6.8.0: QDialogButtonBox.StandardButton and
    QAbstractItemView.EditTrigger are Flag and do need it, while
    QMessageBox.StandardButton is an IntFlag and ORs natively without warning.
    Only __or__ is patched, so `&` and `~` on Qt flags are fine either way."""
    combined = 0
    for f in flags:
        combined |= f.value
    return type(flags[0])(combined)


class _SizeItem(QtWidgets.QTableWidgetItem):
    """Size cell: shows "0x64 (100)" but hands the editor just "0x64".

    QTableWidgetItem aliases DisplayRole onto EditRole, so without this override
    an inline edit would start with the whole composite string for the user to
    clear and retype."""

    def __init__(self, size):
        super().__init__(f"{hex(size)} ({size})")
        self._edit_text = hex(size)

    def data(self, role):
        if role == QtCore.Qt.ItemDataRole.EditRole:
            return self._edit_text
        return super().data(role)


class _NameItem(QtWidgets.QTableWidgetItem):
    """Name cell: shows the name demangled but edits the stored one, which is
    also what becomes the segment name on export."""

    def __init__(self, name, start):
        shown = _display_name(name, start)
        super().__init__(shown)
        self._edit_text = name
        if shown != name:
            self.setToolTip(name)

    def data(self, role):
        if role == QtCore.Qt.ItemDataRole.EditRole:
            return self._edit_text
        return super().data(role)


class SlicerTable(QtWidgets.QTableWidget):
    COL_NAME, COL_START, COL_END, COL_SIZE, COL_REF, COL_ATTRS, COL_SIG = range(7)

    def __init__(self, plugin, parent=None):
        super().__init__(parent)
        self.plugin = plugin
        self._filter_text = ""
        self.setColumnCount(7)
        self.setHorizontalHeaderLabels(["Name", "Start", "End", "Size", "Ref", "Attributes", "Sig"])
        self.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        # Deliberately without AnyKeyPressed: Delete on a selected row deletes
        # entries (see keyPressEvent), so stray typing must not open an editor.
        self.setEditTriggers(_qt_flags(QtWidgets.QAbstractItemView.EditTrigger.DoubleClicked, QtWidgets.QAbstractItemView.EditTrigger.EditKeyPressed))
        self._pending_jump = None
        self._jump_timer = QtCore.QTimer(self)
        self._jump_timer.setSingleShot(True)
        self._jump_timer.timeout.connect(self._do_pending_jump)
        self.customContextMenuRequested.connect(self.show_context_menu)
        self.cellClicked.connect(self.on_cell_clicked)
        self.cellDoubleClicked.connect(self.on_cell_double_clicked)
        self.itemChanged.connect(self.on_item_changed)

    @property
    def entries(self):
        return self.plugin.entries

    def add_entry(self, entry):
        self.entries.append(entry)
        self.refresh()
        self.plugin.save_entries()

    def refresh(self):
        # setItem emits itemChanged, so rebuilding the table would otherwise
        # feed every display string back through on_item_changed as if the user
        # had typed it.
        self.blockSignals(True)
        try:
            self.setRowCount(0)
            for i, entry in enumerate(self.entries):
                self.insertRow(i)
                self.setItem(i, self.COL_NAME, _NameItem(entry.name, entry.start))
                self.setItem(i, self.COL_START, QtWidgets.QTableWidgetItem(hex(entry.start)))
                self.setItem(i, self.COL_END, QtWidgets.QTableWidgetItem(hex(entry.end)))
                self.setItem(i, self.COL_SIZE, _SizeItem(entry.size()))

                perm_str = ""
                perm_str += "R" if entry.perm & ida_segment.SEGPERM_READ else "."
                perm_str += "W" if entry.perm & ida_segment.SEGPERM_WRITE else "."
                perm_str += "X" if entry.perm & ida_segment.SEGPERM_EXEC else "."
                attr_str = f"{perm_str} | T:{entry.seg_type} | A:{entry.align}"
                if entry.recursive:
                    attr_str += " | rec"

                # Ref records where the scan found this range and means nothing
                # if retyped; Attributes is a composite rendering; Sig is derived
                # from the bytes. None round-trips through a text editor, so all
                # three stay read-only.
                ref_item = QtWidgets.QTableWidgetItem(_ref_label(entry.ref))
                if entry.ref is not None:
                    ref_item.setToolTip("Click to jump to the reference that pulled this range in.")
                for col, item in (
                    (self.COL_REF, ref_item),
                    (self.COL_ATTRS, QtWidgets.QTableWidgetItem(attr_str)),
                    (self.COL_SIG, QtWidgets.QTableWidgetItem(entry.sig)),
                ):
                    item.setFlags(item.flags() & ~QtCore.Qt.ItemFlag.ItemIsEditable)
                    self.setItem(i, col, item)
        finally:
            self.blockSignals(False)
        self.apply_filter(self._filter_text)

    def on_item_changed(self, item):
        """Commit an inline cell edit back onto the entry. Anything unparseable
        or out of order reverts, by rebuilding the row from the entry it failed
        to change."""
        row, col = item.row(), item.column()
        if row >= len(self.entries):
            return
        entry = self.entries[row]
        text = item.text().strip()
        old_start, old_end = entry.start, entry.end

        if col == self.COL_NAME:
            if not text:
                print("[IDASlicer] Name cannot be empty.")
                self.refresh()
                return
            entry.name = text
        elif col in (self.COL_START, self.COL_END, self.COL_SIZE):
            try:
                value = int(text, 0)
            except ValueError:
                print(f"[IDASlicer] Not a hex value: {text!r}")
                self.refresh()
                return
            if value < 0:
                print(f"[IDASlicer] Negative value: {text!r}")
                self.refresh()
                return
            if col == self.COL_START:
                if value > entry.end:
                    print(f"[IDASlicer] Start {hex(value)} is past End {hex(entry.end)}.")
                    self.refresh()
                    return
                entry.start = value
            elif col == self.COL_END:
                if value < entry.start:
                    print(f"[IDASlicer] End {hex(value)} is before Start {hex(entry.start)}.")
                    self.refresh()
                    return
                entry.end = value
            else:
                entry.end = entry.start + value
            entry.update_sig()
        else:
            return

        self.refresh()
        self.plugin.save_entries()

        # Same rule as the Edit dialog: a recursive entry whose range moved gets
        # its new range scanned for references.
        if entry.recursive and (entry.start, entry.end) != (old_start, old_end):
            self.plugin.rescan_range_entry(entry)

    def apply_filter(self, text):
        """Hide rows where no column contains `text` (case-insensitive) and, when
        `text` is an address, whose range does not contain it."""
        self._filter_text = text or ""
        needle = self._filter_text.lower()
        addr = _parse_addr_query(needle)
        for row in range(self.rowCount()):
            hit = not needle
            if not hit and addr is not None and row < len(self.entries):
                hit = self.entries[row].start <= addr < self.entries[row].end
            if not hit:
                for col in range(self.columnCount()):
                    item = self.item(row, col)
                    # EditRole too: a name cell shows the demangled name but edits the mangled one.
                    if item and (needle in item.text().lower() or needle in str(item.data(QtCore.Qt.ItemDataRole.EditRole)).lower()):
                        hit = True
                        break
            self.setRowHidden(row, not hit)

    def on_cell_clicked(self, row, col):
        """Clicking the Start, End or Ref cell jumps the IDA view to that address.

        Qt delivers the first click of a double click as an ordinary click, so
        jumping right here would navigate away every time the user double clicks
        the cell to edit it. Hold the jump for the double-click interval instead;
        `on_cell_double_clicked` cancels it if the second click arrives. The cost
        is that a real single click navigates that much later.

        The address comes off the entry rather than the cell text: Ref renders as
        "0x1234 (sub_1000+0x8)", which no int() parse would survive."""
        if row >= len(self.entries):
            return
        entry = self.entries[row]
        ea = {self.COL_START: entry.start, self.COL_END: entry.end, self.COL_REF: entry.ref}.get(col)
        if ea is None:
            return
        self._pending_jump = ea
        self._jump_timer.start(QtWidgets.QApplication.doubleClickInterval())

    def on_cell_double_clicked(self, row, col):
        """The cell editor is opening -- drop the jump the first click queued."""
        self._jump_timer.stop()
        self._pending_jump = None

    def _do_pending_jump(self):
        ea = self._pending_jump
        self._pending_jump = None
        if ea is None:
            return
        # The End value is an exclusive bound, so it often points one past the
        # last mapped byte (unmapped). Back up to the last mapped address so the
        # jump lands somewhere valid instead of failing.
        if not ida_bytes.is_mapped(ea):
            prev = ida_bytes.prev_addr(ea)
            if prev != idaapi.BADADDR:
                ea = prev
        ida_kernwin.jumpto(ea)

    def show_context_menu(self, pos):
        selected_rows = [index.row() for index in self.selectionModel().selectedRows()]
        if not selected_rows:
            return

        menu = QtWidgets.QMenu()
        edit_action = None
        if len(selected_rows) == 1:
            edit_action = menu.addAction("Edit")
        recreate_action = menu.addAction("Recreate function")
        delete_action = menu.addAction("Delete")

        action = menu.exec(self.mapToGlobal(pos))
        if edit_action and action == edit_action:
            self.edit_entry(selected_rows[0])
        elif action == recreate_action:
            self.recreate_functions(selected_rows)
        elif action == delete_action:
            self.delete_entries(selected_rows)

    def recreate_functions(self, rows):
        """Undefine the code in each selected range, then (re)create a function
        at the range start. Useful when IDA's auto-analysis got the function
        bounds wrong and the slice range carries the intended extent."""
        for row in rows:
            entry = self.entries[row]
            start, end = entry.start, entry.end
            size = end - start
            if size <= 0:
                continue
            # Drop any function already covering the start so add_func can
            # redefine it cleanly, then undefine the whole range.
            existing = ida_funcs.get_func(start)
            if existing is not None:
                ida_funcs.del_func(existing.start_ea)
            ida_bytes.del_items(start, ida_bytes.DELIT_SIMPLE, size)
            if not ida_funcs.add_func(start, end):  # ty:ignore[too-many-positional-arguments]
                # Fall back to letting IDA pick the end if explicit bounds fail.
                ida_funcs.add_func(start)
        ida_kernwin.request_refresh(ida_kernwin.IWID_DISASMS)

    def delete_entries(self, rows):
        # Sort rows in reverse order to pop from the end to keep indices valid
        for row in sorted(rows, reverse=True):
            self.entries.pop(row)
        self.refresh()
        self.plugin.save_entries()

    def keyPressEvent(self, event):
        if event.key() == QtCore.Qt.Key.Key_Delete:
            selected_rows = [index.row() for index in self.selectionModel().selectedRows()]
            if selected_rows:
                self.delete_entries(selected_rows)
        else:
            super().keyPressEvent(event)

    def edit_entry(self, row):
        entry = self.entries[row]
        dialog = QtWidgets.QDialog(self)
        dialog.setWindowTitle("Edit Entry")
        layout = QtWidgets.QFormLayout(dialog)

        name_edit = QtWidgets.QLineEdit(entry.name)
        start_edit = QtWidgets.QLineEdit(hex(entry.start))
        end_edit = QtWidgets.QLineEdit(hex(entry.end))
        size_edit = QtWidgets.QLineEdit(hex(entry.size()))
        perm_edit = QtWidgets.QLineEdit(str(entry.perm))
        type_edit = QtWidgets.QLineEdit(str(entry.seg_type))
        align_edit = QtWidgets.QLineEdit(str(entry.align))
        recursive_check = QtWidgets.QCheckBox("Re-scan references when the range changes")
        recursive_check.setChecked(entry.recursive)

        # Size is a derived view of End: typing a size moves End, while editing
        # Start or End recomputes Size. End stays the authoritative field that
        # the accept handler below reads. These connect to textEdited rather
        # than textChanged because textEdited does not fire on setText(), so the
        # two handlers cannot retrigger each other.
        def _parse_hex(text):
            try:
                return int(text.strip(), 16)
            except ValueError:
                return None

        def sync_end_from_size(_text=None):
            start = _parse_hex(start_edit.text())
            size = _parse_hex(size_edit.text())
            if start is None or size is None or size < 0:
                return
            end_edit.setText(hex(start + size))

        def sync_size_from_end(_text=None):
            start = _parse_hex(start_edit.text())
            end = _parse_hex(end_edit.text())
            if start is None or end is None or end < start:
                return
            size_edit.setText(hex(end - start))

        size_edit.textEdited.connect(sync_end_from_size)
        end_edit.textEdited.connect(sync_size_from_end)
        start_edit.textEdited.connect(sync_size_from_end)

        layout.addRow("Name:", name_edit)
        layout.addRow("Start (hex):", start_edit)
        layout.addRow("End (hex):", end_edit)
        layout.addRow("Size (hex):", size_edit)
        layout.addRow("Permissions (int):", perm_edit)
        layout.addRow("Type (int):", type_edit)
        layout.addRow("Alignment (int):", align_edit)
        layout.addRow("Recursive:", recursive_check)

        buttons = QtWidgets.QDialogButtonBox(
            _qt_flags(QtWidgets.QDialogButtonBox.StandardButton.Ok, QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addRow(buttons)

        if dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted:
            # Parse everything before touching the entry, so a bad field
            # leaves it exactly as it was.
            try:
                name = name_edit.text().strip()
                start = int(start_edit.text(), 16)
                end = int(end_edit.text(), 16)
                perm = int(perm_edit.text())
                seg_type = int(type_edit.text())
                align = int(align_edit.text())
            except ValueError:
                QtWidgets.QMessageBox.warning(self, "Error", "Invalid input format.")
                return
            if not name:
                QtWidgets.QMessageBox.warning(self, "Error", "Name cannot be empty.")
                return
            if end < start:
                QtWidgets.QMessageBox.warning(self, "Error", f"End {hex(end)} is before Start {hex(start)}.")
                return

            old_start, old_end = entry.start, entry.end
            entry.name, entry.start, entry.end = name, start, end
            entry.perm, entry.seg_type, entry.align = perm, seg_type, align
            entry.recursive = recursive_check.isChecked()
            entry.update_sig()

            self.refresh()
            self.plugin.save_entries()

            # If this is a recursive entry and its range changed, scan the new
            # range for references and add any newly discovered ranges.
            if entry.recursive and (entry.start, entry.end) != (old_start, old_end):
                self.plugin.rescan_range_entry(entry)


class SettingsDialog(QtWidgets.QDialog):
    """Scanner tuning and analysis export options, kept out of the entry Edit
    dialog because none of it applies to any one range."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("IDASlicer Settings")
        layout = QtWidgets.QFormLayout(self)

        self.explore_spin = QtWidgets.QSpinBox()
        self.explore_spin.setRange(0, 0x100000)
        self.explore_spin.setSuffix(" bytes")
        self.explore_spin.setValue(SETTINGS["max_explore_len"])
        self.explore_spin.setToolTip(
            "When a reference lands on data, the item it hits is taken whole, and the\n"
            "unnamed items after it are added until the span reaches this length -- IDA\n"
            "often types only the first field of a struct or entry of a table. It is a\n"
            "threshold, not a hard cap: the item that crosses the line is taken whole,\n"
            "so a range can end past it. The walk also stops early at a named address,\n"
            "at code, at unmapped memory, or at the end of the segment. Data without a\n"
            "value (BSS) is not limited: it costs nothing to carry.\n"
            "\n"
            "0 takes only the item at the target address.\n"
            "Raise it when referenced blobs come out truncated; lower it when scans\n"
            "swallow neighbouring data."
        )

        self.skip_named_check = QtWidgets.QCheckBox("Skip data that already has a name")
        self.skip_named_check.setChecked(SETTINGS["skip_named_data"])
        self.skip_named_check.setToolTip(
            "Do not pull in referenced data that carries a name. Shrinks a slice by\n"
            "leaving named globals out, at the cost of references to them landing on\n"
            "addresses the slice does not contain."
        )

        layout.addRow("Loose data explore length:", self.explore_spin)
        layout.addRow("", self.skip_named_check)

        hint = QtWidgets.QLabel("Applies to later scans. Entries already in the list keep the ranges they were collected with.")
        hint.setWordWrap(True)
        hint.setEnabled(False)
        layout.addRow(hint)

        self.all_types_check = QtWidgets.QCheckBox("Export every local type")
        self.all_types_check.setChecked(SETTINGS["export_all_types"])
        self.all_types_check.setToolTip(
            "IDA does not record which local types you wrote. By default an export\n"
            "holds only the types used by the exported function, data and call\n"
            "types and decompiler edits, plus the types they depend on. Turn this\n"
            "on to keep types nothing uses yet, or library types you edited that\n"
            "only IDA's own prototypes use."
        )
        layout.addRow("", self.all_types_check)

        standard = QtWidgets.QDialogButtonBox.StandardButton
        buttons = QtWidgets.QDialogButtonBox(_qt_flags(standard.Ok, standard.Cancel, standard.RestoreDefaults))
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        buttons.button(standard.RestoreDefaults).clicked.connect(self.restore_defaults)
        layout.addRow(buttons)

    def restore_defaults(self):
        self.explore_spin.setValue(DEFAULT_SETTINGS["max_explore_len"])
        self.skip_named_check.setChecked(DEFAULT_SETTINGS["skip_named_data"])
        self.all_types_check.setChecked(DEFAULT_SETTINGS["export_all_types"])

    def values(self) -> Settings:
        return {
            "max_explore_len": self.explore_spin.value(),
            "skip_named_data": self.skip_named_check.isChecked(),
            "export_all_types": self.all_types_check.isChecked(),
        }


FORM_TITLE = "Slicer List"


class SlicerPluginForm(ida_kernwin.PluginForm):
    def __init__(self, plugin):
        super().__init__()
        self.plugin = plugin

    def OnCreate(self, form):
        self.parent = self.FormToPyQtWidget(form)
        self.layout = QtWidgets.QVBoxLayout(self.parent)

        search_layout = QtWidgets.QHBoxLayout()
        search_layout.addWidget(QtWidgets.QLabel("Search:"))
        self.search_edit = QtWidgets.QLineEdit()
        self.search_edit.setPlaceholderText("Filter by any field, or by an address (0x1000) inside a range...")
        self.search_edit.setClearButtonEnabled(True)
        search_layout.addWidget(self.search_edit)
        self.settings_button = QtWidgets.QPushButton("Settings")
        self.settings_button.clicked.connect(self.on_settings_clicked)
        search_layout.addWidget(self.settings_button)
        self.reload_button = QtWidgets.QPushButton("Reload")
        self.reload_button.setToolTip("Load idaslicer.py again from disk, so that changes to it take effect without restarting IDA")
        self.reload_button.clicked.connect(lambda: ida_kernwin.process_ui_action("idaslicer:reload"))
        search_layout.addWidget(self.reload_button)
        self.layout.addLayout(search_layout)

        self.table = SlicerTable(self.plugin)
        self.search_edit.textChanged.connect(self.table.apply_filter)
        self.layout.addWidget(self.table)
        self.table.refresh()

        type_layout = QtWidgets.QHBoxLayout()
        type_layout.addWidget(QtWidgets.QLabel("File Type:"))
        self.type_edit = QtWidgets.QLineEdit()
        self.type_edit.setText(self.plugin.detect_file_type())
        type_layout.addWidget(self.type_edit)
        type_layout.addWidget(QtWidgets.QLabel("Program name:"))
        self.program_edit = QtWidgets.QLineEdit()
        self.program_edit.setText(source_binary()[0])
        self.program_edit.setToolTip(
            "The input file name the slice records, and the default name of the slice database.\nLeave it empty to keep the template's."
        )
        type_layout.addWidget(self.program_edit)
        self.slice_button = QtWidgets.QPushButton("Slice and Create IDA Database")
        self.slice_button.clicked.connect(self.on_slice_clicked)
        type_layout.addWidget(self.slice_button)
        self.slice_analysis_check = QtWidgets.QCheckBox("With user analysis")
        self.slice_analysis_check.setToolTip(
            "Carry this database's function bounds, names, types, function comments,\n"
            "bookmarks and decompiler edits within the listed ranges into the slice,\n"
            "and let IDA finish analysing it before it is saved."
        )
        type_layout.addWidget(self.slice_analysis_check)
        self.slice_auto_check = QtWidgets.QCheckBox("With auto analysis")
        self.slice_auto_check.setToolTip(
            "Also carry what IDA's own analysis made within the listed ranges:\n"
            "operands shown as offsets, enums and struct offsets, and the\n"
            "names and types IDA gave. Instructions and data items are left to\n"
            "IDA's analysis of the slice. Comes with the user analysis."
        )
        self.slice_auto_check.setEnabled(False)
        self.slice_analysis_check.toggled.connect(self.slice_auto_check.setEnabled)
        type_layout.addWidget(self.slice_auto_check)
        # A non-zero stretch factor takes all spare width, so the edit and button keep their natural size.
        type_layout.addStretch(1)
        self.layout.addLayout(type_layout)

        seg_layout = QtWidgets.QHBoxLayout()
        self.save_seg_button = QtWidgets.QPushButton("Save segments to .seg files")
        self.save_seg_button.clicked.connect(self.on_save_seg_clicked)
        seg_layout.addWidget(self.save_seg_button)
        self.merge_check = QtWidgets.QCheckBox("Merge all ranges into a single .seg file")
        seg_layout.addWidget(self.merge_check)
        self.import_seg_button = QtWidgets.QPushButton("Import .seg files")
        self.import_seg_button.clicked.connect(self.on_import_seg_clicked)
        seg_layout.addWidget(self.import_seg_button)
        seg_layout.addStretch(1)
        self.layout.addLayout(seg_layout)

        analysis_layout = QtWidgets.QHBoxLayout()
        self.export_analysis_button = QtWidgets.QPushButton("Export user analysis...")
        self.export_analysis_button.setToolTip("Save your names, types, function comments and decompiler edits to a file")
        self.export_analysis_button.clicked.connect(
            lambda: self.plugin.export_analysis(self.analysis_ranges_check.isChecked(), self.export_patches_check.isChecked())
        )
        analysis_layout.addWidget(self.export_analysis_button)
        self.export_patches_check = QtWidgets.QCheckBox("With patches")
        self.export_patches_check.setChecked(True)
        self.export_patches_check.setToolTip("Include the bytes patched in this database in the export.")
        analysis_layout.addWidget(self.export_patches_check)
        self.import_analysis_button = QtWidgets.QPushButton("Import user analysis...")
        self.import_analysis_button.setToolTip("Apply an exported analysis to this database, e.g. one rebuilt after a crash")
        self.import_analysis_button.clicked.connect(lambda: self.plugin.import_analysis(self.analysis_ranges_check.isChecked()))
        analysis_layout.addWidget(self.import_analysis_button)
        self.analysis_ranges_check = QtWidgets.QCheckBox("Only the listed ranges")
        self.analysis_ranges_check.setToolTip(
            "Export or import only what lies in the ranges of the slicer list:\n"
            "carry this database's analysis into a slice made from them, or let an\n"
            "import touch nothing outside them. Functions count by their start;\n"
            "local types have no address and are imported whole."
        )
        analysis_layout.addWidget(self.analysis_ranges_check)
        analysis_layout.addStretch(1)
        self.layout.addLayout(analysis_layout)

    def on_settings_clicked(self):
        dialog = SettingsDialog(self.parent)
        if dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted:
            SETTINGS.update(dialog.values())
            self.plugin.save_settings()

    def OnClose(self, form):
        # IDA destroys the Qt widgets when the form closes, but this Python
        # object survives. Drop the plugin's reference so later refreshes are
        # skipped and the next Show() builds a fresh form, instead of reaching
        # through to an already-deleted QTableWidget.
        self.plugin.form = None

    def on_slice_clicked(self):
        if not ida_domain:
            QtWidgets.QMessageBox.critical(
                self.parent,
                "Error",
                "IDA Domain API not found. This feature requires IDA Pro 9.1 or later.",
            )
            return

        file_type_str = self.type_edit.text().strip()
        if not file_type_str:
            QtWidgets.QMessageBox.warning(self.parent, "Error", "Please enter a file type.")
            return

        with_analysis = self.slice_analysis_check.isChecked()
        self.plugin.perform_slice(
            self.table.entries,
            file_type_str,
            with_analysis=with_analysis,
            program_name=self.program_edit.text(),
            with_auto=with_analysis and self.slice_auto_check.isChecked(),
        )

    def on_save_seg_clicked(self):
        self.plugin.save_segments_to_files(self.table.entries, merge=self.merge_check.isChecked())

    def on_import_seg_clicked(self):
        self.plugin.import_segments_from_files()

    def add_entry(self, entry):
        self.table.add_entry(entry)


# --- Actions ---


class AddToSlicerHandler(ida_kernwin.action_handler_t):
    def __init__(self, plugin, mode):
        ida_kernwin.action_handler_t.__init__(self)
        self.plugin = plugin
        self.mode = mode

    def activate(self, ctx):
        if self.mode == "function_recursive":
            ea = ctx.cur_ea
            func = ida_funcs.get_func(ea)
            if func:
                self.plugin.add_function_recursive(func.start_ea)
            else:
                # IDA hasn't defined a function here: reconstruct its extent by
                # flooding control flow, then seed the recursive scan from it.
                blocks = reconstruct_func_range(ea)
                if not blocks:
                    print("Could not reconstruct a function range at current address.")
                    return 0
                self.plugin.add_ranges_recursive(blocks)
            return 1
        if self.mode == "callers_recursive":
            self.plugin.add_callers_recursive(ctx.cur_ea)
            return 1
        if self.mode == "function":
            return 1 if self.plugin.add_function(ctx.cur_ea) else 0
        elif self.mode == "segment":
            ea = ctx.cur_ea
            seg = ida_segment.getseg(ea)
            if not seg:
                print("No segment at current address.")
                return 0
            start, end = seg.start_ea, seg.end_ea
        else:
            # Try to get selection
            success, start, end = ida_kernwin.read_range_selection(ctx.widget)
            if not success:
                # No selection, use current address
                start = ctx.cur_ea
                # Get the size of the item at current address (instruction or data)
                item_size = ida_bytes.get_item_size(start)
                end = start + item_size
                print(f"No selection, adding current item at {hex(start)} (size {item_size})")

        seg = ida_segment.getseg(start)
        if not seg:
            print("Address not in segment.")
            return 0

        # Function name for code inside a function, else "{segment}_{addr}".
        name = self.plugin._range_name(start, seg)
        perm = seg.perm
        seg_type = seg.type
        align = seg.align

        entry = SlicerEntry(name, start, end, perm, seg_type, align)
        self.plugin.add_to_list(entry)
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_FOR_WIDGET if ctx.widget_type == ida_kernwin.BWN_DISASM else ida_kernwin.AST_DISABLE_FOR_WIDGET


class ReloadHandler(ida_kernwin.action_handler_t):
    def __init__(self, plugin):
        ida_kernwin.action_handler_t.__init__(self)
        self.plugin = plugin

    def activate(self, ctx):
        # Later, from Qt's event loop: the reload unregisters this action and
        # closes the panel, which must not happen inside their own callbacks.
        # Not from an IDA timer: unregister_timer() inside one hangs IDA.
        QtCore.QTimer.singleShot(0, self.plugin.reload)
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


# --- Main Plugin ---


class IDASlicerPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MOD
    comment = "Slices functions/selections/segments into a new IDA database."
    help = "Right-click in IDA View to add to slicer list."
    wanted_name = "IDASlicer"
    wanted_hotkey = ""

    def init(self):
        global _PLUGIN
        _PLUGIN = self
        self.form = None
        self.entries = []
        self.last_import_path = ""
        self.load_config()
        self.register_actions()
        self.hooks = SlicerUIHooks(self)  # ty:ignore[missing-argument]
        self.hooks.hook()
        return ida_idaapi.PLUGIN_KEEP

    def _get_config_path(self):
        """Settings shared by every database, next to the plugin."""
        return os.path.join(os.path.dirname(os.path.realpath(__file__)), "idaslicer_config.json")

    def _list_path(self) -> str | None:
        return _slicer_list_path()

    def _read_config(self) -> dict:
        path = self._get_config_path()
        if not os.path.exists(path):
            return {}
        try:
            with open(path, encoding="utf-8") as f:
                config = json.load(f)
        except (OSError, ValueError) as e:
            print(f"[IDASlicer] Failed to read {path}: {e}")
            return {}
        return config if isinstance(config, dict) else {}

    def _write_config(self, config: dict):
        try:
            write_atomic(self._get_config_path(), json.dumps(config, indent=4))
        except OSError as e:
            print(f"[IDASlicer] Failed to save the settings: {e}")

    def load_config(self):
        config = self._read_config()
        self.last_import_path = config.get("last_import_path", "")
        _apply_stored_settings(config.get("settings"))
        path = self._list_path()
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    self.entries = [SlicerEntry.from_dict(d) for d in json.load(f)["entries"]]
            except (OSError, ValueError, KeyError, TypeError) as e:
                print(f"[IDASlicer] Failed to read the slicer list {path}: {e}")
                self.entries = []
        else:
            # Slicer lists used to live in the global config, keyed by input-file MD5.
            md5 = ida_nalt.retrieve_input_file_md5()
            old = config.get("entries", {}).get(md5.hex()) if md5 else None
            self.entries = [SlicerEntry.from_dict(d) for d in old or []]
            if old is not None and self.save_entries():
                del config["entries"][md5.hex()]
                self._write_config(config)
        if self.form and hasattr(self.form, "table"):
            self.form.table.refresh()

    def save_entries(self) -> bool:
        """Write the slicer list next to the database. False when it could not be."""
        path = self._list_path()
        if not path:
            return False
        if not self.entries and not os.path.exists(path):
            return True
        try:
            write_atomic(path, format_user_data({"entries": [e.to_dict() for e in self.entries]}))
        except OSError as e:
            print(f"[IDASlicer] Failed to save the slicer list {path}: {e}")
            return False
        return True

    def save_settings(self):
        config = self._read_config()
        config["last_import_path"] = self.last_import_path
        config["settings"] = dict(SETTINGS)
        self._write_config(config)

    def term(self):
        self.unregister_actions()
        if hasattr(self, "hooks"):
            self.hooks.unhook()

    def _listed_ranges(self) -> list[tuple[int, int]] | None:
        if not self.entries:
            QtWidgets.QMessageBox.warning(None, "No ranges", "The slicer list is empty, so it has no ranges to limit this to.")
            return None
        return _merge_intervals((e.start, e.end) for e in self.entries)

    def export_analysis(self, listed_ranges: bool = False, with_patches: bool = True):
        ranges = None
        if listed_ranges and (ranges := self._listed_ranges()) is None:
            return
        default = os.path.splitext(ida_loader.get_path(ida_loader.PATH_TYPE_IDB))[0] + ".userdata.json"
        path, _ = QtWidgets.QFileDialog.getSaveFileName(None, "Export user analysis", default, "Analysis export (*.json)")
        if not path:
            return
        ida_kernwin.show_wait_box("Exporting user analysis...")
        try:
            data = export_user_data(ranges=ranges, progress=_export_progress("Exporting user analysis..."))
            left_out = 0 if with_patches else len(data["patches"])
            if not with_patches:
                data["patches"] = []
            ida_kernwin.replace_wait_box("Exporting user analysis...\nWriting the file")
            write_atomic(path, format_user_data(data))
        except ScanCancelled:
            print("[IDASlicer] Analysis export cancelled; no file written.")
            return
        except Exception as e:  # noqa: BLE001
            print(f"[IDASlicer] Analysis export failed: {e}")
            QtWidgets.QMessageBox.critical(None, "Export failed", str(e))
            return
        finally:
            ida_kernwin.hide_wait_box()
        summary = f"Exported to {path}:\n{_userdata_counts(data)}"
        if ranges is not None:
            summary = f"Only what lies in {len(ranges)} ranges of the slicer list -- not a full backup.\n{summary}"
        if left_out:
            summary += f"\n\nLeft out: {left_out} patched byte runs (With patches is off)."
        if data["not_exported"]:
            summary += "\n\nNot exported:\n" + "\n".join(data["not_exported"])
        print(f"[IDASlicer] {summary}")
        QtWidgets.QMessageBox.information(None, "Analysis exported", summary)

    def import_analysis(self, listed_ranges: bool = False):
        ranges = None
        if listed_ranges and (ranges := self._listed_ranges()) is None:
            return
        start_dir = os.path.dirname(ida_loader.get_path(ida_loader.PATH_TYPE_IDB))
        path, _ = QtWidgets.QFileDialog.getOpenFileName(None, "Import user analysis", start_dir, "Analysis export (*.json);;All files (*)")
        if not path:
            return
        try:
            data = load_user_data(path)
        except (OSError, ValueError) as e:
            QtWidgets.QMessageBox.critical(None, "Import failed", str(e))
            return
        source_file, source_md5 = source_binary()
        if data.get("input_md5") and source_md5 and data["input_md5"] != source_md5:
            answer = QtWidgets.QMessageBox.question(
                None,
                "Different binary",
                f"{os.path.basename(path)} was exported from {data.get('input_file')}, not from this binary "
                f"({source_file}) or a slice of it. Import it anyway?\n\n"
                "A slice made by an older IDASlicer names its template's binary instead.",
            )
            if answer != QtWidgets.QMessageBox.StandardButton.Yes:
                return
        if not ida_auto.auto_is_ok():
            answer = QtWidgets.QMessageBox.question(
                None,
                "Analysis still running",
                "IDA is still analysing this database, and what it finds later can replace imported function bounds and types. Import anyway?",
            )
            if answer != QtWidgets.QMessageBox.StandardButton.Yes:
                return
        delta = ida_nalt.get_imagebase() - data["imagebase"]
        shift = shift_by_image_base(data)
        if shift is None:
            answer = QtWidgets.QMessageBox.question(
                None,
                "Image base differs",
                f"{os.path.basename(path)} was exported with image base {data['imagebase']:#x}, this database has "
                f"{ida_nalt.get_imagebase():#x}, and its functions do not tell which applies.\n\n"
                f"Yes: move every address by {delta:#x} (this database was rebuilt or rebased).\n"
                "No: keep the addresses (the file comes from a slice made by an older IDASlicer, "
                "which kept the addresses but not the image base).",
            )
            shift = answer == QtWidgets.QMessageBox.StandardButton.Yes
        ida_kernwin.show_wait_box("Importing user analysis...")
        try:
            done, problems = import_user_data(data, shift, ranges)
        finally:
            ida_kernwin.hide_wait_box()
        lines = [f"Applied from {path}:"]
        if delta:
            lines.append(f"  addresses moved by {delta:#x} for the new image base" if shift else "  addresses kept, image base ignored")
        if ranges is not None:
            lines.append(f"  only within {len(ranges)} ranges of the slicer list")
        lines += [f"  {kind}: {n}" for kind, n in sorted(done.items())]
        print("[IDASlicer] " + "\n".join(lines + problems))
        if problems:
            shown = problems[:_PROBLEMS_SHOWN]
            lines += ["", f"{len(problems)} item(s) could not be applied (all are listed in the Output window):", *shown]
            if len(problems) > len(shown):
                lines.append("...")
        QtWidgets.QMessageBox.information(None, "Analysis imported", "\n".join(lines))

    def run(self, arg):
        self.load_config()
        if not self.form:
            self.form = SlicerPluginForm(self)  # ty:ignore[missing-argument]
        self.form.Show(FORM_TITLE)
        if self.form:
            self.form.table.refresh()

    def create_form_widget(self):
        """Build the panel without showing it, for IDA to place where the saved desktop had it."""
        if not self.form:
            self.form = SlicerPluginForm(self)  # ty:ignore[missing-argument]
        self.form.Show(FORM_TITLE, ida_kernwin.PluginForm.WOPN_CREATE_ONLY)
        return self.form.GetWidget()

    def register_actions(self):
        ida_kernwin.register_action(
            ida_kernwin.action_desc_t(
                "idaslicer:add_func",
                "Add function to slicer",
                AddToSlicerHandler(self, "function"),  # ty:ignore[too-many-positional-arguments]
            )
        )
        ida_kernwin.register_action(
            ida_kernwin.action_desc_t(
                "idaslicer:add_func_recursive",
                "Add function recursively to slicer",
                AddToSlicerHandler(self, "function_recursive"),  # ty:ignore[too-many-positional-arguments]
            )
        )
        ida_kernwin.register_action(
            ida_kernwin.action_desc_t(
                "idaslicer:add_callers_recursive",
                "Add callers (Xrefs graph to) recursively to slicer",
                AddToSlicerHandler(self, "callers_recursive"),  # ty:ignore[too-many-positional-arguments]
            )
        )
        ida_kernwin.register_action(
            ida_kernwin.action_desc_t(
                "idaslicer:add_sel",
                "Add selection to slicer",
                AddToSlicerHandler(self, "selection"),  # ty:ignore[too-many-positional-arguments]
            )
        )
        ida_kernwin.register_action(
            ida_kernwin.action_desc_t(
                "idaslicer:add_seg",
                "Add current segment to slicer",
                AddToSlicerHandler(self, "segment"),  # ty:ignore[too-many-positional-arguments]
            )
        )
        ida_kernwin.register_action(
            ida_kernwin.action_desc_t(
                "idaslicer:reload",
                "IDASlicer: reload the plugin from disk",
                ReloadHandler(self),  # ty:ignore[too-many-positional-arguments, missing-argument]
            )
        )

    def reload(self):
        """Run idaslicer.py as it is on disk now in place of the loaded code, without restarting IDA."""
        try:
            with open(__file__, encoding="utf-8") as f:
                code = compile(f.read(), __file__, "exec")
        except (OSError, SyntaxError) as e:
            print(f"[IDASlicer] Not reloaded, nothing changed: {e}")
            return
        reopen = self.form is not None
        if reopen:
            self.form.Close(0)
        self.term()
        try:
            exec(code, globals())  # noqa: S102 -- the plugin's own file
        except Exception:  # noqa: BLE001 -- the plugin must come back up
            traceback.print_exc()
            print("[IDASlicer] Reload failed part way; restart IDA to be sure of the loaded code.")
        else:
            # IDA keeps calling this instance, so it takes the new class.
            self.__class__ = globals()["IDASlicerPlugin"]
            print(f"[IDASlicer] Reloaded {__file__}")
        self.init()
        if reopen:
            self.run(0)

    def unregister_actions(self):
        ida_kernwin.unregister_action("idaslicer:add_func")
        ida_kernwin.unregister_action("idaslicer:add_func_recursive")
        ida_kernwin.unregister_action("idaslicer:add_callers_recursive")
        ida_kernwin.unregister_action("idaslicer:add_sel")
        ida_kernwin.unregister_action("idaslicer:add_seg")
        ida_kernwin.unregister_action("idaslicer:reload")

    def add_to_list(self, *entries):
        """Add hand-picked entries. One that overlaps a listed entry is merged
        into it, as the scan paths do; unlike them, entries that only touch stay
        separate rows, because two adjacent segments added by hand usually
        differ in permissions or type."""
        before = len(self.entries)
        self.entries = _merge_entries(self.entries + list(entries), touching=False)
        merged = before + len(entries) - len(self.entries)
        if merged:
            print(f"[IDASlicer] Merged {merged} overlapping range(s) into the entries they overlap.")
        self.save_entries()
        if self.form:
            self.form.table.refresh()

    @staticmethod
    def _apply_seg_attrs(s, seg_type, align, bitness):
        """Apply bitness, numeric segment type and alignment to a freshly created
        segment. Takes the segment handle its caller just created rather than
        looking one up by address, so it can never land on a neighbouring segment
        that already existed. Type and alignment may be None when the payload did
        not record them; a missing bitness takes this database's default.

        Always ends with update(), even with nothing to apply: IDA's API asks for
        it after segment fields change, and ida_domain's set_permissions(), called
        just before, does not call it."""
        if not s:
            return
        ida_segment.set_segm_addressing(s, _default_bitness() if bitness is None else bitness)
        if seg_type is not None:
            s.type = seg_type
        if align is not None:
            s.align = align
        s.update()

    @staticmethod
    def _range_name(start, seg):
        """Name a range so it is easy to identify and naturally unique.
        The base is the containing function name (for code inside a function)
        or the segment name otherwise; the start address is always appended so
        that several ranges sharing the same function/segment (e.g. multiple
        selections within one function) never collide."""
        base = None
        flags = ida_bytes.get_flags(start)
        if ida_bytes.is_code(flags):
            func = ida_funcs.get_func(start)
            if func:
                base = ida_funcs.get_func_name(func.start_ea)
        if not base:
            base = ida_segment.get_segm_name(seg)
        return f"{base}_{hex(start)}"

    def _add_collected_ranges(self, ranges, origins=None, recursive=True):
        """Fold a scan's (start, end) ranges into the slicer list, merging them
        with each other *and* with the entries already listed — the same whole-list
        merge the importer does, so a discovery that abuts an existing entry
        extends it instead of adding a second row. Returns
        `(added, extended)`: new rows, and existing rows whose range grew. Does
        not save/refresh — the caller does.

        `origins` supplies each range's referring address for the Ref column;
        `recursive` marks the new entries for a re-scan when their range is edited."""
        origins = origins or {}
        existing = [(e.start, e.end) for e in self.entries]
        # Keyed by identity, and holding the entry itself so no id() can be
        # recycled while the comparison below is still pending.
        ends_before = {id(e): (e, e.end) for e in self.entries}

        def _contained(s, e, others):
            for cs, ce in others:
                if cs <= s and e <= ce:
                    return True
            return False

        # Merge the batch first: a scan turns up many adjacent slivers (a
        # function's chunks, a pointer table walked item by item) that would each
        # otherwise become their own row and their own segment on export/import.
        # Runs already covered by an existing entry are dropped here rather than
        # in the whole-list merge below -- they cannot change its outcome, and
        # skipping them avoids building a SlicerEntry (and hashing its bytes) only
        # to throw it away. A run's start is always one of the original starts, so
        # `origins` and `_range_name` still resolve.
        candidates = []
        for start, end in _merge_intervals(((s, e) for s, e in ranges if s < e), split_at=_is_seg_start):
            if _contained(start, end, existing):
                continue
            seg = ida_segment.getseg(start)
            if not seg:
                continue
            name = self._range_name(start, seg)
            candidates.append(SlicerEntry(name, start, end, seg.perm, seg.type, seg.align, recursive=recursive, ref=origins.get(start)))

        if not candidates:
            return 0, 0

        # Existing entries first, so a hand-edited entry outranks a fresh
        # discovery starting at the same address.
        self.entries = _merge_entries(self.entries + candidates)
        survivors = {id(e) for e in self.entries}
        added = sum(1 for e in candidates if id(e) in survivors)
        extended = sum(1 for e in self.entries if id(e) in ends_before and e.end != ends_before[id(e)][1])
        return added, extended

    def _scan_and_add(self, wait_msg: str, label: str, collect, recursive: bool = True) -> _ScanResult | None:
        """Run `collect(origins)` under a wait box and fold the ranges it returns
        into the list. Returns None if the scan failed. A cancelled scan still
        adds what it found, and is reported here, since the list is then known
        to be incomplete."""
        ida_kernwin.show_wait_box(wait_msg)
        origins = {}
        cancelled = False
        error = None
        try:
            ranges = collect(origins)
        except ScanCancelled as e:
            ranges, cancelled = e.ranges, True
        except Exception as e:  # noqa: BLE001 -- shown to the user below
            ranges, error = [], e
        finally:
            ida_kernwin.hide_wait_box()
        if error is not None:
            print(f"[IDASlicer] {label} failed: {error}")
            QtWidgets.QMessageBox.critical(None, "Error", f"{label} failed:\n{error}")
            return None

        added, extended = self._add_collected_ranges(ranges, origins, recursive)
        self.save_entries()
        if self.form:
            self.form.table.refresh()

        print(
            f"[IDASlicer] {label}: {len(ranges)} ranges found, {added} added / {extended} extended{' -- CANCELLED, incomplete' if cancelled else ''}."
        )
        if cancelled:
            ida_kernwin.warning(f"{label} was cancelled: the list holds only what was found before that.\n{_added_msg(added, extended)}")
        return _ScanResult(ranges, added, extended, cancelled)

    def add_function(self, ea: int) -> bool:
        """Add the function at `ea` (reconstructed if IDA defined none) and the
        data it references, without following calls."""
        result = self._scan_and_add("Scanning function...", f"Function scan of {hex(ea)}", lambda o: collect_function_ranges(ea, o), recursive=False)
        if result is None:
            return False
        if not result.ranges:
            print("Could not reconstruct a function range at current address.")
            return False
        return True

    def add_function_recursive(self, start_ea: int):
        """Add the function at start_ea and every code/data range it references
        (recursively) to the slicer list."""
        result = self._scan_and_add(
            "Scanning recursive references...", f"Recursive scan of {hex(start_ea)}", lambda o: collect_recursive_ranges(start_ea, o)
        )
        if result and not result.cancelled:
            ida_kernwin.info(_added_msg(result.added, result.extended))

    def add_callers_recursive(self, ea: int):
        """Like `add_function_recursive`, but seeded from the code at `ea` and
        every function that refers to it, transitively (`get_caller_cluster`)."""
        result = self._scan_and_add(
            "Scanning callers and their references...", f"Callers scan of {hex(ea)}", lambda o: collect_recursive_ranges_from_callers(ea, o)
        )
        if result and not result.cancelled:
            ida_kernwin.info(_added_msg(result.added, result.extended))

    def add_ranges_recursive(self, seed_ranges):
        """Like `add_function_recursive`, but seeded from reconstructed ranges
        instead of an IDA-defined function. Used when IDA has not turned the
        code into a function (see `reconstruct_func_range`)."""
        seeds = ", ".join(hex(s) for s, _ in seed_ranges) or "(none)"
        result = self._scan_and_add(
            "Scanning recursive references...", f"Recursive scan of [{seeds}]", lambda o: collect_recursive_ranges_from_ranges(seed_ranges, o)
        )
        if result and not result.cancelled:
            ida_kernwin.info(_added_msg(result.added, result.extended))

    def rescan_range_entry(self, entry):
        """Re-scan an edited recursive entry's range for references and add any
        newly discovered ranges to the slicer list."""
        start, end = entry.start, entry.end
        result = self._scan_and_add(
            "Re-scanning edited range...", f"Re-scan of {hex(start)}-{hex(end)}", lambda o: collect_recursive_ranges_from_range(start, end, o)
        )
        if result and not result.cancelled and (result.added or result.extended):
            ida_kernwin.info(_added_msg(result.added, result.extended))

    def detect_file_type(self):
        ftype_enum = ida_ida.inf_get_filetype()
        proc_name = ida_ida.inf_get_procname().lower()
        is_64 = ida_ida.inf_is_64bit()
        if proc_name == "metapc":
            proc_name = "x64" if is_64 else "x86"
        elif proc_name == "arm":
            proc_name = "arm64" if is_64 else "arm32"

        ftype_map = {ida_ida.f_ELF: "elf", ida_ida.f_PE: "pe", ida_ida.f_MACHO: "macho"}
        base_ftype = ftype_map.get(ftype_enum, "unknown")
        return f"{base_ftype}_{proc_name}"

    def perform_slice(self, entries: list[SlicerEntry], file_type_str, with_analysis: bool = False, program_name: str = "", with_auto: bool = False):
        """`program_name` becomes the slice's input file name and names the offered
        .i64; empty keeps the template's. `with_auto` adds IDA's own analysis to
        the user analysis (see export_user_data); it needs `with_analysis`."""
        entries = _export_entries(entries)
        if not entries:
            print("No entries to slice.")
            return

        script_dir = os.path.dirname(os.path.realpath(__file__))
        template_path = os.path.join(script_dir, "obj_minis", f"{file_type_str}.i64")

        if not os.path.exists(template_path):
            print(f"Template not found: {template_path}")
            QtWidgets.QMessageBox.warning(None, "Error", f"Template not found:\n{template_path}")
            return

        program_name = os.path.basename(program_name.strip())
        idb = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        default = os.path.splitext(idb)[0] + "_slice.i64"
        if program_name:
            named = os.path.join(os.path.dirname(idb), os.path.splitext(program_name)[0] + ".i64")
            default = os.path.splitext(named)[0] + "_slice.i64" if _same_path(named, idb) else named
        out_path, _ = QtWidgets.QFileDialog.getSaveFileName(None, "Save slice", default, "IDA database (*.i64)")
        if not out_path:
            return
        if _same_path(out_path, idb):
            QtWidgets.QMessageBox.warning(None, "Error", "Cannot save the slice over the open database.")
            return

        ida_kernwin.show_wait_box("Reading ranges...")
        try:
            report = self._slice(entries, template_path, out_path, with_analysis, program_name, with_analysis and with_auto)
        finally:
            ida_kernwin.hide_wait_box()
        if report is None:
            print("[IDASlicer] Slice cancelled.")
            return
        kind, title, text = report
        print(f"[IDASlicer] {title}: {text}")
        getattr(QtWidgets.QMessageBox, kind)(None, title, text)

    def _slice(
        self, entries: list[SlicerEntry], template_path: str, out_path: str, with_analysis: bool, program_name: str, with_auto: bool
    ) -> tuple[str, str, str] | None:
        """The work of `perform_slice`, under its wait box. Returns what to report
        as (QMessageBox method, title, text), or None when the user cancelled."""
        read = self._slice_payload(entries, out_path, with_analysis, program_name, with_auto)
        if read is None:
            return None
        payload, problems = read
        analysis = payload[-1]

        try:
            shutil.copy(template_path, out_path)
        except OSError as e:
            return "critical", "Error", f"Failed to copy template:\n{e}"
        print(f"Copied template to {out_path}")

        data_fd, data_path = tempfile.mkstemp(suffix=".pickle")
        script_fd, script_path = tempfile.mkstemp(suffix=".py")
        try:
            with os.fdopen(data_fd, "wb") as f:
                pickle.dump(payload, f)

            with os.fdopen(script_fd, "w") as f:
                f.write(WORKER_SCRIPT)

            print(f"Running subprocess for database operations: {out_path}")
            env = os.environ.copy()
            keys_to_remove = [
                "IDA_PYTHON_VERSION",
                "IDA_PATH",
                "IDAPYTHON_VERSION",
                "PYTHONPATH",
                "PYTHONHOME",
            ]
            for key in list(env.keys()):
                if key == "IDADIR":
                    continue
                if "IDA" in key.upper() or key in keys_to_remove:
                    env.pop(key, None)

            if _ui:
                ida_kernwin.replace_wait_box("Creating the slice database...")
            returncode, output = _run_worker([_worker_python(), script_path, data_path], env)
        except Exception as e:  # noqa: BLE001 -- shown to the user
            return "critical", "Error", f"Error during subprocess orchestration:\n{e}"
        finally:
            if os.path.exists(data_path):
                os.remove(data_path)
            if os.path.exists(script_path):
                os.remove(script_path)

        if returncode is None:
            _remove_database(out_path)
            return None
        if returncode not in (0, WORKER_EXIT_PROBLEMS):
            return "critical", "Error", f"Subprocess failed:\n{output}"
        problems += [line.removeprefix(WORKER_PROBLEM) for line in output.splitlines() if line.startswith(WORKER_PROBLEM)]
        analysis_report = ""
        if with_analysis:
            reports = [json.loads(line.removeprefix(WORKER_ANALYSIS)) for line in output.splitlines() if line.startswith(WORKER_ANALYSIS)]
            done, failed = (reports[-1]["done"], reports[-1]["problems"]) if reports else ({}, ["the worker did not report on it"])
            heading = "User and auto analysis applied:" if with_auto else "User analysis applied:"
            lines = [heading] + [f"  {kind}: {n}" for kind, n in sorted(done.items())]
            skipped = analysis[1]["not_exported"] if analysis else []
            printed = lines + failed + (["Not exported:", *skipped] if skipped else [])
            print("[IDASlicer] " + "\n".join(printed))
            for items, title in ((failed, "could not be applied"), (skipped, "were not exported")):
                if items:
                    shown = items[:_PROBLEMS_SHOWN]
                    lines += [f"{len(items)} item(s) {title} (all are listed in the Output window):", *shown]
                    if len(items) > len(shown):
                        lines.append("...")
            analysis_report = "\n\n" + "\n".join(lines)
        if problems:
            detail = "\n".join(problems)
            return "warning", "Slice incomplete", f"Saved to:\n{out_path}\n\nThese ranges are missing or incomplete:\n{detail}{analysis_report}"
        return "information", "Success", f"File saved to:\n{out_path}{analysis_report}"

    def _slice_payload(
        self, entries: list[SlicerEntry], out_path: str, with_analysis: bool, program_name: str, with_auto: bool
    ) -> tuple[tuple, list[str]] | None:
        """What the worker needs, and the ranges that could not be read; None when the user cancelled."""
        entries_data = []
        problems = []
        try:
            with _progress(lambda: f"Reading ranges...\n{len(entries_data)} of {len(entries)}"):
                for entry in entries:
                    _check_cancel()
                    content, inited = _read_range(entry.start, entry.size())
                    if content is None:
                        problems.append(f"{entry.name}: could not read the bytes of {hex(entry.start)}-{hex(entry.end)}")
                    entries_data.append(
                        {
                            "name": entry.name,
                            "start": entry.start,
                            "end": entry.end,
                            "perm": entry.perm,
                            "seg_type": entry.seg_type,
                            "align": entry.align,
                            "bitness": _seg_bitness(entry.start),
                            "seg_class": get_seg_class(entry.seg_type),
                            "names": self._collect_names(entry.start, entry.end),
                            "content": content,
                            "inited": inited,
                        }
                    )
        except ScanCancelled:
            return None

        analysis = None
        if with_analysis:
            progress = _export_progress("Exporting the analysis..." if with_auto else "Exporting the user analysis...")
            try:
                data = export_user_data(ranges=_merge_intervals((e.start, e.end) for e in entries), auto=with_auto, progress=progress)
            except ScanCancelled:
                return None
            # The slice's bytes already hold the patched values, where import
            # would look for the original ones.
            data["patches"] = []
            analysis = (os.path.dirname(os.path.realpath(__file__)), data)
        source = [name or "" for name in source_binary()]
        return (out_path, ida_ida.inf_get_cc_id(), ida_nalt.get_imagebase(), source, program_name, entries_data, analysis), problems

    @staticmethod
    def _collect_names(start, end):
        """Collect user-defined names at every address in [start, end), as a
        list of [offset_from_start, name]. Walks item by item (so named
        undefined bytes are caught too) and skips auto-generated dummy names
        (sub_, loc_, byte_, ...), which IDA regenerates and would only bloat the
        payload."""
        names = []
        ea = start
        while ea < end:
            if ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
                nm = ida_name.get_name(ea)
                if nm:
                    names.append([ea - start, nm])
            nxt = ida_bytes.get_item_end(ea)
            ea = nxt if nxt > ea else ea + 1
        return names

    @staticmethod
    def _build_payload(entry):
        """Build the pickled payload dict for one entry, or None if its bytes
        can't be read."""
        content, inited = _read_range(entry.start, entry.size())
        if content is None:
            print(f"Failed to read bytes at {hex(entry.start)}")
            return None
        return {
            "version": SEG_FILE_VERSION,
            "name": entry.name,
            "start": entry.start,
            "end": entry.end,
            "perm": entry.perm,
            "seg_type": entry.seg_type,
            "align": entry.align,
            "bitness": _seg_bitness(entry.start),
            "seg_class": get_seg_class(entry.seg_type),
            "sig": hashlib.md5(content).hexdigest(),
            "names": IDASlicerPlugin._collect_names(entry.start, entry.end),
            "content": content,
            "inited": inited,
        }

    def save_segments_to_files(self, entries: list[SlicerEntry], merge=False):
        entries = _export_entries(entries)
        if not entries:
            print("No entries to save.")
            return

        input_path = ida_nalt.get_input_file_path()
        if not input_path:
            print("Could not determine input file path.")
            return

        out_dir = os.path.dirname(input_path)

        payloads = [p for p in (self._build_payload(e) for e in entries) if p]
        if not payloads:
            QtWidgets.QMessageBox.warning(None, "Error", "No ranges with readable bytes to save.")
            return

        if merge:
            # Merging only bundles many ranges into one file for convenient
            # transport/import; every per-range rule (overlap handling, naming,
            # seg attrs, md5) is unchanged - the importer just unpacks the list
            # and processes each payload exactly as a standalone file.
            base = os.path.splitext(os.path.basename(input_path))[0]
            file_path = os.path.join(out_dir, f"{base}_merged.seg")
            merged = {
                "version": SEG_FILE_VERSION,
                "merged": True,
                "entries": payloads,
            }
            try:
                with open(file_path, "wb") as f:
                    pickle.dump(merged, f)
            except OSError as e:
                print(f"Failed to write merged file {file_path}: {e}")
                QtWidgets.QMessageBox.critical(None, "Error", f"Failed to write merged file:\n{e}")
                return
            QtWidgets.QMessageBox.information(None, "Success", f"Saved {len(payloads)} ranges into:\n{file_path}")
            return

        # The filename is purely cosmetic (metadata lives in the payload): name +
        # address range for readability/uniqueness, sanitized and length-capped.
        count = 0
        for payload in payloads:
            name = "".join([c for c in payload["name"] if c not in '<>:"/\\|?*'])
            suffix = f"_{hex(payload['start'])}_{hex(payload['end'])}.seg"
            name = _truncate_filename_name(name, suffix)
            file_path = os.path.join(out_dir, name + suffix)
            try:
                with open(file_path, "wb") as f:
                    pickle.dump(payload, f)
                count += 1
            except OSError as e:
                print(f"Failed to write file {file_path}: {e}")

        QtWidgets.QMessageBox.information(None, "Success", f"Successfully saved {count} segment files to:\n{out_dir}")

    def import_segments_from_files(self):
        if not ida_domain:
            QtWidgets.QMessageBox.critical(
                None,
                "Error",
                "IDA Domain API not found. This feature requires IDA Pro 9.1 or later.",
            )
            return

        files, _ = QtWidgets.QFileDialog.getOpenFileNames(
            None,
            "Select .seg files to import",
            self.last_import_path,
            "Segment files (*.seg)",
        )
        if not files:
            return

        self.last_import_path = os.path.dirname(files[0])
        self.save_settings()

        results = []
        imported_entries = []
        existing_ranges = {(e.start, e.end) for e in self.entries}
        overwrite_all = False
        # Every payload has to end up in exactly one of these buckets, so the
        # summary can account for an import that changed nothing. "It did
        # nothing" and "it was never read" look identical without them.
        stats = {"files": len(files), "unreadable": 0, "seen": 0, "invalid": 0, "sig_skipped": 0, "declined": 0, "duplicate": 0, "listed": 0}
        with ida_domain.Database.open(save_on_close=False) as db:
            # segment_t.name is a uval_t index into IDA's name storage, not a
            # string -- the name has to come from the collection accessor.
            existing_names = [db.segments.get_name(s) for s in db.segments]

            def get_unique_name(base_name, current_names):
                if base_name not in current_names:
                    return base_name
                counter = 0
                while f"{base_name}{counter}" in current_names:
                    counter += 1
                return f"{base_name}{counter}"

            # "content" is deliberately not required: a payload that only declares
            # a range carries no bytes, and omitting the key says exactly what an
            # empty one does. The remaining four have no sensible default --
            # without them there is no segment to create.
            required_keys = {"start", "end", "perm", "seg_class"}

            def process_payload(payload, src):
                """Import one range payload. Merging changes nothing here: a
                merged file just yields several payloads, each handled exactly
                like a standalone single-range file."""
                nonlocal overwrite_all
                stats["seen"] += 1
                if not isinstance(payload, dict) or not required_keys.issubset(payload):
                    stats["invalid"] += 1
                    have = sorted(payload) if isinstance(payload, dict) else type(payload).__name__
                    results.append(f"Skipped an invalid payload in {src} (needs {sorted(required_keys)}, has {have})")
                    return

                name = payload.get("name", "")
                start = payload["start"]
                end = payload["end"]
                perm = payload["perm"]
                seg_type = payload.get("seg_type")
                align = payload.get("align")
                bitness = payload.get("bitness")
                seg_class = payload["seg_class"]
                content = payload.get("content") or b""
                expected_sig = payload.get("sig")

                # Strip the original "_{start}" suffix so each created segment can
                # be (re)named "{base}_{its own start}". A single imported range
                # may be split into several segments around existing ones, and
                # naming each by its actual start keeps them unique/identifiable.
                addr_suffix = f"_{hex(start)}"
                base_name = name.removesuffix(addr_suffix)

                # A payload may carry no bytes at all: an externally produced .seg
                # that only *declares* a range. That is not a reason to skip it --
                # the segment still gets created and the range still reaches the
                # slicer list. There is simply nothing to write and nothing to
                # verify, so the byte-level steps below are all guarded on this.
                has_content = bool(content)

                # Only these runs had a value in the source; the rest of `content`
                # is filler and is never written. Absent means every byte had one.
                inited = payload.get("inited")
                try:
                    runs = [(0, len(content))] if inited is None else [(int(o), int(n)) for o, n in inited]
                except (TypeError, ValueError):
                    stats["invalid"] += 1
                    results.append(f"Skipped an invalid payload in {src} (bad 'inited' list)")
                    return
                if not has_content:
                    runs = []
                has_values = bool(runs)

                def value_parts(lo, hi):
                    parts = []
                    for off, n in runs:
                        a, b = max(lo, start + off), min(hi, start + off + n, start + len(content))
                        if a < b:
                            parts.append((a, b))
                    return parts

                def write_values(lo, hi) -> bool:
                    parts = value_parts(lo, hi)
                    for a, b in parts:
                        db.bytes.set_bytes_at(a, content[a - start : b - start])
                    return bool(parts)

                # MD5 Validation
                if has_content and expected_sig:
                    actual_sig = hashlib.md5(content).hexdigest()
                    if actual_sig != expected_sig:
                        msg = f"MD5 mismatch for {base_name or src}!\n\nExpected: {expected_sig}\nActual: {actual_sig}\n\nDo you want to skip this range?"
                        res = QtWidgets.QMessageBox.question(
                            None,
                            "Validation Error",
                            msg,
                            QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
                            QtWidgets.QMessageBox.StandardButton.Yes,
                        )
                        if res == QtWidgets.QMessageBox.StandardButton.Yes:
                            stats["sig_skipped"] += 1
                            results.append(f"Skipped '{base_name or src}' at {hex(start)}-{hex(end)}: MD5 mismatch")
                            return

                if has_content and len(content) != (end - start):
                    print(f"Content size mismatch for {base_name or src}")

                # Find all overlapping segments
                overlaps = []
                for s in db.segments:
                    o_start = max(s.start_ea, start)
                    o_end = min(s.end_ea, end)
                    if o_start < o_end:
                        overlaps.append(s)

                overlaps.sort(key=lambda s: s.start_ea)

                # Regions this payload took ownership of below -- bytes written
                # into an existing segment, or a segment created for a gap. A
                # declined overwrite leaves the existing data in place, and step 3
                # must not stamp the imported names onto data it did not import.
                written = []

                # 1. Overwrite overlapping parts
                for s in overlaps:
                    o_start = max(s.start_ea, start)
                    o_end = min(s.end_ea, end)

                    if not value_parts(o_start, o_end):
                        # Nothing to write here -- a byte-less payload, or only
                        # bytes without a value -- so there is no conflict to
                        # ask about and no reason to rename another segment's
                        # contents.
                        continue

                    if not overwrite_all:
                        msg_box = QtWidgets.QMessageBox()
                        msg_box.setWindowTitle("Overwrite Conflict")
                        msg_box.setText(
                            f"The range '{base_name}' overlaps with existing segment '{db.segments.get_name(s)}' at {hex(o_start)}-{hex(o_end)}.\n\nDo you want to overwrite the data?"
                        )
                        msg_box.setStandardButtons(QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No)
                        msg_box.setDefaultButton(QtWidgets.QMessageBox.StandardButton.No)

                        cb = QtWidgets.QCheckBox("Apply to all remaining conflicts")
                        msg_box.setCheckBox(cb)

                        res = msg_box.exec()
                        if cb.isChecked():
                            overwrite_all = True

                        if res == QtWidgets.QMessageBox.StandardButton.No:
                            continue

                    write_values(o_start, o_end)
                    written.append((o_start, o_end))
                    results.append(f"Overwrote part of '{db.segments.get_name(s)}' at {hex(o_start)}-{hex(o_end)}")

                # 2. Create segments for gaps
                current_pos = start
                for s in overlaps:
                    if current_pos < s.start_ea:
                        unique_name = get_unique_name(f"{base_name}_{hex(current_pos)}", existing_names)
                        new_seg = db.segments.add(0, current_pos, s.start_ea, unique_name, seg_class)
                        if new_seg:
                            db.segments.set_permissions(new_seg, perm)
                            self._apply_seg_attrs(new_seg, seg_type, align, bitness)
                            wrote = write_values(current_pos, s.start_ea)
                            written.append((current_pos, s.start_ea))
                            results.append(f"Created segment '{unique_name}' at {hex(current_pos)}-{hex(s.start_ea)}{'' if wrote else ' (no bytes)'}")
                            existing_names.append(unique_name)
                    current_pos = max(current_pos, s.end_ea)

                if current_pos < end:
                    unique_name = get_unique_name(f"{base_name}_{hex(current_pos)}", existing_names)
                    new_seg = db.segments.add(0, current_pos, end, unique_name, seg_class)
                    if new_seg:
                        db.segments.set_permissions(new_seg, perm)
                        self._apply_seg_attrs(new_seg, seg_type, align, bitness)
                        wrote = write_values(current_pos, end)
                        written.append((current_pos, end))
                        results.append(f"Created segment '{unique_name}' at {hex(current_pos)}-{hex(end)}{'' if wrote else ' (no bytes)'}")
                        existing_names.append(unique_name)

                # 3. Restore names collected from the source database, but only
                # inside the regions claimed above -- never over a segment whose
                # data this payload left untouched.
                for off, nm in payload.get("names", []):
                    ea = start + off
                    if any(ws <= ea < we for ws, we in written):
                        ida_name.set_name(ea, nm, ida_name.SN_NOWARN | ida_name.SN_NOCHECK)

                # 4. Surface the imported range in the slicer list so the user
                # can see what was brought in. Skipped when a payload that *had*
                # values to write wrote none of them: a fully declined overwrite
                # imported nothing, so there is no new range to list. A payload
                # without values is listed regardless -- declaring the range is
                # the whole point of it. The signature is re-read from the
                # database, so it reflects what actually landed rather than what
                # was offered.
                if not (written or not has_values):
                    stats["declined"] += 1
                    results.append(f"Imported nothing from '{base_name or src}' at {hex(start)}-{hex(end)}: every overwrite was declined")
                elif (start, end) in existing_ranges:
                    stats["duplicate"] += 1
                else:
                    existing_ranges.add((start, end))
                    stats["listed"] += 1
                    # The payload's perm/type/align describe the *source*
                    # database and are not necessarily right for this one, so
                    # the local segment is the authority. getseg() answers both
                    # cases correctly: a range that already lives in a local
                    # segment yields that segment's real attributes, while a gap
                    # yields the segment created above -- which carries the
                    # payload's values only because nothing local described it.
                    # The payload is the fallback for the one case getseg cannot
                    # answer: no segment was created (add() failed).
                    loc = ida_segment.getseg(start)
                    # The address goes back on. Stripping it above serves the
                    # segments, which may be several and each need their own
                    # start; an entry is the whole range and has exactly one, so
                    # dropping it here would leave every payload named after a
                    # bare base -- three ranges all listed as "unk". Re-appending
                    # also makes the round-trip exact: a name this plugin
                    # exported ends with its own start, so strip+append returns
                    # it unchanged, and it matches `_range_name`'s convention.
                    imported_entries.append(
                        SlicerEntry(
                            f"{base_name}_{hex(start)}" if base_name else f"imported_{hex(start)}",
                            start,
                            end,
                            loc.perm if loc else perm,
                            loc.type if loc else (seg_type if seg_type is not None else 0),
                            loc.align if loc else (align if align is not None else 0),
                        )
                    )

            for file_path in files:
                filename = os.path.basename(file_path)

                try:
                    with open(file_path, "rb") as f:
                        data = _SegUnpickler(f).load()
                except Exception as e:  # noqa: BLE001 -- a damaged or crafted file can fail in any way
                    stats["unreadable"] += 1
                    results.append(f"Failed to read {filename}: {e}")
                    continue

                # A merged file is a wrapper dict carrying a list of payloads; a
                # single-range file is the payload dict itself.
                if isinstance(data, dict) and isinstance(data.get("entries"), list):
                    for payload in data["entries"]:
                        process_payload(payload, filename)
                else:
                    process_payload(data, filename)

        added = extended = absorbed = 0
        if imported_entries:
            # Merge the whole list at once -- existing entries together with every
            # payload of every selected file, not per file and not imports alone.
            # A range split on export, or one that abuts a range already listed,
            # ends up as a single entry instead of a row per fragment. Existing
            # entries come first so that when an import lands on an address
            # already listed, the entry the user may have edited is the one that
            # survives the run. Side effect: the list comes back sorted by start.
            ends_before = {id(e): (e, e.end) for e in self.entries}
            self.entries = _merge_entries(self.entries + imported_entries)
            survivors = {id(e) for e in self.entries}
            added = sum(1 for e in imported_entries if id(e) in survivors)
            extended = sum(1 for e in self.entries if id(e) in ends_before and e.end != ends_before[id(e)][1])
            # An imported entry that is not a row of its own was folded into one:
            # either it stretched an existing entry or it was already covered.
            absorbed = sum(1 for e in imported_entries if id(e) not in survivors)
            self.save_entries()
            if self.form:
                self.form.table.refresh()

        # Always report the tally, even when nothing changed. "No changes made."
        # on its own cannot distinguish an import that was fully redundant from
        # one whose files were never parsed, which is exactly when the user needs
        # to know which happened.
        results.append("")
        results.append(f"Read {stats['seen']} payload(s) from {stats['files']} file(s), {stats['unreadable']} unreadable.")
        results.append(
            f"Payloads: {stats['listed']} taken, {stats['invalid']} invalid, "
            f"{stats['sig_skipped']} skipped on MD5, {stats['declined']} declined, {stats['duplicate']} already listed."
        )
        results.append(f"Slicer list: {added} entr{'y' if added == 1 else 'ies'} added, {extended} extended, {absorbed} merged into existing.")

        summary = "\n".join(results)
        # Mirror it to the Output window: the dialog is modal and its contents are
        # gone once dismissed, which makes an import impossible to review after
        # the fact.
        print(f"[IDASlicer] Import summary:\n{summary}")
        QtWidgets.QMessageBox.information(None, "Import Summary", summary)


class SlicerUIHooks(ida_kernwin.UI_Hooks):
    def __init__(self, plugin):
        super().__init__()
        self.plugin = plugin

    def finish_populating_widget_popup(self, widget, popup):  # ty:ignore[invalid-method-override]
        if ida_kernwin.get_widget_type(widget) == ida_kernwin.BWN_DISASM:
            ida_kernwin.attach_action_to_popup(widget, popup, "idaslicer:add_func", "Add to Slicer/")
            ida_kernwin.attach_action_to_popup(widget, popup, "idaslicer:add_func_recursive", "Add to Slicer/")
            ida_kernwin.attach_action_to_popup(widget, popup, "idaslicer:add_callers_recursive", "Add to Slicer/")
            ida_kernwin.attach_action_to_popup(widget, popup, "idaslicer:add_sel", "Add to Slicer/")
            ida_kernwin.attach_action_to_popup(widget, popup, "idaslicer:add_seg", "Add to Slicer/")

    def create_desktop_widget(self, title, cfg):
        # IDA saves the open panel in the database's desktop and asks for it
        # back by title when the database is reopened.
        if title == FORM_TITLE:
            return self.plugin.create_form_widget()
        return None


# The plugin instance IDA loaded, for add_ranges(); IDA keeps no reference other plugins can reach.
_PLUGIN: IDASlicerPlugin | None = None


def add_ranges(ranges: Iterable[tuple[int, int]], label: str) -> tuple[int, int] | None:
    """For other plugins: fold `(start, end)` ranges into the slicer list the way a scan does
    (ranges outside every segment are skipped), then save and refresh it. Returns
    `(added, extended)`, or None when IDASlicer is not loaded."""
    plugin = _PLUGIN
    if plugin is None:
        return None
    ranges = list(ranges)
    added, extended = plugin._add_collected_ranges(ranges, recursive=False)
    plugin.save_entries()
    if plugin.form:
        plugin.form.table.refresh()
    print(f"[IDASlicer] {label}: {len(ranges)} ranges given, {added} added / {extended} extended.")
    return added, extended


def slice_database(
    out_path: str,
    funcs: Iterable[int | str] = (),
    ranges: Iterable[tuple[int, int]] = (),
    depth: int | None = 0,
    database: str = "",
    wait: bool = True,
    overwrite: bool = False,
    file_type: str = "",
) -> dict:
    """Write a new database `out_path` (.i64) that holds only some functions of another, and the data they refer to.

    funcs      the functions: an address in each, or its name. Code IDA made no function of is taken as far as it can be followed.
    depth      how many calls down to take what they call: 0 none, None no limit.
    ranges     (start, end) pairs of anything else wanted. What the code finds only at run time (a table reached through a register)
               is not seen from the code, so give it here.
    database   the .i64 to slice, for Python outside IDA; no one may have it open. Empty: the database open now.
    wait       False where a script may run only for seconds: the slice is not made yet, and the result's `run` is the command (a list)
               that makes it, to be run outside IDA. It exits with 0 when all went in, 2 when some ranges did not (each on an
               IDASLICER-PROBLEM line), 1 when there is no slice.
    overwrite  replace `out_path` where it is there already.
    file_type  a template in obj_minis, say "elf_arm64", for a binary whose own type has none.

    Returns a dict: `path`; `functions` and `ranges`, how many of each went in; `ok`, whether all of them did (None with wait=False);
    `report`, what happened in words.

    Raises ValueError where an address or a name is not in the database, there is no template, `out_path` is the database itself, or
    `database` cannot be opened; FileExistsError where `out_path` is there and `overwrite` is not set."""
    if database:
        with _opened(database):
            return slice_database(out_path, funcs, ranges, depth, wait=wait, overwrite=overwrite, file_type=file_type)
    if not ida_loader.get_path(ida_loader.PATH_TYPE_IDB):
        raise ValueError("no database is open: give `database`")
    out_path = os.path.abspath(out_path)
    if _same_path(out_path, ida_loader.get_path(ida_loader.PATH_TYPE_IDB)):
        raise ValueError("cannot save the slice over the open database")
    if os.path.exists(out_path) and not overwrite:
        raise FileExistsError(f"{out_path} is there already: give another name, or overwrite=True")
    plugin = object.__new__(IDASlicerPlugin)
    plugin.entries = []
    here = os.path.dirname(os.path.realpath(__file__))
    file_type = file_type or plugin.detect_file_type()
    template = os.path.join(here, "obj_minis", f"{file_type}.i64")
    if not os.path.exists(template):
        known = ", ".join(sorted(os.path.splitext(n)[0] for n in os.listdir(os.path.join(here, "obj_minis"))))
        raise ValueError(f"no template for {file_type}: give file_type, one of {known}")
    seeds, wanted = [_address(f) for f in funcs], list(ranges)
    for ea in [*seeds, *(a for pair in wanted for a in (pair[0], pair[1] - 1))]:
        if ida_segment.getseg(ea) is None:
            raise ValueError(f"{ea:#x} is in no segment of the open database")

    with _without_ui():
        starts = {f for ea in seeds for f in get_recursive_functions(ea, {}, depth=depth)}
        found = [r for f in sorted(starts) for r in collect_function_ranges(f)]
        plugin._add_collected_ranges(found + _split_at_segments(wanted), recursive=False)
        entries = _export_entries(plugin.entries)
        if not entries:
            raise ValueError("nothing to slice: give funcs or ranges")
        out = {"path": out_path, "functions": len(starts), "ranges": len(entries)}
        if wait:
            made = plugin._slice(entries, template, out_path, True, "", True)
            assert made is not None
            kind, title, text = made
            return out | {"ok": kind == "information", "report": f"{title}: {text}"}

        read = plugin._slice_payload(entries, out_path, True, "", True)
        assert read is not None
        payload, problems = read
        shutil.copy(template, out_path)
        script, data = out_path + ".job.py", out_path + ".job.pickle"
        with open(data, "wb") as f:
            pickle.dump(payload, f)
        with open(script, "w", encoding="utf-8") as f:
            f.write(WORKER_SCRIPT)
        run = [_worker_python(), script, data, "--delete"]
        return out | {"ok": None, "run": run, "report": "\n".join(["not made yet: run the command in `run` outside IDA", *problems])}


def _address(func: int | str) -> int:
    if isinstance(func, int):
        return func
    ea = ida_name.get_name_ea(idaapi.BADADDR, func)
    if ea == idaapi.BADADDR:
        raise ValueError(f"nothing is named {func}")
    return ea


@contextlib.contextmanager
def _opened(path: str):
    """The database at `path`, open in this process while the block runs; nothing is saved in it."""
    if ida_kernwin.is_idaq() or ida_loader.get_path(ida_loader.PATH_TYPE_IDB):
        raise ValueError("a database is open already: leave `database` out to slice that one")
    if not path.lower().endswith((".i64", ".idb")) or not os.path.isfile(path):
        raise ValueError(f"{path} is no IDA database")
    import idapro

    if idapro.open_database(os.path.abspath(path), False) != 0:
        raise ValueError(f"cannot open {path}: it may be open in IDA")
    try:
        yield
    finally:
        idapro.close_database(False)


def _split_at_segments(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """`ranges` cut where a segment ends, without what lies in none."""
    out = []
    for start, end in ranges:
        while start < end:
            seg = ida_segment.getseg(start) or ida_segment.get_next_seg(start)
            if seg is None or seg.start_ea >= end:
                break
            out.append((max(start, seg.start_ea), min(end, seg.end_ea)))
            start = seg.end_ea
    return out


def PLUGIN_ENTRY():
    return IDASlicerPlugin()  # ty:ignore[missing-argument]


def _main() -> int:
    import argparse

    ap = argparse.ArgumentParser(prog="python -m idaslicer", description="Slice a database no one has open. More in help(idaslicer).")
    ap.add_argument("database")
    ap.add_argument("out", help="the new database (.i64)")
    ap.add_argument("--func", action="append", default=[], help="a function's name or an address in it (0x...); may be given again")
    ap.add_argument("--range", action="append", default=[], help="start:end of anything else wanted; may be given again")
    ap.add_argument("--depth", default="0", help='how many calls down to follow, or "all" (default 0)')
    ap.add_argument("--file-type", default="", help="a template in obj_minis, where the binary's type has none")
    ap.add_argument("--overwrite", action="store_true")
    args = ap.parse_args()
    try:
        funcs = [int(f, 0) if f[:1].isdigit() else f for f in args.func]
        ranges = [(int(a, 0), int(b, 0)) for a, b in (text.split(":") for text in args.range)]
        depth = None if args.depth == "all" else int(args.depth)
        got = slice_database(args.out, funcs, ranges, depth, args.database, overwrite=args.overwrite, file_type=args.file_type)
    except (ValueError, FileExistsError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"{got['functions']} function(s), {got['ranges']} range(s)\n{got['report']}")
    return 0 if got["ok"] else 2


if __name__ == "__main__":
    sys.exit(_main())
