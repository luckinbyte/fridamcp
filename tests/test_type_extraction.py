"""Tests for DbgHelp type-layout extraction (the part the pure-Python
type_layout tests can't reach).

Two tiers:

* **Constants self-check** (always runs, no MSVC): asserts the IMAGEHLP_SYMBOL
  TYPE_INFO enum constants match the canonical Microsoft DbgHelp values. A
  mis-count here (the original bug: CHILDRENCOUNT=16 was VIRTUALTABLESHAPE)
  silently made every UDT report zero children — this test locks the values.

* **Fixture extraction** (needs MSVC + Windows): builds a tiny struct exe with
  /Zi, loads its PDB via the real SymbolCache.load_type_layout path, and asserts
  the extracted fields/kinds/offsets match the source. This exercises the full
  SymGetTypeFromName + SymGetTypeInfo + child/base-class enumeration — the exact
  code path read uses. It is the test that would have caught the
  constant bug.

Run: python tests/test_type_extraction.py
"""

import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
FX = os.path.join(HERE, "fixtures")
CPP = os.path.join(FX, "struct_fixture.cpp")
EXE = os.path.join(FX, "struct_fixture.exe")
PDB = os.path.join(FX, "struct_fixture.pdb")
BUILD_BAT = os.path.join(FX, "build_struct_fixture.bat")


# --------------------------------------------------------------------------
# Constants self-check (always runs — no MSVC, no Windows-PDB needed)
# --------------------------------------------------------------------------
# Canonical values from Microsoft's IMAGEHLP_SYMBOL_TYPE_INFO enum (DbgHelp).
# If these ever change, SymGetTypeInfo queries the wrong property and fields
# silently disappear — so pin them.
def test_ti_constants_canonical():
    from fridamcp import symbol_cache as sc
    assert sc._TI_GET_SYMTAG == 0
    assert sc._TI_GET_SYMNAME == 1
    assert sc._TI_GET_LENGTH == 2
    assert sc._TI_GET_TYPE == 3
    assert sc._TI_GET_BASETYPE == 5
    assert sc._TI_FINDCHILDREN == 7
    assert sc._TI_GET_OFFSET == 10
    assert sc._TI_GET_COUNT == 12
    assert sc._TI_GET_CHILDRENCOUNT == 13
    assert sc._TI_GET_BITPOSITION == 14


# --------------------------------------------------------------------------
# Fixture extraction (needs MSVC + Windows)
# --------------------------------------------------------------------------
def _skip():
    if sys.platform != "win32":
        return "Windows only"
    if not os.path.isfile(CPP):
        return f"source missing: {CPP}"
    return None


def _build():
    """Build struct_fixture.exe via MSVC. Returns True on success, False if the
    compiler isn't available (caller skips)."""
    if os.path.isfile(EXE) and os.path.isfile(PDB):
        return True
    try:
        r = subprocess.run(["cmd", "/c", BUILD_BAT], cwd=FX,
                           capture_output=True, text=True, timeout=180)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    if r.returncode != 0:
        return False  # no MSVC / build failed -> skip
    return os.path.isfile(EXE) and os.path.isfile(PDB)


def _read_pid(proc, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        line = proc.stdout.readline()
        m = re.search(r"PID=(\d+)", line.strip() if isinstance(line, str)
                      else line.decode("utf-8", "replace"))
        if m:
            return int(m.group(1))
    raise RuntimeError("fixture didn't print a PID")


def test_extract_fixture_layout():
    """extract_layout returns the right fields/kinds for Fixture (the test that
    catches a wrong TI_ constant or a ctypes bug in SymGetTypeInfo)."""
    reason = _skip()
    if reason:
        return f"skipped: {reason}"
    if not _build():
        return "skipped: MSVC not available (couldn't build struct_fixture)"

    proc = subprocess.Popen([EXE], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        pid = _read_pid(proc)
        from fridamcp.symbol_cache import SymbolCache
        cache = SymbolCache()
        cache.build(pid, symbol_path=FX)
        try:
            layout = cache.load_type_layout("Fixture")
        finally:
            cache.close()
        assert layout is not None, "Fixture not found in the PDB"
        names = set(layout.fields)
        assert {"a", "b", "c", "name", "sub"} <= names, names

        a = layout.fields["a"]
        assert a.kind == "int" and a.offset == 0, a
        assert a.size == 4, a
        assert layout.fields["b"].kind == "float", layout.fields["b"]
        c = layout.fields["c"]
        assert c.kind == "pointer", c
        assert c.size in (4, 8), c            # arch-dependent pointer width
        nm = layout.fields["name"]
        assert nm.kind == "array", nm
        assert nm.element_count == 4 and nm.element_kind == "char", nm
        sub = layout.fields["sub"]
        assert sub.kind == "struct" and sub.type_name == "Inner", sub
        return f"ok: Fixture -> {sorted(names)}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_extract_fixture_inheritance():
    """Inherited members appear: Derived exposes both base_field and
    derived_field (exercises the SymTagBaseClass recursion)."""
    reason = _skip()
    if reason:
        return f"skipped: {reason}"
    if not _build():
        return "skipped: MSVC not available (couldn't build struct_fixture)"

    proc = subprocess.Popen([EXE], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        pid = _read_pid(proc)
        from fridamcp.symbol_cache import SymbolCache
        cache = SymbolCache()
        cache.build(pid, symbol_path=FX)
        try:
            der = cache.load_type_layout("Derived")
        finally:
            cache.close()
        assert der is not None, "Derived not found in the PDB"
        names = set(der.fields)
        assert "derived_field" in names, names
        assert "base_field" in names, f"base_field missing from Derived: {names}"
        return f"ok: Derived -> {sorted(names)}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


# --------------------------------------------------------------------------
# runner
# --------------------------------------------------------------------------
def _run():
    import inspect
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and inspect.isfunction(f)]
    passed = failed = skipped = 0
    for name, fn in tests:
        try:
            rv = fn()
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL {name}: {exc!r}")
            failed += 1
            continue
        if isinstance(rv, str) and rv.startswith("skipped"):
            print(f"SKIP {name}: {rv}")
            skipped += 1
        else:
            print(f"ok   {name}" + (f"  ({rv})" if rv else ""))
            passed += 1
    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_run())
