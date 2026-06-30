"""Tests for the Frida hybrid backend and the Frida-first tool paths.

Split into two tiers:

* **Pure-Python helper tests** (no frida, no live process) — cover the byte
  parsing/response-building that the Frida ``read_memory`` path uses. These
  always run.

* **Live FridaBackend tests** — attach frida to THIS process and exercise
  read_bytes/read_u64/read_pointer/call_function end-to-end. Skipped when frida
  is not installed or self-attach is unavailable.

Run standalone (``python tests/test_frida_memory.py``) or via pytest.
"""

import ctypes
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _have_frida():
    try:
        import frida  # noqa: F401
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------
# Pure-Python helper tests (no frida needed)
# --------------------------------------------------------------------------

def test_unit_tokens_byte():
    from fridamcp.memory_reader import _unit_tokens
    assert _unit_tokens(b"\x01\x02\x03", 1) == ["01", "02", "03"]


def test_unit_tokens_dword_little_endian():
    from fridamcp.memory_reader import _unit_tokens
    # bytes ef be ad de -> little-endian dword 0xDEADBEEF
    assert _unit_tokens(b"\xef\xbe\xad\xde", 4) == ["deadbeef"]
    assert _unit_tokens(b"\xef\xbe\xad\xde\x00\x00\x00\x00", 4) == \
        ["deadbeef", "00000000"]


def test_unit_tokens_padding():
    from fridamcp.memory_reader import _unit_tokens
    # a short final chunk is zero-padded to the unit width
    assert _unit_tokens(b"\x01\x02", 4) == ["00000201"]


def test_bytes_to_ascii():
    from fridamcp.memory_reader import _bytes_to_ascii
    # printable chars pass through; 0x00 and 0x7f (not < 0x7f) become '.'
    assert _bytes_to_ascii(b"AB\x00\x7f!") == "AB..!"
    assert _bytes_to_ascii(b"") == ""


def test_quick_parse():
    from fridamcp.memory_reader import _quick_parse
    q = _quick_parse(b"\x01\x00\x00\x00\x00\x00\x00\x00")
    assert q["int32"] == 1 and q["uint32"] == 1
    assert q["int64"] == 1 and q["pointer"] == "0x1"


def test_parse_typed_pointer():
    from fridamcp.memory_reader import _parse_typed
    assert _parse_typed(b"\xef\xbe\xad\xde\x00\x00\x00\x00", "pointer") == \
        {"pointer": "0xdeadbeef"}


def test_build_from_bytes_hex_pointer():
    from fridamcp.memory_reader import _build_from_bytes
    r = _build_from_bytes("0x1000", 8, "hex",
                          b"\xef\xbe\xad\xde\x00\x00\x00\x00", "pointer")
    assert r["source"] == "frida"
    assert r["data"] == "ef be ad de 00 00 00 00"
    assert r["parsed"]["pointer"] == "0xdeadbeef"


def test_build_from_bytes_dword_no_parse():
    from fridamcp.memory_reader import _build_from_bytes
    r = _build_from_bytes("0x1000", 8, "dword",
                          b"\xef\xbe\xad\xde\x00\x00\x00\x00", None)
    assert r["data"] == "deadbeef 00000000"
    assert "parsed" not in r  # dword format gets no quick-parse


# --------------------------------------------------------------------------
# Live FridaBackend tests (need frida + same-process attach)
# --------------------------------------------------------------------------

def test_backend_self_attach_and_read():
    if not _have_frida():
        return "skipped: frida not installed"
    from fridamcp.memory_native import FridaBackend
    b = FridaBackend(os.getpid())
    try:
        assert b.ensure(), "ensure() failed"
        assert b.available
        # invalid address must return None, never raise
        assert b.read_bytes(0, 8) is None
        assert b.read_pointer(0) is None
        assert b.read_u32(0) is None
        # valid reads
        buf = ctypes.c_uint64(0x1122334455667788)
        a = ctypes.addressof(buf)
        assert b.read_u64(a) == 0x1122334455667788
        assert b.read_u32(a) == 0x55667788
        assert b.read_pointer(a) == 0x1122334455667788
        assert b.read_bytes(a, 8) == struct.pack("<Q", 0x1122334455667788)
    finally:
        b.detach()


def test_backend_call_getcurrentpid():
    if not _have_frida() or sys.platform != "win32":
        return "skipped: frida/windows only"
    from fridamcp.memory_native import FridaBackend
    k32 = ctypes.WinDLL("kernel32")
    addr = ctypes.cast(k32.GetCurrentProcessId, ctypes.c_void_p).value
    b = FridaBackend(os.getpid())
    try:
        assert b.ensure()
        got = b.call_function(addr, "uint32", [], [])
        assert got == os.getpid(), (got, os.getpid())
    finally:
        b.detach()


def test_backend_bogus_pid_disabled():
    if not _have_frida():
        return "skipped: frida not installed"
    from fridamcp.memory_native import FridaBackend
    b = FridaBackend(99999999)  # nonexistent
    assert b.ensure() is False
    assert b.available is False
    assert b.disabled_reason  # something diagnostic
    # reads on a dead backend are None, never raise
    assert b.read_bytes(0x1000, 8) is None


# --------------------------------------------------------------------------
# read_memory end-to-end via a fake controller backed by a real Frida session
# --------------------------------------------------------------------------

def test_read_memory_frida_path():
    if not _have_frida():
        return "skipped: frida not installed"
    import contextlib
    from fridamcp import memory_reader as mr
    from fridamcp.memory_native import FridaBackend
    fb = FridaBackend(os.getpid())
    assert fb.ensure()

    class Cfg:
        class timeouts:
            call = 5.0
            eval = 10.0

    class Ctl:
        frida = fb

        def query(self):
            return contextlib.nullcontext()

        def is_alive(self):
            return True

        def force_break(self):
            pass

    try:
        buf = ctypes.c_uint64(0xDEADBEEF)
        a = ctypes.addressof(buf)
        out = mr.read_memory(Ctl(), Cfg(), hex(a), 8, "hex", "pointer")
        r = json.loads(out)
        assert r["source"] == "frida"
        assert r["data"] == "ef be ad de 00 00 00 00"
        assert r["parsed"]["pointer"] == "0xdeadbeef"
    finally:
        fb.detach()


# --------------------------------------------------------------------------
# runner
# --------------------------------------------------------------------------

def _run():
    import inspect
    g = globals()
    tests = [(n, f) for n, f in g.items()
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
            print(f"ok   {name}")
            passed += 1
    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_run())
