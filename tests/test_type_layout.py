"""Tests for the typed-read layer (fridamcp/type_layout.py) and its wiring
into read / count.

These are pure-Python: they feed synthetic TypeLayouts + bytes buffers (and a
fake Frida) and check the rendered output — no real process, no DbgHelp. The
DbgHelp extraction itself (SymGetTypeFromName / SymGetTypeInfo) is validated
against the target's real PDB by the user.
"""

import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fridamcp.type_layout import (TypeLayout, FieldInfo as F, interpret,
                                render_struct, resolve_field,
                                resolve_field_offset)


# --------------------------------------------------------------------------
# interpret: field rendering from bytes
# --------------------------------------------------------------------------

def test_interpret_scalars_float_pointer():
    lay = TypeLayout("S", 32, {
        "a": F("a", 0, 4, "int", is_signed=True),
        "d": F("d", 8, 8, "float"),
        "p": F("p", 24, 8, "pointer", type_name="X"),
    })
    buf = (struct.pack("<i", 42) + b"\x00" * 4 + struct.pack("<d", 3.5)
           + b"\x00" * 8 + (12345).to_bytes(8, "little"))
    out = interpret(buf, lay)
    assert out["a"] == 42
    assert out["d"] == 3.5
    assert out["p"] == "0x3039"


def test_interpret_char_array_is_string():
    lay = TypeLayout("S", 8, {
        "name": F("name", 0, 8, "array", element_kind="char",
                  element_size=1, element_count=8),
    })
    out = interpret(b"hi\x00xyzab", lay)
    assert out["name"] == "hi"   # stops at first NUL


def test_interpret_uint_array():
    lay = TypeLayout("S", 12, {
        "v": F("v", 0, 12, "array", element_kind="uint", is_signed=False,
               element_size=4, element_count=3),
    })
    out = interpret((1).to_bytes(4, "little") + (2).to_bytes(4, "little")
                    + (3).to_bytes(4, "little"), lay)
    assert out["v"] == [1, 2, 3]


def test_interpret_nested_inline_struct():
    inner = TypeLayout("Inner", 8, {
        "x": F("x", 0, 4, "int"),
        "y": F("y", 4, 4, "uint", is_signed=False),
    })
    outer = TypeLayout("Outer", 8, {"sub": F("sub", 0, 8, "struct", type_name="Inner")})
    prov = {"Inner": inner}
    out = interpret((7).to_bytes(4, "little") + (99).to_bytes(4, "little"),
                    outer, lambda n: prov.get(n))
    assert out["sub"]["x"] == 7 and out["sub"]["y"] == 99
    assert out["sub"]["_type"] == "Inner"


def test_interpret_bitfield():
    lay = TypeLayout("S", 4, {
        "a": F("a", 0, 4, "uint", bit_position=0, bit_length=3),
        "b": F("b", 0, 4, "uint", bit_position=3, bit_length=5),
    })
    # byte = 0b11001_101 -> a=0b101=5, b=0b11001=25 (storage unit is 4 bytes)
    out = interpret(bytes([0b11001101, 0, 0, 0]), lay)
    assert out["a"] == 5 and out["b"] == 25


def test_interpret_depth_cap_on_nested():
    inner = TypeLayout("Inner", 4, {"x": F("x", 0, 4, "int")})
    outer = TypeLayout("Outer", 4, {"sub": F("sub", 0, 4, "struct", type_name="Inner")})
    prov = {"Inner": inner}
    # depth=1, max_depth=1 -> nested not expanded (depth >= max_depth)
    out = interpret(b"\x05\x00\x00\x00", outer, lambda n: prov.get(n),
                    depth=1, max_depth=1)
    assert out["sub"] == {"_type": "Inner", "_inline": True}


# --------------------------------------------------------------------------
# resolve_field_offset: dotted member-path offset (STL internals)
# --------------------------------------------------------------------------

def test_resolve_field_offset_flat():
    lay = TypeLayout("S", 16, {"a": F("a", 0, 4, "int"), "b": F("b", 8, 8, "pointer")})
    assert resolve_field_offset(lambda n: lay, "S", "b") == 8
    assert resolve_field_offset(lambda n: lay, "S", "a") == 0


def test_resolve_field_offset_nested():
    deepest = TypeLayout("Val", 32, {"_Mysize": F("_Mysize", 16, 8, "uint", is_signed=False)})
    mid = TypeLayout("Myval2", 32, {"_Mysize": F("_Mysize", 16, 8, "uint", is_signed=False)})
    # _List._Mypair._Myval2._Mysize: each hop is an inline struct
    val2 = TypeLayout("Val2", 32, {"_Mysize": F("_Mysize", 16, 8, "uint", is_signed=False)})
    pair = TypeLayout("Pair", 8, {"_Myval2": F("_Myval2", 0, 8, "struct", type_name="Val2")})
    list_t = TypeLayout("List", 8, {"_Mypair": F("_Mypair", 0, 8, "struct", type_name="Pair")})
    map_t = TypeLayout("Map", 8, {"_List": F("_List", 0, 8, "struct", type_name="List")})
    prov = {"Map": map_t, "List": list_t, "Pair": pair, "Val2": val2}
    off = resolve_field_offset(lambda n: prov.get(n), "Map",
                               "_List._Mypair._Myval2._Mysize")
    # _List@0 + _Mypair@0 + _Myval2@0 + _Mysize@16 = 16
    assert off == 16


def test_resolve_field_offset_missing_returns_none():
    lay = TypeLayout("S", 8, {"a": F("a", 0, 4, "int")})
    assert resolve_field_offset(lambda n: lay, "S", "nope") is None
    assert resolve_field_offset(lambda n: None, "S", "a") is None


def test_resolve_field_returns_terminal_fieldinfo():
    # _Myval2._Mysize: _Myval2@0 (inline struct) + _Mysize@16
    val2 = TypeLayout("Val2", 24,
                      {"_Mysize": F("_Mysize", 16, 8, "uint", is_signed=False)})
    pair = TypeLayout("Pair", 8,
                      {"_Myval2": F("_Myval2", 0, 8, "struct", type_name="Val2")})
    prov = {"Pair": pair, "Val2": val2}
    off, fi = resolve_field(lambda n: prov.get(n), "Pair", "_Myval2._Mysize")
    assert off == 16, off
    assert fi is not None and fi.name == "_Mysize" and fi.kind == "uint", fi
    # empty path -> (0, None); missing hop -> (None, None)
    assert resolve_field(lambda n: prov.get(n), "Pair", "") == (0, None)
    assert resolve_field(lambda n: prov.get(n), "Pair", "_Myval2.nope") == (None, None)
    # resolve_field_offset still agrees
    assert resolve_field_offset(lambda n: prov.get(n), "Pair",
                                "_Myval2._Mysize") == 16


# --------------------------------------------------------------------------
# render_struct: end-to-end with a fake Frida
# --------------------------------------------------------------------------

class _FakeFrida:
    def __init__(self, mapping):
        self._map = mapping

    def ensure(self):
        return True

    def read_bytes(self, addr, size):
        return self._map.get(int(addr))


def test_render_struct_text_and_json():
    layout = TypeLayout("CGateEntityManager", 16, {
        "count_": F("count_", 0, 4, "int", is_signed=True),
        "entityMap_": F("entityMap_", 8, 8, "pointer", type_name="std::unordered_map<...>"),
    })
    provider = lambda n: layout if n == "CGateEntityManager" else None
    buf = struct.pack("<i", 5) + b"\x00\x00\x00\x00" + (0x12345678).to_bytes(8, "little")
    frida = _FakeFrida({0x224bd168: buf})

    out = render_struct(frida, provider, "CGateEntityManager", 0x224bd168)
    assert out["source"] == "frida"
    assert out["fields"]["count_"] == 5
    assert out["fields"]["entityMap_"] == "0x12345678"


def test_render_struct_unavailable_layout_returns_none():
    frida = _FakeFrida({0x1000: b"\x00" * 8})
    # provider returns None for the type -> returns None
    assert render_struct(frida, lambda n: None, "Unknown", 0x1000) is None


def test_render_struct_filtered_fields():
    layout = TypeLayout("S", 12, {
        "a": F("a", 0, 4, "int"),
        "b": F("b", 4, 4, "int"),
        "c": F("c", 8, 4, "int"),
    })
    provider = lambda n: layout
    frida = _FakeFrida({0x1000: (1).to_bytes(4, "little") + (2).to_bytes(4, "little")
                        + (3).to_bytes(4, "little")})
    out = render_struct(frida, provider, "S", 0x1000, fields=["a", "c"])
    assert set(out["fields"].keys()) == {"a", "c"}
    assert out["fields"]["a"] == 1 and out["fields"]["c"] == 3


# --------------------------------------------------------------------------
# runner
# --------------------------------------------------------------------------

def _run():
    import inspect
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and inspect.isfunction(f)]
    passed = failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"ok   {name}")
            passed += 1
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL {name}: {exc!r}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_run())
