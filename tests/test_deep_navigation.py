"""Tests for the read / count / contains navigation engine (deep_reader).

Pure-Python: feeds synthetic TypeLayouts + a FakeFrida (a byte-addressed
memory map) and checks the path-navigation behavior end-to-end — no real
process, no DbgHelp, no frida.

Synthetic scene
---------------
``EntityManager { _entityMap: std::unordered_map<int, PlayerEntity> }``
where PlayerEntity = { level:int, hp:int, inventory:int[4] }, with two
players keyed 1001 (level 80, inv [10,20,30,40]) and 1002 (level 45).

This exercises: container summary + correct inline address, O(1) count,
key existence, map[key] element read, map[key].field, map[key].array[i]
(deep scalar), the ``((Type*)addr)->field`` expr form, and error paths.

Run:  python tests/test_deep_navigation.py
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fridamcp.type_layout import TypeLayout, FieldInfo as F, K_INT, K_UINT, K_POINTER, K_STRUCT, K_ARRAY
from fridamcp import deep_reader as d


# --------------------------------------------------------------------------- #
# Synthetic layouts
# --------------------------------------------------------------------------- #

_UMAP = "std::unordered_map<int,PlayerEntity>"

LAYOUTS = {
    "EntityManager": TypeLayout("EntityManager", 48, {
        "_entityMap": F("_entityMap", 0, 48, K_STRUCT, type_name=_UMAP),
    }),
    _UMAP: TypeLayout(_UMAP, 48, {
        "_List": F("_List", 0, 48, K_STRUCT, type_name="_UList"),
    }),
    "_UList": TypeLayout("_UList", 48, {
        "_Mypair": F("_Mypair", 0, 48, K_STRUCT, type_name="_UPair"),
    }),
    "_UPair": TypeLayout("_UPair", 48, {
        "_Myval2": F("_Myval2", 0, 48, K_STRUCT, type_name="_UVal2"),
    }),
    "_UVal2": TypeLayout("_UVal2", 16, {
        "_Myhead": F("_Myhead", 0, 8, K_POINTER, type_name="_Node"),
        "_Mysize": F("_Mysize", 8, 8, K_UINT, is_signed=False),
    }),
    "PlayerEntity": TypeLayout("PlayerEntity", 24, {
        "level": F("level", 0, 4, K_INT),
        "hp": F("hp", 4, 4, K_INT),
        "inventory": F("inventory", 8, 16, K_ARRAY, element_kind=K_INT,
                       element_size=4, element_count=4, element_type="int"),
    }),
}


class FakeCache:
    built = True

    def load_type_layout(self, name):
        return LAYOUTS.get(name)


class FakeFrida:
    """Byte-addressed memory; read_bytes returns None if any byte is unset."""

    available = True

    def __init__(self, regions, ptr_size=8):
        self._ptr_size = ptr_size
        self._b = {}
        for base, data in regions:
            for i, byte in enumerate(data):
                self._b[base + i] = byte

    def ensure(self):
        return True

    def pointer_size(self):
        return self._ptr_size

    def read_bytes(self, addr, size):
        out = bytearray()
        for i in range(size):
            v = self._b.get(addr + i)
            if v is None:
                return None
            out.append(v)
        return bytes(out)

    def read_pointer(self, addr):
        bs = self.read_bytes(addr, self._ptr_size)
        return int.from_bytes(bs, "little") if bs else None

    def read_u64(self, addr):
        return self.read_pointer(addr)

    def read_u32(self, addr):
        bs = self.read_bytes(addr, 4)
        return int.from_bytes(bs, "little") if bs else None


def _build_scene():
    """Return a FakeFrida with the EntityManager + 2-player unordered_map."""
    p8 = lambda v: struct.pack("<Q", v)
    pi = lambda v: struct.pack("<i", v)

    em = p8(0x20000) + p8(2) + b"\x00" * 32                       # EntityManager @0x10000
    sentinel = p8(0x20040)                                         # @0x20000: _Next -> node1
    node1 = (p8(0x20080) + pi(1001) + b"\x00" * 4                  # @0x20040: key 1001
             + pi(80) + pi(100)                                    # PlayerEntity: level,hp
             + pi(10) + pi(20) + pi(30) + pi(40))                  # inventory
    node2 = (p8(0x20000) + pi(1002) + b"\x00" * 4                  # @0x20080: key 1002
             + pi(45) + pi(80)
             + pi(1) + pi(2) + pi(3) + pi(4))
    return FakeFrida([(0x10000, em), (0x20000, sentinel),
                      (0x20040, node1), (0x20080, node2)])


CACHE = FakeCache()
EM = 0x10000


# --------------------------------------------------------------------------- #
# Tests
# --------------------------------------------------------------------------- #

def test_parse_expr():
    assert d.parse_expr("((NS::T*)0x1234)->a.b[0]") == ("NS::T", 0x1234, "a.b[0]")
    assert d.parse_expr("((GateApp::CGateEntityManager*)0x224f58a0)->_entityMap") == \
        ("GateApp::CGateEntityManager", 0x224f58a0, "_entityMap")
    assert d.parse_expr("not an expr") is None
    assert d.parse_expr("") is None
    print("  [ok] parse_expr (cast form + dotted + reject)")


def test_read_container_summary():
    frida = _build_scene()
    r = d.read_entry(frida, CACHE, "EntityManager", EM, path="_entityMap")
    assert r["kind"] == "unordered_map", r
    assert r["count"] == 2, r
    assert r["address"] == hex(EM), r            # correct inline address (req ①)
    print("  [ok] read(path) -> container summary {kind,count,address}")


def test_count():
    frida = _build_scene()
    r = d.count_entry(frida, CACHE, "EntityManager", EM, path="_entityMap")
    assert r["count"] == 2 and r["method"] == "layout_read", r
    print("  [ok] count -> O(1) _Mysize")


def test_count_reads_actual_mysize_width():
    """Regression: _Mysize is size_t — 4 bytes on x86. count must read the
    field's actual width (4), not a hardcoded u64 (8), or it spills into the
    adjacent field and returns garbage. Here _Mysize@8 size=4 holds 5, and the
    dword right after it is non-zero (0xAABBCCDD) — a u64 read would return
    0xAABBCCDD00000005."""
    umap = "std::unordered_map<int,int>"
    layouts = {
        umap: TypeLayout(umap, 48, {"_List": F("_List", 0, 48, K_STRUCT, type_name="_L")}),
        "_L": TypeLayout("_L", 48, {"_Mypair": F("_Mypair", 0, 48, K_STRUCT, type_name="_P")}),
        "_P": TypeLayout("_P", 48, {"_Myval2": F("_Myval2", 0, 48, K_STRUCT, type_name="_V")}),
        "_V": TypeLayout("_V", 16, {
            "_Myhead": F("_Myhead", 0, 4, K_POINTER, type_name="_N"),
            "_Mysize": F("_Mysize", 8, 4, K_UINT, is_signed=False),  # 4-byte size_t (x86)
        }),
    }

    class CacheX86:
        built = True

        def load_type_layout(self, n):
            return layouts.get(n)

    frida = FakeFrida([])
    # _Mysize @ offset 8 = 5 (4 bytes); adjacent dword @ 12 = 0xAABBCCDD.
    for i, b in enumerate(struct.pack("<I", 5)):
        frida._b[8 + i] = b
    for i, b in enumerate(struct.pack("<I", 0xAABBCCDD)):
        frida._b[12 + i] = b

    n = d._read_container_count(frida, CacheX86(), umap, 0)
    assert n == 5, hex(n) if n is not None else n   # not 0xAABBCCDD00000005
    print("  [ok] count reads _Mysize actual width (4-byte size_t, no spill)")


def test_locate_list_element_x86():
    """Regression: unordered_map element lookup must follow the target's pointer
    width. On x86 (P=4) the hash-list node is _Next@0 (4 bytes), key@4,
    value@4+round_up(k_size,4). A hardcoded x64 layout (key@8) would never match
    and return None."""
    umap = "std::unordered_map<int,int>"
    layouts = {
        umap: TypeLayout(umap, 8, {"_List": F("_List", 0, 8, K_STRUCT, type_name="_L")}),
        "_L": TypeLayout("_L", 8, {"_Mypair": F("_Mypair", 0, 8, K_STRUCT, type_name="_P")}),
        "_P": TypeLayout("_P", 8, {"_Myval2": F("_Myval2", 0, 8, K_STRUCT, type_name="_V")}),
        "_V": TypeLayout("_V", 8, {
            "_Myhead": F("_Myhead", 0, 4, K_POINTER, type_name="_N"),  # 4-byte ptr (x86)
            "_Mysize": F("_Mysize", 4, 4, K_UINT, is_signed=False),
        }),
    }

    class CacheX86:
        built = True

        def load_type_layout(self, n):
            return layouts.get(n)

    p4 = lambda v: struct.pack("<I", v)
    pi = lambda v: struct.pack("<i", v)
    # container._Myhead @0x1000 -> sentinel @0x2000
    # sentinel._Next   @0x2000 -> node1   @0x3000
    # node1: _Next(4)@0, key(int)@4 = 1001, value(int)@8 = 77
    frida = FakeFrida([
        (0x1000, p4(0x2000)),
        (0x2000, p4(0x3000)),
        (0x3000, p4(0) + pi(1001) + pi(77)),
    ], ptr_size=4)

    loc = d._locate_list_elem(frida, CacheX86(), umap, 0x1000,
                              "unordered_map", 1001)
    assert loc is not None, "x86 node not found (key/value offset wrong?)"
    val_addr, val_type = loc
    assert val_addr == 0x3008 and val_type == "int", loc   # key@4 + round_up(4,4)=4
    assert struct.unpack("<i", frida.read_bytes(val_addr, 4))[0] == 77

    # miss
    assert d._locate_list_elem(frida, CacheX86(), umap, 0x1000,
                               "unordered_map", 9999) is None
    print("  [ok] x86 (P=4) unordered_map element lookup (key@4, value@8)")


def test_contains():
    frida = _build_scene()
    yes = d.contains_entry(frida, CACHE, "EntityManager", EM, path="_entityMap", key="1001")
    no = d.contains_entry(frida, CACHE, "EntityManager", EM, path="_entityMap", key="9999")
    assert yes["exists"] is True, yes
    assert no["exists"] is False, no
    print("  [ok] contains (key present / absent)")


def test_read_element_and_field():
    frida = _build_scene()
    player = d.read_entry(frida, CACHE, "EntityManager", EM,
                          path="_entityMap[1001]")
    assert player["fields"]["level"] == 80, player
    assert player["fields"]["hp"] == 100, player

    level = d.read_entry(frida, CACHE, "EntityManager", EM,
                         path="_entityMap[1001].level")
    assert level["value"] == 80, level
    print("  [ok] read([key]) element + read([key].field)")


def test_read_array_index():
    # map key -> struct -> array index -> scalar  (the "inventory[3].count" case)
    frida = _build_scene()
    r = d.read_entry(frida, CACHE, "EntityManager", EM,
                     path="_entityMap[1001].inventory[3]")
    assert r["value"] == 40, r
    r0 = d.read_entry(frida, CACHE, "EntityManager", EM,
                      path="_entityMap[1001].inventory[0]")
    assert r0["value"] == 10, r0
    print("  [ok] read([key].array[i]) deep scalar")


def test_read_expr_form():
    frida = _build_scene()
    r = d.read_entry(frida, CACHE, expr=f"((EntityManager*){hex(EM)})->_entityMap[1002].hp")
    assert r["value"] == 80, r
    print("  [ok] read(expr='((Type*)addr)->...') form")


def test_read_top_level():
    frida = _build_scene()
    r = d.read_entry(frida, CACHE, "EntityManager", EM)   # no path
    assert r["type"] == "EntityManager" and r["address"] == hex(EM), r
    em_field = r["fields"]["_entityMap"]
    assert em_field["_kind"] == "unordered_map" and em_field["_count"] == 2, em_field
    assert em_field["_address"] == hex(EM), em_field      # inline addr correct
    print("  [ok] read top-level struct (containers summarized)")


def test_error_paths():
    frida = _build_scene()
    missing_key = d.read_entry(frida, CACHE, "EntityManager", EM,
                               path="_entityMap[9999]")
    assert "_error" in missing_key, missing_key

    bad_field = d.read_entry(frida, CACHE, "EntityManager", EM, path="nope")
    assert "_error" in bad_field and "available_fields" in bad_field, bad_field

    oob = d.read_entry(frida, CACHE, "EntityManager", EM,
                       path="_entityMap[1001].inventory[99]")
    assert "_error" in oob, oob
    print("  [ok] error paths (missing key / field / array OOB)")


def test_count_on_non_container_errors():
    frida = _build_scene()
    r = d.count_entry(frida, CACHE, "EntityManager", EM, path="_entityMap[1001].level")
    assert "_error" in r, r
    print("  [ok] count on a non-container node -> error")


# --------------------------------------------------------------------------- #

def _run():
    import inspect
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and inspect.isfunction(f)]
    passed = failed = 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL {name}: {exc!r}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_run())
