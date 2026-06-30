"""Navigation engine for the ``read`` / ``count`` / ``contains`` tools.

Starts from a typed root (typically a singleton address from
``resolve_singleton``) and drills into nested structs, pointers and STL
containers via a dotted/indexed ``path`` — no debugger, no expression
evaluator. Layouts come from DbgHelp (:mod:`type_layout`); bytes come from
Frida (:mod:`memory_native`).

Path grammar
------------
::

    path    = segment ('.' segment)*
    segment = field_name ('[' index_or_key ']')?

* ``field_name``  — a field of the current struct (matched against its
  :class:`TypeLayout`).
* ``[x]``         — on a map/set/unordered container: look up key ``x``;
                    on a vector or array field: integer index ``x``.
* ``->`` is equivalent to ``.`` (used inside the ``((Type*)addr)->field``
  expression form).

Examples
--------
* ``_entityMap``                       → container summary (kind/type/address/count)
* ``_entityMap[1001]``                 → the element for key 1001
* ``_entityMap[1001].inventory``       → a nested container on that element
* ``_entityMap[1001].inventory[3].count`` → a deep scalar

The target's pointer width is detected via Frida (``Process.pointerSize``) and
every MSVC STL layout — red-black tree nodes (map/set), hash-list nodes
(unordered_map/set), the ``_Mysize`` count field, and ``std::string`` — is
parameterized by it, so reads, counts, element access and strings all work on
x86 and x64. (Pair/value alignment assumes pointer-width alignment, correct for
typical STL value types.) All Frida reads return ``None`` on failure so a bad
hop yields a truncated result, not a crash.
"""

from __future__ import annotations

import re
import struct
from typing import Any, Iterator, Optional

from .type_layout import (
    FieldInfo, TypeLayout, K_POINTER, K_STRUCT, K_ARRAY,
    K_INT, K_UINT, K_FLOAT, K_BOOL, K_CHAR, K_ENUM, K_OPAQUE,
    interpret, resolve_field, resolve_field_offset,
)

__all__ = ["read_entry", "count_entry", "contains_entry",
           "classify_type", "read_msvc_string", "parse_expr"]

# Node kinds that hold a count we can read in O(1).
_CONTAINERS = ("vector", "map", "set", "unordered_map", "unordered_set")

# MSVC STL node layouts are parameterized by the target's pointer width P
# (4 on x86, 8 on x64) — read via Frida's Process.pointerSize — so element
# access works on both arches. (The old code hard-coded the x64 values and was
# wrong on 32-bit targets.)
#
# Red-black tree node (std::map / std::set):
#   _Left@0, _Parent@P, _Right@2P, _Isnil@3P (byte), _Myval(pair)@round_up(3P+1,P)
# Hash-list node (std::unordered_map / std::unordered_set), singly linked:
#   _Next@0, _Myval(pair)@P
_LIST_NEXT = 0       # hash-list _Next pointer offset


def _ptr_size(frida) -> int:
    """Target pointer width (4 on x86, 8 on x64), via Frida. Falls back to 8
    when the backend can't report it (e.g. a test stub without the hook)."""
    try:
        ps = frida.pointer_size()
    except Exception:
        ps = None
    return ps if ps in (4, 8) else 8


def _round_up(n: int, align: int) -> int:
    return (n + align - 1) & ~(align - 1)


def _pair_second_offset(key_size: int, P: int) -> int:
    """Byte offset of ``pair<K,V>::second`` within the pair. True offset is
    ``round_up(sizeof(K), alignof(V))``; we approximate alignof(V) by the
    pointer width P — correct for typical STL value types (which hold a pointer
    / are pointer-aligned), matching the prior x64 behaviour."""
    return _round_up(key_size, P)


def _rb_node_offsets(P: int) -> dict:
    """Red-black tree node field offsets for pointer width ``P``."""
    return {
        "left": 0,
        "parent": P,
        "right": 2 * P,
        "isnil": 3 * P,                     # byte: 1 = sentinel, 0 = real node
        "key": _round_up(3 * P + 1, P),     # _Myval (pair) start == key
    }


# ------------------------------------------------------------------ #
# Target resolution: expr form  ((Type*)addr)->field  vs decomposed  #
# ------------------------------------------------------------------ #

_RE_EXPR = re.compile(
    r"^\(\(\s*(.+?)\s*\*\s*\)\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*(?:->|\.)\s*(.+)$"
)


def parse_expr(expr: str):
    """Parse ``((Type*)addr)->field.sub[0]`` into ``(type, addr_int, path)``.

    Returns ``None`` if ``expr`` does not match the cast-expression form.
    """
    m = _RE_EXPR.match((expr or "").strip())
    if not m:
        return None
    type_name = m.group(1).strip()
    addr = int(m.group(2), 0)
    path = m.group(3).strip().replace("->", ".")
    return type_name, addr, path


def _to_int(address) -> int:
    if isinstance(address, int):
        return address
    s = str(address).strip().replace("`", "")
    if not s.lower().startswith("0x"):
        s = "0x" + s
    return int(s, 16)


def _read_uint_le(frida, addr, size: int):
    """Little-endian unsigned int of ``size`` bytes (1..8) via Frida, or None.

    For size_t-sized fields like ``_Mysize`` whose width depends on the target
    arch (4 on x86, 8 on x64) — read the field's actual width, never assume 8."""
    buf = frida.read_bytes(addr, size)
    if buf is None or len(buf) < size:
        return None
    return int.from_bytes(buf[:size], "little", signed=False)


def _resolve_target(type_name: str, address, path: str, expr: str):
    """Pick the (type, addr, path) triple: ``expr`` wins, else decomposed args."""
    if expr and expr.strip():
        parsed = parse_expr(expr)
        if parsed is not None:
            return parsed
    if not type_name:
        return None
    return type_name, _to_int(address), (path or "")


# ------------------------------------------------------------------ #
# Type classification                                                #
# ------------------------------------------------------------------ #

_RE_VECTOR = re.compile(r"std::vector<")
_RE_MAP = re.compile(r"std::map<")
_RE_SET = re.compile(r"std::set<")
_RE_UNORDERED_MAP = re.compile(r"std::unordered_map<")
_RE_UNORDERED_SET = re.compile(r"std::unordered_set<")
_RE_STRING = re.compile(r"std::(basic_)?string|std::basic_string<")

_SCALAR_TYPES = frozenset({
    "bool", "char", "signed char", "unsigned char",
    "wchar_t", "char16_t", "char32_t",
    "short", "unsigned short",
    "int", "unsigned int", "unsigned",
    "long", "unsigned long",
    "long long", "unsigned long long",
    "int8_t", "int16_t", "int32_t", "int64_t",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "float", "double", "long double",
    "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t",
    "void",
})


def classify_type(type_name: str) -> str:
    """Container/pointer kind from a C++ type name.

    Returns one of: vector, map, set, unordered_map, unordered_set, string,
    pointer, struct, scalar.
    """
    t = (type_name or "").strip()
    if not t:
        return "scalar"
    if t.endswith("*"):
        return "pointer"
    if _RE_VECTOR.search(t):
        return "vector"
    if _RE_UNORDERED_MAP.search(t):
        return "unordered_map"
    if _RE_UNORDERED_SET.search(t):
        return "unordered_set"
    if _RE_MAP.search(t):
        return "map"
    if _RE_SET.search(t):
        return "set"
    if _RE_STRING.search(t):
        return "string"
    if t in _SCALAR_TYPES:
        return "scalar"
    return "struct"


# ------------------------------------------------------------------ #
# Type-name parsing helpers (std::vector<T> → T, etc.)               #
# ------------------------------------------------------------------ #

def _extract_vector_element_type(vector_type: str) -> Optional[str]:
    m = re.search(r"std::vector<\s*(.+?)\s*(?:,|$)", vector_type)
    return m.group(1).strip() if m else None


def _extract_map_kv_types(map_type: str) -> tuple[Optional[str], Optional[str]]:
    """Extract (K, V) from a simple std::map/unordered_map type name.

    This intentionally handles the common simple case used by the navigation
    engine. Nested template arguments can be added later if needed.
    """
    m = re.search(r"std::(?:map|unordered_map)<\s*([^,>]+)\s*,\s*([^,>]+)",
                  map_type)
    if m:
        return m.group(1).strip(), m.group(2).strip()
    return None, None


def _extract_set_element_type(set_type: str) -> Optional[str]:
    m = re.search(r"std::(?:set|unordered_set)<\s*(.+?)\s*(?:,|$)", set_type)
    return m.group(1).strip() if m else None


def _estimate_element_size(cache, type_name: str) -> int:
    if not type_name or not cache:
        return 0
    layout = cache.load_type_layout(type_name)
    if layout:
        return layout.size
    if type_name in ("int", "unsigned int", "uint32_t"):
        return 4
    if type_name in ("int64_t", "uint64_t", "long long", "pointer", "void*"):
        return 8
    if type_name in ("short", "uint16_t"):
        return 2
    if type_name in ("char", "uint8_t", "bool"):
        return 1
    return 0


# ------------------------------------------------------------------ #
# MSVC string reading (SSO-aware)                                    #
# ------------------------------------------------------------------ #

def read_msvc_string(frida, addr: int) -> Optional[str]:
    """Read an MSVC std::string at ``addr`` (SSO-aware, arch-adaptive).

    Layout: ``_Bx`` (16-byte SSO buffer / pointer) @0, ``_Mysize`` @0x10,
    ``_Capacity`` @0x10+P. ``_Mysize`` is ``size_t`` (4 on x86, 8 on x64); the
    16-byte SSO buffer and threshold are the same on both arches."""
    if not addr:
        return None
    P = _ptr_size(frida)
    mysz = _read_uint_le(frida, addr + 0x10, P)
    if mysz is None:
        return None
    if mysz == 0:
        return ""
    if mysz <= 16:  # SSO: inline in _Buf
        raw = frida.read_bytes(addr, min(mysz, 16))
        if raw is None:
            return None
        try:
            return raw[:mysz].decode("utf-8", errors="replace")
        except Exception:
            return raw[:mysz].hex()
    ptr = frida.read_pointer(addr)  # heap pointer at +0x00
    if ptr is None or ptr == 0:
        return None
    raw = frida.read_bytes(ptr, mysz)
    if raw is None:
        return None
    try:
        return raw[:mysz].decode("utf-8", errors="replace")
    except Exception:
        return raw[:mysz].hex()


# ------------------------------------------------------------------ #
# Container count (O(1)) + summary                                   #
# ------------------------------------------------------------------ #

def _count_paths_for(kind: str) -> list[str]:
    if kind in ("unordered_map", "unordered_set"):
        return ["._List._Mypair._Myval2._Mysize",
                "._List._Mypair._Myval2._Myval2._Mysize"]
    if kind in ("map", "set"):
        return ["._Mypair._Myval2._Mysize",
                "._Mypair._Myval2._Myval2._Mysize"]
    return ["._Mypair._Myval2._Mysize"]


def _read_container_count(frida, cache, container_type: str,
                          addr: int) -> Optional[int]:
    """O(1) element count from the MSVC internal layout (_Mysize)."""
    provider = cache.load_type_layout if cache else None
    if provider is None:
        return None
    kind = classify_type(container_type)

    if kind == "vector":
        first_off = resolve_field_offset(provider, container_type,
                                         "._Mypair._Myval2._Myfirst")
        last_off = resolve_field_offset(provider, container_type,
                                        "._Mypair._Myval2._Mylast")
        if first_off is None or last_off is None:
            return None
        first = frida.read_pointer(addr + first_off)
        last = frida.read_pointer(addr + last_off)
        if first is None or last is None:
            return None
        elem = _extract_vector_element_type(container_type)
        size = _estimate_element_size(cache, elem)
        if size <= 0:
            return None
        return max(0, (last - first) // size)

    for sub in _count_paths_for(kind):
        off, fi = resolve_field(provider, container_type, sub)
        if off is None:
            continue
        # _Mysize is size_t — 4 bytes on x86, 8 on x64. Read the field's actual
        # width from the PDB layout; a hardcoded u64 read spills into the next
        # field on a 32-bit target and returns garbage.
        width = fi.size if (fi and fi.size) else 8
        width = min(max(int(width), 1), 8)
        val = _read_uint_le(frida, addr + off, width)
        if val is not None:
            return val
    return None


def _summarize_container(frida, cache, type_name: str, addr: int) -> dict:
    count = _read_container_count(frida, cache, type_name, addr)
    return {
        "_kind": classify_type(type_name),
        "_type": type_name,
        "_address": hex(addr),
        "_count": count if count is not None else "?",
    }


# ------------------------------------------------------------------ #
# Scalar value extraction (bitfield/int/float/...)                   #
# ------------------------------------------------------------------ #

def _scalar_value(fi: FieldInfo, chunk: bytes):
    if fi.bit_length:
        val = int.from_bytes(chunk, "little")
        val = (val >> fi.bit_position) & ((1 << fi.bit_length) - 1)
        if fi.kind in (K_INT, K_ENUM) and fi.is_signed:
            sign = 1 << (fi.bit_length - 1)
            if val & sign:
                val -= (1 << fi.bit_length)
        return val
    if fi.kind in (K_INT, K_UINT, K_ENUM):
        return int.from_bytes(chunk, "little",
                              signed=(fi.kind != K_UINT and fi.is_signed))
    if fi.kind == K_FLOAT:
        try:
            return struct.unpack("<f" if fi.size == 4 else "<d", chunk)[0]
        except struct.error:
            return None
    if fi.kind == K_BOOL:
        return any(b != 0 for b in chunk)
    if fi.kind == K_CHAR:
        return chunk[0]
    return chunk.hex()


# ------------------------------------------------------------------ #
# Field → node resolution                                            #
# ------------------------------------------------------------------ #

def _field_node(frida, cache, base_addr: int, fi: FieldInfo, chunk: bytes):
    """Resolve a field to a node descriptor.

    Returns ``{kind, type, addr}`` and, for scalars, ``value``. ``kind`` is a
    classify_type() result plus the synthetic ``"array"`` / ``"scalar"``.
    """
    if fi.kind == K_POINTER:
        ptr = int.from_bytes(chunk, "little")
        if ptr == 0:
            return {"_error": f"null pointer for field '{fi.name}'"}
        return {"kind": classify_type(fi.type_name),
                "type": fi.type_name, "addr": ptr}

    if fi.kind == K_STRUCT:
        return {"kind": classify_type(fi.type_name),
                "type": fi.type_name, "addr": base_addr + fi.offset}

    if fi.kind == K_ARRAY:
        return {"kind": "array", "type": fi.element_type,
                "addr": base_addr + fi.offset, "fi": fi}

    # scalar terminal
    return {"kind": "scalar", "type": fi.type_name or fi.kind,
            "addr": base_addr + fi.offset, "value": _scalar_value(fi, chunk),
            "fi": fi}


def _index_node(frida, cache, node: dict, key: str):
    """Apply a ``[key]`` index to a node, returning the element node."""
    kind = node["kind"]

    if kind == "array":
        fi: FieldInfo = node["fi"]
        try:
            idx = int(key, 0)
        except (ValueError, TypeError):
            return {"_error": f"array index must be an integer, got {key!r}"}
        if idx < 0 or idx >= fi.element_count:
            return {"_error": f"array index {idx} out of range "
                             f"[0,{fi.element_count})"}
        addr = node["addr"] + idx * fi.element_size
        if fi.element_kind in (K_INT, K_UINT, K_ENUM, K_FLOAT, K_BOOL, K_CHAR):
            buf = frida.read_bytes(addr, fi.element_size)
            efi = FieldInfo(name=fi.name, offset=0, size=fi.element_size,
                            kind=fi.element_kind, is_signed=fi.is_signed)
            return {"kind": "scalar",
                    "type": fi.element_type or fi.element_kind,
                    "addr": addr,
                    "value": _scalar_value(efi, buf) if buf else None}
        return {"kind": classify_type(fi.element_type) if fi.element_type
                else "scalar",
                "type": fi.element_type, "addr": addr}

    if kind in _CONTAINERS:
        loc = _locate_element(frida, cache, node["type"], node["addr"], kind, key)
        if loc is None:
            return {"_error": f"key/index {key!r} not found in {node['type']}"}
        ea, et = loc
        return {"kind": classify_type(et) if et else "scalar",
                "type": et, "addr": ea}

    return {"_error": f"cannot index [{key!r}] into {kind}"}


# ------------------------------------------------------------------ #
# Element location inside containers (returns addr + type)           #
# ------------------------------------------------------------------ #

def _parse_key(key) -> Any:
    try:
        return int(key, 0)
    except (ValueError, TypeError):
        return key


def _read_node_key(frida, node: int, key_off: int, key_size: int,
                   key_layout):
    kb = frida.read_bytes(node + key_off, key_size)
    if kb is None or len(kb) < key_size:
        return None
    if key_layout:
        try:
            v = interpret(kb, key_layout, None, 1, 2)
            if isinstance(v, dict) and len(v) == 1:
                return list(v.values())[0]
            return v
        except Exception:
            return kb.hex()
    if key_size == 4:
        return struct.unpack("<i", kb)[0]
    if key_size == 8:
        return struct.unpack("<q", kb)[0]
    return int.from_bytes(kb, "little")


def _inorder_nodes(frida, head_ptr: int, P: int,
                   limit_nodes: int = 100000) -> Iterator[int]:
    """Yield real red-black tree node addresses (in-order), MSVC, arch-adaptive."""
    rb = _rb_node_offsets(P)
    root = frida.read_pointer(head_ptr + rb["parent"])
    if not root or root == head_ptr:
        return
    stack = []
    node = root
    yielded = 0
    while yielded < limit_nodes:
        # descend left until nil
        while node and node != head_ptr:
            isnil = frida.read_bytes(node + rb["isnil"], 1)
            if isnil is None or isnil[0] == 1:
                break
            stack.append(node)
            left = frida.read_pointer(node + rb["left"])
            if not left:
                break
            node = left
        if not stack:
            return
        node = stack.pop()
        yielded += 1
        yield node
        right = frida.read_pointer(node + rb["right"])
        node = right if (right and right != head_ptr) else None


def _locate_rbtree_elem(frida, cache, type_name: str, addr: int,
                        kind: str, target) -> Optional[tuple[int, str]]:
    provider = cache.load_type_layout
    head_off = resolve_field_offset(provider, type_name,
                                    "._Mypair._Myval2._Myhead")
    if head_off is None:
        return None
    head_ptr = frida.read_pointer(addr + head_off)
    if not head_ptr:
        return None
    if kind == "set":
        k_type = _extract_set_element_type(type_name) or ""
        v_type = k_type
    else:
        k_type, v_type = _extract_map_kv_types(type_name)
        k_type, v_type = k_type or "", v_type or ""
    k_layout = cache.load_type_layout(k_type) if k_type else None
    k_size = k_layout.size if k_layout else 4
    P = _ptr_size(frida)
    rb = _rb_node_offsets(P)
    key_off = rb["key"]
    val_off = rb["key"] if kind == "set" else rb["key"] + _pair_second_offset(k_size, P)
    for node in _inorder_nodes(frida, head_ptr, P):
        if _read_node_key(frida, node, key_off, k_size, k_layout) == target:
            return (node + val_off, v_type)
    return None


def _locate_list_elem(frida, cache, type_name: str, addr: int,
                      kind: str, target) -> Optional[tuple[int, str]]:
    provider = cache.load_type_layout
    head_off = resolve_field_offset(provider, type_name,
                                    "._List._Mypair._Myval2._Myhead")
    if head_off is None:
        return None
    head_ptr = frida.read_pointer(addr + head_off)
    if not head_ptr:
        return None
    if kind == "unordered_set":
        k_type = _extract_set_element_type(type_name) or ""
        v_type = k_type
    else:
        k_type, v_type = _extract_map_kv_types(type_name)
        k_type, v_type = k_type or "", v_type or ""
    k_layout = cache.load_type_layout(k_type) if k_type else None
    k_size = k_layout.size if k_layout else 4
    P = _ptr_size(frida)
    key_off = P                         # _Myval(pair) starts after _Next@0
    val_off = key_off if kind == "unordered_set" \
        else key_off + _pair_second_offset(k_size, P)

    node = frida.read_pointer(head_ptr + _LIST_NEXT)  # sentinel._Next = first real
    visited = set()
    while node and node != head_ptr and node not in visited:
        visited.add(node)
        if _read_node_key(frida, node, key_off, k_size, k_layout) == target:
            return (node + val_off, v_type)
        nxt = frida.read_pointer(node + _LIST_NEXT)
        node = nxt if nxt else None
    return None


def _locate_vector_elem(frida, cache, type_name: str, addr: int,
                        target) -> Optional[tuple[int, str]]:
    if not isinstance(target, int):
        return None
    provider = cache.load_type_layout
    first_off = resolve_field_offset(provider, type_name,
                                     "._Mypair._Myval2._Myfirst")
    last_off = resolve_field_offset(provider, type_name,
                                    "._Mypair._Myval2._Mylast")
    if first_off is None or last_off is None:
        return None
    first = frida.read_pointer(addr + first_off)
    last = frida.read_pointer(addr + last_off)
    if first is None or last is None:
        return None
    elem_type = _extract_vector_element_type(type_name)
    size = _estimate_element_size(cache, elem_type)
    if size <= 0:
        return None
    count = max(0, (last - first) // size)
    if target < 0 or target >= count:
        return None
    return (first + target * size, elem_type)


def _locate_element(frida, cache, type_name: str, addr: int,
                    kind: str, key) -> Optional[tuple[int, str]]:
    """Return ``(element_addr, element_type)`` for ``key`` in a container."""
    target = _parse_key(key)
    if kind == "vector":
        return _locate_vector_elem(frida, cache, type_name, addr, target)
    if kind in ("map", "set"):
        return _locate_rbtree_elem(frida, cache, type_name, addr, kind, target)
    if kind in ("unordered_map", "unordered_set"):
        return _locate_list_elem(frida, cache, type_name, addr, kind, target)
    return None


# ------------------------------------------------------------------ #
# Path parsing + segment walk                                        #
# ------------------------------------------------------------------ #

def _parse_path(path: str) -> list[tuple[str, Optional[str]]]:
    """``'a.b[k].c'`` → ``[('a',None),('b','k'),('c',None)]``."""
    segments = []
    for part in (path or "").split("."):
        if not part:
            continue
        m = re.match(r"^([^\[]*)\[(.+)\]$", part)
        if m:
            segments.append((m.group(1), m.group(2)))
        else:
            segments.append((part, None))
    return segments


def _walk_segments(frida, cache, type_name: str, address: int, path: str):
    """Walk ``path`` from ``(type_name, address)``; return the terminal node.

    Each segment resolves a field, then applies an optional ``[key]`` index.
    Non-terminal nodes must be structs (or pointers to structs) so navigation
    can continue. Returns a node dict or ``{_error: ...}``.
    """
    provider = cache.load_type_layout if cache else None
    if provider is None:
        return {"_error": "no layout provider (symbol cache not built?)"}

    segments = _parse_path(path)
    if not segments:
        return {"_error": "empty path"}

    cur_type, cur_addr = type_name, address
    cur_layout = provider(type_name)

    for i, (field, key) in enumerate(segments):
        if cur_layout is None:
            return {"_error": f"no layout for {cur_type}"}
        fi = cur_layout.fields.get(field)
        if fi is None:
            return {"_error": f"field '{field}' not found in {cur_type}",
                    "available_fields": list(cur_layout.fields.keys())[:30]}

        buf = frida.read_bytes(cur_addr, cur_layout.size)
        if buf is None:
            return {"_error": f"cannot read {cur_type} at {hex(cur_addr)}"}
        chunk = buf[fi.offset:fi.offset + fi.size]
        if len(chunk) < fi.size:
            return {"_error": f"truncated field '{field}'"}

        node = _field_node(frida, cache, cur_addr, fi, chunk)
        if "_error" in node:
            return node
        if key is not None:
            node = _index_node(frida, cache, node, key)
            if "_error" in node:
                return node

        if i == len(segments) - 1:
            return node

        # descend: only structs / pointers-to-struct can be navigated through
        if node["kind"] not in ("struct", "pointer"):
            return {"_error": f"cannot navigate through {node['kind']} "
                             f"'{field}' — index it with [key] first"}
        if not node["type"]:
            return {"_error": f"no type info to descend into '{field}'"}
        cur_type = node["type"]
        cur_addr = node["addr"]
        cur_layout = provider(cur_type)

    return {"_error": "navigation fell through"}


def _navigate_to_container(frida, cache, type_name: str, address: int,
                           path: str):
    """Walk to the node at ``path`` and assert it is a container."""
    node = _walk_segments(frida, cache, type_name, address, path)
    if "_error" in node:
        return node
    if node["kind"] not in _CONTAINERS:
        return {"_error": f"node at '{path}' is a {node['kind']}, not a "
                         f"container (expected one of: {_CONTAINERS})",
                "address": hex(node["addr"])}
    return node


# ------------------------------------------------------------------ #
# Terminal rendering                                                 #
# ------------------------------------------------------------------ #

def _read_struct_node(frida, cache, type_name: str, addr: int,
                      depth: int, limit: int) -> dict:
    provider = cache.load_type_layout if cache else None
    layout = provider(type_name) if (provider and type_name) else None
    if layout is None:
        return {"_note": f"no layout for {type_name}"}
    buf = frida.read_bytes(addr, layout.size)
    if buf is None:
        return {"_error": f"cannot read {type_name} at {hex(addr)}"}
    if len(buf) < layout.size:
        buf = buf + b"\x00" * (layout.size - len(buf))
    fields = {}
    for n, fi in layout.fields.items():
        fields[n] = _read_field_value(frida, cache, buf, addr, fi,
                                      depth, depth + 1, limit)
    return {"type": type_name, "fields": fields}


def _read_field_value(frida, cache, buf: bytes, base_addr: int,
                      fi: FieldInfo, depth: int, max_depth: int,
                      limit: int):
    """Read one field, container/pointer-aware. ``base_addr`` is the address
    of the struct whose bytes are in ``buf`` (so inline fields resolve to
    correct absolute addresses)."""
    chunk = buf[fi.offset:fi.offset + fi.size]
    if len(chunk) < fi.size:
        return {"_truncated": True}

    if fi.kind in (K_INT, K_UINT, K_ENUM, K_FLOAT, K_BOOL, K_CHAR) or fi.bit_length:
        return _scalar_value(fi, chunk)

    field_addr = base_addr + fi.offset
    provider = cache.load_type_layout if cache else None

    if fi.kind == K_POINTER:
        ptr = int.from_bytes(chunk, "little")
        if ptr == 0:
            return {"_kind": "pointer", "_type": fi.type_name + "*",
                    "_address": "0x0", "_null": True}
        pkind = classify_type(fi.type_name)
        if pkind in _CONTAINERS:
            return _summarize_container(frida, cache, fi.type_name, ptr)
        if pkind == "string":
            s = read_msvc_string(frida, ptr)
            return s if s is not None else {"_kind": "string",
                                            "_address": hex(ptr)}
        return {"_kind": "pointer", "_type": fi.type_name + "*",
                "_address": hex(ptr)}

    if fi.kind == K_STRUCT:
        skind = classify_type(fi.type_name)
        if skind in _CONTAINERS:
            # inline container: address is the field's address within parent
            return _summarize_container(frida, cache, fi.type_name, field_addr)
        if skind == "string":
            s = read_msvc_string(frida, field_addr)
            return s if s is not None else {"_kind": "string",
                                            "_address": hex(field_addr)}
        if depth >= max_depth or provider is None:
            return {"_type": fi.type_name, "_inline": True}
        sub = provider(fi.type_name)
        if sub is None:
            return {"_type": fi.type_name, "_inline": True,
                    "_note": "layout unavailable"}
        result = {"_type": fi.type_name}
        for n, sfi in sub.fields.items():
            result[n] = _read_field_value(frida, cache, chunk, field_addr,
                                          sfi, depth + 1, max_depth, limit)
        return result

    if fi.kind == K_ARRAY:
        return _read_array_field(frida, cache, chunk, fi, field_addr,
                                 depth, max_depth, limit)

    return chunk.hex()


def _read_array_field(frida, cache, chunk: bytes, fi: FieldInfo,
                      field_addr: int, depth: int, max_depth: int,
                      limit: int):
    if fi.element_size <= 0 or fi.element_count <= 0:
        return chunk.hex()
    shown = min(fi.element_count, limit)
    elems = []
    etype = fi.element_type
    ek = classify_type(etype) if etype else fi.element_kind
    for i in range(shown):
        piece = chunk[i * fi.element_size:(i + 1) * fi.element_size]
        if fi.element_kind in (K_INT, K_UINT, K_ENUM):
            elems.append(int.from_bytes(piece, "little",
                          signed=(fi.element_kind != K_UINT)))
        elif fi.element_kind == K_POINTER:
            elems.append(hex(int.from_bytes(piece, "little")))
        elif fi.element_kind == K_FLOAT:
            try:
                elems.append(struct.unpack(
                    "<f" if fi.element_size == 4 else "<d", piece)[0])
            except struct.error:
                elems.append(None)
        else:
            sub = cache.load_type_layout(etype) if (cache and etype) else None
            if sub is not None:
                try:
                    elems.append(interpret(piece, sub, cache.load_type_layout,
                                           depth + 1, max_depth))
                except Exception:
                    elems.append(piece.hex())
            else:
                elems.append(piece.hex())
    if fi.element_kind == K_CHAR:   # char[] → C string
        s = bytearray()
        for b in (e if isinstance(e, int) else 0 for e in elems):
            if b == 0:
                break
            s.append(b if 0x20 <= b < 0x7f else 0x2e)
        return s.decode("latin-1")
    return {"_kind": "array", "_type": etype or fi.element_kind,
            "_address": hex(field_addr),
            "_count": fi.element_count, "_shown": shown,
            "_elements": elems}


def _render_terminal(frida, cache, node: dict, path: str,
                     depth: int, limit: int) -> dict:
    kind = node["kind"]
    addr = node["addr"]
    tname = node.get("type", "")

    if kind == "scalar":
        if "value" in node:           # field scalar resolved during walk
            return {"path": path, "address": hex(addr), "value": node["value"]}
        fi = node.get("fi")
        size = fi.element_size if fi else 8
        buf = frida.read_bytes(addr, size)
        if buf is None:
            return {"path": path, "address": hex(addr), "_error": "read failed"}
        return {"path": path, "address": hex(addr),
                "value": buf.hex() if not fi else _scalar_value(fi, buf)}

    if kind == "string":
        return {"path": path, "address": hex(addr),
                "value": read_msvc_string(frida, addr)}

    if kind in _CONTAINERS:
        count = _read_container_count(frida, cache, tname, addr)
        return {"path": path, "kind": kind, "type": tname,
                "address": hex(addr),
                "count": count if count is not None else "?"}

    if kind == "array":
        fi = node["fi"]
        rendered = _read_array_field(frida, cache,
                                     frida.read_bytes(addr, fi.size) or b"",
                                     fi, addr, depth, depth + 2, limit)
        return {"path": path, "address": hex(addr), **rendered}

    if kind in ("struct", "pointer"):
        body = _read_struct_node(frida, cache, tname, addr, depth, limit)
        return {"path": path, "address": hex(addr), **body}

    return {"path": path, "address": hex(addr),
            "_note": f"unsupported kind {kind}"}


# ------------------------------------------------------------------ #
# Public entry points (read / count / contains)                      #
# ------------------------------------------------------------------ #

def read_entry(frida, cache, type_name: str = "", address="", path: str = "",
               expr: str = "", depth: int = 1, limit: int = 10) -> dict:
    """Read a typed root, optionally drilling via ``path``/``expr``."""
    if not frida or not getattr(frida, "available", False):
        return {"_error": "Frida backend not available"}
    target = _resolve_target(type_name, address, path, expr)
    if target is None:
        return {"_error": "provide either expr='((Type*)addr)->field' or "
                          "type_name + address"}
    tname, addr, p = target

    if p:
        node = _walk_segments(frida, cache, tname, addr, p)
        if "_error" in node:
            return node
        return _render_terminal(frida, cache, node, p, depth, limit)

    # top-level struct read
    provider = cache.load_type_layout if cache else None
    if provider is None:
        return {"_error": "no layout provider (symbol cache not built?)"}
    body = _read_struct_node(frida, cache, tname, addr, depth, limit)
    if "_error" in body:
        return body
    return {"type": tname, "address": hex(addr), **body}


def count_entry(frida, cache, type_name: str = "", address="",
                path: str = "", expr: str = "") -> dict:
    """O(1) element count of the container at ``path``/``expr``."""
    if not frida or not getattr(frida, "available", False):
        return {"_error": "Frida backend not available"}
    target = _resolve_target(type_name, address, path, expr)
    if target is None:
        return {"_error": "provide either expr or type_name + address"}
    tname, addr, p = target
    node = _navigate_to_container(frida, cache, tname, addr, p)
    if "_error" in node:
        return node
    count = _read_container_count(frida, cache, node["type"], node["addr"])
    return {"container": node["type"], "address": hex(node["addr"]),
            "count": count if count is not None else "?",
            "method": "layout_read", "source": "frida"}


def contains_entry(frida, cache, type_name: str = "", address="",
                   path: str = "", expr: str = "", key: str = "") -> dict:
    """Whether ``key`` exists in the container at ``path``/``expr``."""
    if not frida or not getattr(frida, "available", False):
        return {"_error": "Frida backend not available"}
    target = _resolve_target(type_name, address, path, expr)
    if target is None:
        return {"_error": "provide either expr or type_name + address"}
    tname, addr, p = target
    node = _navigate_to_container(frida, cache, tname, addr, p)
    if "_error" in node:
        return node
    exists = _locate_element(frida, cache, node["type"], node["addr"],
                             node["kind"], key) is not None
    return {"container": node["type"], "address": hex(node["addr"]),
            "key": key, "exists": exists, "source": "frida"}
