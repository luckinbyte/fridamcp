"""Typed struct reading: PDB layouts (DbgHelp) + Frida memory reads.

A :class:`TypeLayout` (extracted from the PDB via DbgHelp — **no debugger**)
maps each field to its byte offset + read kind; :func:`render_struct` then
reads the bytes via Frida and interprets them. No debugger, no break/resume,
no target interruption.

The interpretation logic (this module) is pure Python and unit-testable: feed it
a :class:`TypeLayout` and a ``bytes`` buffer and it renders the fields. The
DbgHelp plumbing that *produces* a TypeLayout from a real PDB lives in
``symbol_cache._WinDbg`` (Windows-only, validated against the target's PDB).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field as dc_field
from typing import Optional

__all__ = ["FieldInfo", "TypeLayout", "render_struct", "interpret",
           "resolve_field", "resolve_field_offset"]


# Field "read kinds" — how a field's bytes are interpreted.
K_INT = "int"
K_UINT = "uint"
K_FLOAT = "float"
K_BOOL = "bool"
K_CHAR = "char"
K_POINTER = "pointer"
K_STRUCT = "struct"        # inline (by-value) nested struct
K_ARRAY = "array"
K_ENUM = "enum"
K_OPAQUE = "opaque"        # unknown/unsupported — show raw hex


@dataclass
class FieldInfo:
    """One field of a struct: where it lives and how to read it."""
    name: str
    offset: int                 # byte offset within the enclosing struct
    size: int                   # total byte size (authoritative — from the PDB)
    kind: str                   # a K_* constant
    type_name: str = ""         # struct: nested type name; pointer: pointee type
    is_signed: bool = True      # int/enum
    element_kind: str = ""      # array: element kind
    element_size: int = 0       # array: element byte size
    element_count: int = 0      # array: number of elements
    element_type: str = ""      # array: element type name (struct elements)
    bit_position: int = 0
    bit_length: int = 0         # >0 => bitfield


@dataclass
class TypeLayout:
    """A struct's full field layout, ready for offset-based reading."""
    name: str
    size: int
    fields: dict = dc_field(default_factory=dict)   # name -> FieldInfo


def interpret(buf: bytes, layout: TypeLayout, layout_provider=None,
              depth: int = 1, max_depth: int = 4) -> dict:
    """Render ``layout``'s fields from a raw ``bytes`` buffer of the struct.

    Inline (by-value) nested structs are read straight from the buffer (no extra
    memory read); pointer fields show the pointer value (deref only when a
    ``layout_provider`` is given and depth allows). Pure function — no Frida.

    Args:
        buf: the struct's bytes (at least ``layout.size`` long).
        layout: the TypeLayout describing the fields.
        layout_provider: optional ``type_name -> TypeLayout|None`` for recursing
            into nested structs and dereferencing pointers.
        depth: current nesting depth (start at 1).
        max_depth: stop recursing past this depth.
    """
    out: dict = {}
    for name, fi in layout.fields.items():
        out[name] = _read_field(buf, fi, layout_provider, depth, max_depth)
    return out


def _read_field(buf, fi: FieldInfo, layout_provider, depth, max_depth):
    chunk = buf[fi.offset:fi.offset + fi.size]
    if len(chunk) < fi.size:
        return {"_truncated": True, "size": fi.size, "got": len(chunk)}

    if fi.bit_length:
        # bitfield: extract `bit_length` bits starting at bit_position from the
        # little-endian integer of `size` bytes.
        val = int.from_bytes(chunk, "little")
        val = (val >> fi.bit_position) & ((1 << fi.bit_length) - 1)
        if fi.kind in (K_INT, K_ENUM) and fi.is_signed:
            sign_bit = 1 << (fi.bit_length - 1)
            if val & sign_bit:
                val -= (1 << fi.bit_length)
        return val

    if fi.kind in (K_INT, K_UINT, K_ENUM):
        return int.from_bytes(chunk, "little", signed=(fi.kind != K_UINT and fi.is_signed))
    if fi.kind == K_FLOAT:
        try:
            return struct.unpack("<f" if fi.size == 4 else "<d", chunk)[0]
        except struct.error:
            return None
    if fi.kind == K_BOOL:
        return any(b != 0 for b in chunk)
    if fi.kind == K_CHAR:
        return chunk[0]
    if fi.kind == K_POINTER:
        return hex(int.from_bytes(chunk, "little"))
    if fi.kind == K_ARRAY:
        return _read_array(chunk, fi, layout_provider, depth, max_depth)
    if fi.kind == K_STRUCT:
        if depth >= max_depth or layout_provider is None:
            return {"_type": fi.type_name, "_inline": True}
        sub = layout_provider(fi.type_name)
        if sub is None:
            return {"_type": fi.type_name, "_inline": True, "_note": "layout unavailable"}
        return {"_type": fi.type_name,
                **interpret(chunk[:sub.size], sub, layout_provider, depth + 1, max_depth)}
    # opaque / unknown
    return chunk.hex()


def _read_array(chunk, fi, layout_provider, depth, max_depth):
    if fi.element_size <= 0 or fi.element_count <= 0:
        return chunk.hex()
    elems = []
    for i in range(fi.element_count):
        piece = chunk[i * fi.element_size:(i + 1) * fi.element_size]
        if fi.element_kind in (K_INT, K_UINT, K_ENUM):
            elems.append(int.from_bytes(
                piece, "little",
                signed=(fi.element_kind != K_UINT)))
        elif fi.element_kind == K_POINTER:
            elems.append(hex(int.from_bytes(piece, "little")))
        elif fi.element_kind == K_CHAR:
            # render char arrays as a C string when they look like one
            elems.append(piece[0])
        elif fi.element_kind == K_FLOAT:
            try:
                elems.append(struct.unpack(
                    "<f" if fi.element_size == 4 else "<d", piece)[0])
            except struct.error:
                elems.append(None)
        else:
            elems.append(piece.hex())
    # char[] -> join into a string (stop at first NUL) for friendliness
    if fi.element_kind == K_CHAR:
        s = bytearray()
        for b in elems:
            if b == 0:
                break
            s.append(b if 0x20 <= b < 0x7f else 0x2e)
        return s.decode("latin-1")
    return elems


def resolve_field(layout_provider, type_name: str, dotted_path: str):
    """Walk a dotted member path (e.g. ``"_List._Mypair._Myval2._Mysize"``)
    within ``type_name``, returning ``(cumulative_offset, terminal_FieldInfo)``
    — or ``(None, None)`` if any hop is missing or a non-terminal hop is not an
    inline struct. Used for STL internal-field reads (e.g. an unordered_map's
    ``_Mysize`` count) and by the ``layout`` tool to report a path's offset."""
    parts = [p for p in dotted_path.split(".") if p]
    if not parts:
        return 0, None
    layout = layout_provider(type_name) if layout_provider else None
    if layout is None:
        return None, None
    offset = 0
    cur = layout
    fi = None
    for i, part in enumerate(parts):
        fi = cur.fields.get(part)
        if fi is None:
            return None, None
        offset += fi.offset
        if i == len(parts) - 1:
            return offset, fi
        if fi.kind != K_STRUCT or not fi.type_name:
            return None, None
        nxt = layout_provider(fi.type_name)
        if nxt is None:
            return None, None
        cur = nxt
    return offset, fi


def resolve_field_offset(layout_provider, type_name: str,
                         dotted_path: str) -> Optional[int]:
    """Cumulative byte offset of a dotted member path within ``type_name``.
    Thin wrapper over :func:`resolve_field`; returns the offset, or None if any
    hop is missing or not an inline struct."""
    offset, _ = resolve_field(layout_provider, type_name, dotted_path)
    return offset


def render_struct(frida, layout_provider, type_name: str, address: int,
                  depth: int = 1, max_depth: int = 4,
                  fields: Optional[list] = None) -> Optional[dict]:
    """Read a struct at ``address`` via Frida and render its fields.

    Args:
        frida: a FridaBackend (uses ``read_bytes``).
        layout_provider: ``type_name -> TypeLayout|None`` (usually
            ``cache.load_type_layout``).
        type_name: the C++ type (e.g. ``"GateApp::CGateEntityManager"``).
        address: struct instance address.
        depth: how deep to recurse into nested structs (default 1).
        max_depth: hard recursion cap.
        fields: optional field names to include (filter).
    Returns a dict ``{"type", "address", "size", "fields"}`` (fields filtered),
    or ``None`` if the layout is unavailable.
    """
    layout = layout_provider(type_name) if layout_provider else None
    if layout is None:
        return None
    size = max(layout.size, 1)
    buf = frida.read_bytes(address, size)
    if buf is None:
        return {"type": type_name, "address": hex(address), "size": layout.size,
                "error": "Frida read failed (invalid address or agent gone)"}
    if len(buf) < size:
        buf = buf + b"\x00" * (size - len(buf))
    rendered = interpret(buf, layout, layout_provider, depth, max_depth)
    if fields:
        wanted = {f for f in fields}
        rendered = {k: v for k, v in rendered.items()
                    if k in wanted or any(k.startswith(f + ".") for f in fields)}
    return {"type": type_name, "address": hex(address), "size": layout.size,
            "fields": rendered, "source": "frida"}
