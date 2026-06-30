"""The ``read_memory`` tool — raw memory reading via Frida.

Reads a block of raw memory from the target process and returns hex bytes
with optional typed parsing. Uses Frida's Memory.read* (non-interrupting,
sub-ms).
"""

from __future__ import annotations

import json
import struct


# Unit size for each format
_UNIT_SIZE = {
    "byte":  1,
    "word":  2,
    "dword": 4,
    "qword": 8,
    "hex":   1,
}


def _unit_tokens(raw: bytes, unit: int) -> list[str]:
    """Group raw bytes into hex tokens of ``unit`` bytes, rendered as the
    little-endian integer value."""
    tokens = []
    for i in range(0, len(raw), unit):
        chunk = raw[i:i + unit]
        if len(chunk) < unit:
            chunk = chunk + b"\x00" * (unit - len(chunk))
        tokens.append(f"{int.from_bytes(chunk, 'little'):0{unit * 2}x}")
    return tokens


def _bytes_to_ascii(raw: bytes) -> str:
    """ASCII column: printable char, else '.'."""
    return "".join(chr(x) if 0x20 <= x < 0x7f else "." for x in raw)


def _quick_parse(raw: bytes) -> dict:
    """First-unit typed interpretations (int32/uint32/int64/pointer/float32)."""
    quick = {}
    if len(raw) >= 4:
        quick["int32"] = struct.unpack_from("<i", raw, 0)[0]
        quick["uint32"] = struct.unpack_from("<I", raw, 0)[0]
    if len(raw) >= 8:
        quick["int64"] = struct.unpack_from("<q", raw, 0)[0]
        quick["pointer"] = hex(struct.unpack_from("<Q", raw, 0)[0])
    if len(raw) >= 4:
        quick["float32"] = struct.unpack_from("<f", raw, 0)[0]
    return quick


def _build_from_bytes(addr: str, size: int, fmt_key: str, raw: bytes,
                      parse_as: str | None) -> dict:
    """Build the structured read_memory response from raw bytes (the Frida path)."""
    unit = _UNIT_SIZE.get(fmt_key, 1)
    result = {
        "address": addr,
        "size": size,
        "format": fmt_key,
        "data": " ".join(_unit_tokens(raw, unit)),
        "ascii": _bytes_to_ascii(raw) or None,
        "source": "frida",
    }
    parsed: dict = {}
    if parse_as and raw:
        parsed = _parse_typed(raw, parse_as)
    if not parsed and fmt_key in ("hex", "byte") and raw:
        parsed = _quick_parse(raw)
    if parsed:
        result["parsed"] = parsed
    return result


def read_memory(ctl, cfg, address: str, size: int = 64,
                format: str = "hex", parse_as: str | None = None) -> str:
    """Read raw memory at a given address via Frida.

    Args:
        address: Hex address to read from, e.g. "0x7ff6a3b20048"
        size: Number of BYTES to read (default 64). Max 1024.
        format: Display format: "hex" (default), "byte", "word", "dword", "qword".
        parse_as: Optional type hint: "int8/16/32/64", "uint8/16/32/64",
                  "float32/64", "pointer".
    """
    if not address.strip():
        return json.dumps({"error": "empty address"}, ensure_ascii=False)

    if size <= 0:
        size = 64
    if size > 1024:
        size = 1024

    fmt_key = format.lower().strip()
    if fmt_key not in _UNIT_SIZE:
        fmt_key = "hex"
    unit = _UNIT_SIZE[fmt_key]

    addr = address.strip().replace("`", "")
    if not addr.startswith("0x") and not addr.startswith("0X"):
        addr = f"0x{addr}"

    frida = getattr(ctl, "frida", None)
    if frida is None or not frida.ensure():
        return json.dumps(
            {"error": "Frida backend not available — read_memory requires "
             "Frida. Check startup stderr."},
            ensure_ascii=False)

    try:
        addr_int = int(addr, 16)
    except ValueError:
        return json.dumps(
            {"error": f"invalid address: {addr}"},
            ensure_ascii=False)

    raw_bytes = frida.read_bytes(addr_int, size)
    if raw_bytes is None:
        return json.dumps(
            {"error": "failed to read memory (address may be invalid or "
             "unmapped)", "address": addr, "size": size},
            ensure_ascii=False, indent=2)

    result = {
        "address": addr,
        "size": size,
        "format": fmt_key,
        "data": " ".join(_unit_tokens(raw_bytes, unit)),
        "ascii": _bytes_to_ascii(raw_bytes) or None,
        "source": "frida",
    }

    parsed: dict = {}
    if parse_as and raw_bytes:
        parsed = _parse_typed(raw_bytes, parse_as)
    if not parsed and fmt_key in ("hex", "byte") and raw_bytes:
        parsed = _quick_parse(raw_bytes)
    if parsed:
        result["parsed"] = parsed

    return json.dumps(result, ensure_ascii=False, indent=2)


def _parse_typed(raw_bytes: bytes, parse_as: str) -> dict:
    """Interpret the first few bytes as a specific type."""
    mapping = {
        "int8":    ("<b", 1),
        "uint8":   ("<B", 1),
        "int16":   ("<h", 2),
        "uint16":  ("<H", 2),
        "int32":   ("<i", 4),
        "uint32":  ("<I", 4),
        "int64":   ("<q", 8),
        "uint64":  ("<Q", 8),
        "float32": ("<f", 4),
        "float64": ("<d", 8),
        "pointer": ("<Q", 8),
    }
    info = mapping.get(parse_as)
    if not info:
        return {"error": f"unknown parse_as type: {parse_as}"}
    fmt, needed = info
    if len(raw_bytes) < needed:
        return {"error": f"need {needed} bytes for {parse_as}, got {len(raw_bytes)}"}
    value = struct.unpack_from(fmt, raw_bytes, 0)[0]
    if parse_as == "pointer":
        return {parse_as: hex(value)}
    if parse_as in ("float32", "float64"):
        return {parse_as: value}
    return {parse_as: value}
