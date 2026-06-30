"""Rendering utilities for fridamcp output."""

from __future__ import annotations

import json
import re

_INT_RE = re.compile(r"-?0x[0-9a-fA-F]+|-?\d+")


def parse_int(text: str):
    """Extract the first integer (hex or decimal) from text, or None."""
    m = _INT_RE.search(text)
    if not m:
        return None
    tok = m.group(0)
    return int(tok, 16) if tok.lower().startswith("0x") else int(tok)
