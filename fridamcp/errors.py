"""Error types and classification for fridamcp."""

from __future__ import annotations

from typing import Optional


class QueryError(Exception):
    """A user-facing error in a tool call (bad expression, read-only violation).

    The ``message`` is returned verbatim to the MCP client as the tool result.
    """

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


# Substrings in output that indicate the expression itself failed.
_ERROR_MARKERS = (
    "syntax error",
    "could not be evaluated",
    "couldn't resolve",
    "unable to evaluate",
    "no symbolic information",
    "cannot find",
    "is not a member",
    "operator not found",
)


def classify(raw: str) -> Optional[str]:
    """Return a short human note if output looks like an expression error."""
    low = raw.lower()
    for marker in _ERROR_MARKERS:
        if marker in low:
            return f"the target could not resolve the expression ({marker.strip()})"
    return None


def looks_like_error(raw: str) -> bool:
    """True if output is an error/no-such-member diagnostic rather than a value."""
    if not raw:
        return False
    low = raw.lower()
    if "error" in low:
        return True
    return any(marker in low for marker in _ERROR_MARKERS)
