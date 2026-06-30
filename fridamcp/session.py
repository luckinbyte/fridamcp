"""Lightweight resource container for the MCP session.

Holds the Frida backend and the DbgHelp symbol cache.
All tools read memory via Frida and resolve symbols via the cache.
"""

from __future__ import annotations


class SessionController:
    def __init__(self, cfg):
        self.cfg = cfg
        # Symbol cache (built once at startup; None until then / on failure).
        self.symbol_cache = None
        # Frida backend (attached at startup; None if unavailable).
        self.frida = None
        # Memoized module list text.
        self._modules_text: str | None = None

    def is_alive(self) -> bool:
        """Always True while the MCP server is running."""
        return True

    def detach(self) -> None:
        """Tear down the Frida backend so the target keeps running."""
        fb = self.frida
        if fb is not None:
            try:
                fb.detach()
            except Exception:
                pass
        self.frida = None
