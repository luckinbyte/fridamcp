"""Frida-backed, non-interrupting memory reader + reliable function caller.

This is the heart of the Frida hybrid path. It injects a tiny JS agent
(``frida-agent`` / gum) into the target process and talks to it over RPC.

* **Raw memory reads without breaking the target.** Frida ``Memory.read*`` is a
  plain cross-process read: sub-millisecond and the target never stops.

* **Calling functions in the target.** ``NativeFunction`` runs the callee on the
  target's own thread/context, so the static-init guard is already set and it
  just returns — no crash. This is the reliable way to resolve a singleton (call
  ``instance()``) and, with a ``/Ob0`` build, to call real out-of-line STL
  methods (``size()``/``find()``/``operator[]``).

Design
------
* Lazily attaches on first use (``ensure()``) and stays attached for the
  session; ``available`` reports readiness. On any failure it silently disables
  itself.
* **Never raises into the caller.** Every method returns ``None`` on error; the
  tools treat ``None`` as "Frida path unavailable".
* Address/offset inputs accept ``int`` or hex string; pointer-width reads are
  arch-correct (``Memory.readPointer`` matches the agent's bitness, which
  matches the target).
* Attached as ``ctl.frida`` on the controller (mirroring ``ctl.symbol_cache``),
  so tools reach it via ``getattr(ctl, "frida", None)``.

Read-only by nature for the read methods; ``call_function`` runs target code and
is gated by the ``--frida-calls`` opt-in at the tool layer.
"""

from __future__ import annotations

import threading
from typing import Optional

__all__ = ["FridaBackend"]


# The injected agent. Kept tiny and defensive: every entry catches and returns
# ``null`` (read failed) / ``{error}`` (call failed) so a bad address or a
# NativeFunction fault never tears down the agent or the MCP server.
#
# Marshalling notes (frida-python):
#   * ``read`` returns an ArrayBuffer -> arrives in Python as ``bytes``.
#   * ``readU64``/``readPtr`` return a decimal/hex string (UInt64/NativePointer
#     are not JSON-safe); Python parses them.
#   * ``readU32`` returns a plain JS number.
#   * ``call`` coerces pointer args via ``ptr()`` and stringifies pointer/int64
#     returns so they survive the JSON RPC.
#
# Fridra 17 API note: the global ``Memory.readByteArray``/``readU32``/... helpers
# were removed; reads go through the NativePointer methods (``ptr(a).read*``).
_AGENT_JS = r"""
"use strict";
rpc.exports = {
  ping: function () { return true; },

  read: function (addr, size) {
    try {
      return ptr(addr).readByteArray(size | 0);
    } catch (e) { return null; }
  },

  readU32: function (addr) {
    try { return ptr(addr).readU32(); } catch (e) { return null; }
  },

  readU64: function (addr) {
    try { return ptr(addr).readU64().toString(); } catch (e) { return null; }
  },

  readPtr: function (addr) {
    try { return ptr(addr).readPointer().toString(); } catch (e) { return null; }
  },

  ptrSize: function () {
    try { return Process.pointerSize; } catch (e) { return null; }
  },

  call: function (addr, retType, argTypes, args, abi) {
    try {
      var opts = abi ? { abi: abi } : undefined;
      var fn = new NativeFunction(ptr(addr), retType, argTypes, opts);
      var real = (args || []).map(function (a, i) {
        var t = argTypes ? argTypes[i] : null;
        if (t === "pointer" || t === "size_t" || t === "ssize_t") {
          return ptr(a);
        }
        return a;
      });
      var rv = fn.apply(null, real);
      if (retType === "pointer") {
        return rv ? rv.toString() : "0x0";
      } else if (retType === "uint64" || retType === "int64") {
        return rv ? rv.toString() : "0";
      } else if (retType === "void" || rv === undefined || rv === null) {
        return null;
      } else {
        return rv;
      }
    } catch (e) {
      return { error: String(e) };
    }
  }
};
"""


def _as_int(addr) -> int:
    """Coerce a hex string / int into an int. Accepts ``0x...`` and
    backtick grouping (``00000000`0000000c``)."""
    if isinstance(addr, int):
        return addr
    s = str(addr).strip().replace("`", "")
    return int(s, 16) if s.lower().startswith("0x") else int(s, 16)


class FridaBackend:
    """A live Frida session on the target process.

    Construct with the target ``pid``; call :meth:`ensure` (or any read/call,
    which call it implicitly) to attach. All public methods return ``None`` on
    any failure rather than raising, so callers can ``or``-fallback.
    """

    def __init__(self, pid: int):
        self._pid = int(pid)
        self._frida = None        # the `frida` module (imported lazily)
        self._session = None
        self._script = None
        self._healthy = False
        self._import_error: Optional[str] = None
        self._attach_error: Optional[str] = None
        self._ptr_size: Optional[int] = None
        self._lock = threading.RLock()

    # ---- lifecycle -----------------------------------------------------

    @property
    def available(self) -> bool:
        """True once the agent is loaded and responsive."""
        return self._healthy and self._script is not None

    def _ex(self):
        """The synchronous RPC accessor. Frida deprecated the implicit-sync
        ``script.exports`` (it warns and will go async); ``exports_sync`` is the
        explicit synchronous form our tool model needs. Falls back for older
        frida builds that predate it."""
        ex = getattr(self._script, "exports_sync", None)
        if ex is None:
            ex = self._script.exports
        return ex

    @property
    def pid(self) -> int:
        return self._pid

    @property
    def disabled_reason(self) -> Optional[str]:
        """Why Frida is unavailable, for diagnostics. None if healthy."""
        if self._healthy:
            return None
        if self._import_error is not None:
            return f"frida not importable: {self._import_error}"
        if self._attach_error is not None:
            return f"frida attach failed: {self._attach_error}"
        if self._session is None:
            return "frida not attached (ensure() not called or failed)"
        return "frida session lost"

    def ensure(self) -> bool:
        """Attach to the pid and load the agent. Idempotent. Returns True once
        the agent answers ``ping``. Safe to call repeatedly; never raises."""
        with self._lock:
            if self._healthy:
                return True
            if self._import_error is not None:
                return False
            if self._frida is None:
                try:
                    import frida as _frida  # noqa: F401  (kept for reuse)
                except ImportError as exc:
                    self._import_error = str(exc)
                    return False
                self._frida = _frida
            # Clean up stale session/script before re-attaching.
            # If _on_detached fired, the old session is dead but still set;
            # attempting frida.attach() again with a live session causes
            # "session already attached" errors.
            if self._script is not None:
                try:
                    self._script.unload()
                except Exception:
                    pass
                self._script = None
            if self._session is not None:
                try:
                    self._session.detach()
                except Exception:
                    pass
                self._session = None
            self._attach_error = None  # clear stale error before retry
            try:
                self._session = self._frida.attach(self._pid)

                def _on_detached(_reason=None, *_a):
                    self._healthy = False

                try:
                    self._session.on("detached", _on_detached)
                except Exception:
                    pass  # older frida: no detach signal; not fatal
                self._script = self._session.create_script(_AGENT_JS)
                self._script.load()
                self._healthy = bool(self._ex().ping())
            except Exception as exc:
                # Anything here (permission, pid gone, inject blocked, bitness
                # mismatch) just disables us; the caller gets None. We
                # capture the real error so disabled_reason can surface it —
                # otherwise attach failures are impossible to diagnose.
                self._attach_error = f"{type(exc).__name__}: {exc}"
                self._healthy = False
                self._session = None
                self._script = None
                return False
            return self._healthy

    def detach(self) -> None:
        """Unload the agent and detach from the target. Best-effort."""
        with self._lock:
            self._healthy = False
            if self._script is not None:
                try:
                    self._script.unload()
                except Exception:
                    pass
                self._script = None
            if self._session is not None:
                try:
                    self._session.detach()
                except Exception:
                    pass
                self._session = None

    # ---- raw reads -----------------------------------------------------

    def read_bytes(self, addr, size: int) -> Optional[bytes]:
        """Read ``size`` bytes at ``addr``. Returns ``bytes`` or None."""
        if not self.ensure():
            return None
        try:
            data = self._ex().read(_as_int(addr), int(size))
        except Exception:
            self._healthy = False
            return None
        if data is None:
            return None
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        try:  # defensive: accept anything buffer-like
            return bytes(data)
        except Exception:
            return None

    def read_u32(self, addr) -> Optional[int]:
        if not self.ensure():
            return None
        try:
            v = self._ex().read_u32(_as_int(addr))
        except Exception:
            self._healthy = False
            return None
        return None if v is None else int(v)

    def read_u64(self, addr) -> Optional[int]:
        if not self.ensure():
            return None
        try:
            v = self._ex().read_u64(_as_int(addr))
        except Exception:
            self._healthy = False
            return None
        if v is None:
            return None
        try:
            return int(v, 0) if isinstance(v, str) else int(v)
        except ValueError:
            return None

    def read_pointer(self, addr) -> Optional[int]:
        """Read a pointer-width value at ``addr`` (arch-correct: 4 bytes on an
        x86 target, 8 on x64). Returns the value as an unsigned int, or None."""
        if not self.ensure():
            return None
        try:
            v = self._ex().read_ptr(_as_int(addr))
        except Exception:
            self._healthy = False
            return None
        if v is None:
            return None
        try:
            return int(v, 0) if isinstance(v, str) else int(v)
        except ValueError:
            return None

    def pointer_size(self) -> Optional[int]:
        """Target pointer width in bytes (4 on x86, 8 on x64), reported by the
        injected agent (``Process.pointerSize``). Cached after the first
        successful call. Returns None if Frida is unavailable."""
        if self._ptr_size is not None:
            return self._ptr_size
        if not self.ensure():
            return None
        try:
            v = self._ex().ptr_size()
        except Exception:
            return None
        if v in (4, 8):
            self._ptr_size = int(v)
            return self._ptr_size
        return None

    # ---- function calls ------------------------------------------------

    def call_function(self, addr, ret_type: str, args=None,
                      arg_types=None, abi: Optional[str] = None,
                      timeout: Optional[float] = 10.0):
        """Call a native function at ``addr`` and return its result.

        Args:
            addr: function address (int or hex string).
            ret_type: frida type string: ``"pointer"``, ``"uint64"``,
                ``"int"``, ``"uint32"``, ``"void"``, etc.
            args: positional args; ints, or hex strings for pointers.
            arg_types: frida type string per arg (e.g. ``["pointer"]``). Used
                to coerce pointer args via ``ptr()``. Length must match args.
            abi: optional calling convention, e.g. ``"thiscall"`` for an x86
                C++ member function (``this`` in ECx). Omit for the platform
                default (x64: ``this`` is just the first arg).
            timeout: cap in seconds. NativeFunction runs the callee on the
                agent's own thread; if the callee blocks (deadlock, a not-yet-
                constructed singleton's init, a held lock) the call would hang
                forever. The cap bounds it: on expiry the call is abandoned,
                the session is marked unhealthy, and None is returned. Pass
                ``timeout=0`` (or None) to disable — not recommended.

        Returns the result as an int (pointer/uint64/int all normalize to int),
        or ``None`` on any failure (including timeout). Callers gated by
        ``--frida-calls``."""
        if not self.ensure():
            return None
        args = list(args or [])
        arg_types = list(arg_types or [])
        target = _as_int(addr)

        box: dict = {}

        def _worker():
            try:
                box["rv"] = self._ex().call(
                    target, ret_type, arg_types, args, abi)
            except Exception as exc:  # noqa: BLE001
                box["err"] = exc

        if not timeout:
            _worker()
        else:
            t = threading.Thread(target=_worker, name="frida-call", daemon=True)
            t.start()
            t.join(timeout)
            if t.is_alive():
                # The callee didn't return — the agent thread is stuck in it.
                # Poison the session so callers stop using it; a later ensure()
                # re-attaches fresh. The stuck worker is a daemon and dies with
                # the process. (Best-effort: don't block here on detach.)
                self._healthy = False
                return None
        if box.get("err") is not None:
            self._healthy = False
            return None
        rv = box.get("rv")
        if isinstance(rv, dict) and "error" in rv:
            return None
        if rv is None:
            return None
        if isinstance(rv, str):
            try:
                return int(rv, 0)
            except ValueError:
                return None
        try:
            return int(rv)
        except (TypeError, ValueError):
            return rv
