"""Symbol cache — a name→address index built once at startup so symbol lookups
are O(1) microseconds instead of 15–40 second scans.

The problem this solves
-----------------------
DbgHelp's ``x`` command (and the ``ln`` nearest-symbol lookup) are *scans*,
not index lookups: DbgHelp has no name→address hash, so even an exact
``x GateApp!CGateEntityManager::instance`` walks all ~2.68M symbols and takes
15–40s. But reading registers / PEB / known-address memory is sub-millisecond.

The fix
-------
DbgHelp's one fast enumeration API is ``SymEnumSymbols``. We call it once per
module (after loading the module's PDB with ``SymLoadModuleEx``) and pour every
symbol into Python dicts:

  * ``lookup(name)``  → dict probe (undecorated, then decorated key)
  * ``search(pat)``   → in-memory wildcard/substring scan (replaces ``x``)
  * ``nearest(addr)`` → ``bisect`` on a sorted address array (replaces ``ln``)

Build cost is one-time (enumerate modules via ``psapi`` + load PDBs + enum
symbols, ~30–60s for a huge PDB); every subsequent lookup is microseconds.

Design notes
------------
* The in-memory index (``SymbolEntry``/``SymbolCache`` algorithm methods) is
  pure Python and needs **no** ctypes — so it is unit-testable anywhere.
* The ctypes/DbgHelp plumbing lives in ``_WinDbg``, lazily created inside
  ``build()`` only on Windows. ``build()`` is the only method that touches it.
* Read-only: nothing here writes target memory. On any build failure it sets
  ``build_error`` and leaves ``built=False``.
"""

from __future__ import annotations

import bisect
import fnmatch
import os
import re
import sys
import threading

__all__ = ["SymbolCache", "SymbolEntry", "SymbolCacheError"]


class SymbolCacheError(Exception):
    """Raised when the cache cannot be built (missing DbgHelp, can't open the
    target, timeout)."""


# SymTagEnum subset (from DbgHelp) — makes results human-readable.
_SYM_TAG_NAMES = {
    0: "null", 1: "exe", 2: "compiland", 5: "function", 7: "data",
    9: "label", 10: "public", 11: "udt", 12: "base_type", 13: "typedef",
}


def _tag_name(tag: int) -> str:
    return _SYM_TAG_NAMES.get(int(tag), f"tag{int(tag)}")


def _parse_addr(value) -> int | None:
    """Parse a hex/decimal address (str or int) → int, or None. Tolerates
    backtick grouping (``00000000`0000000c``) and an optional 0x prefix."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    s = str(value).strip().replace("`", "")
    if not s:
        return None
    neg = s.startswith("-")
    if neg:
        s = s[1:]
    try:
        n = int(s, 16) if s.lower().startswith("0x") else (
            int(s, 16) if _all_hex(s) else int(s))
    except ValueError:
        return None
    return -n if neg else n


def _all_hex(s: str) -> bool:
    """True if a bare (no 0x) token is hex — i.e. contains an a-f digit. Used to
    decide whether a token like ``7ff6`` is hex or decimal."""
    return any(c in "abcdefABCDEF" for c in s) and all(
        c in "0123456789abcdefABCDEF" for c in s)


def _harvest_class_alias(display: str):
    """Extract a ``(bare, qualified)`` class-name alias from a demangled symbol
    name, so a later bare-name UDT lookup can be resolved without a full scan.

    From ``'NS::Class::member'`` (a method or static data member of a
    namespace-qualified class) returns ``('Class', 'NS::Class')``. Returns
    ``None`` for anything that is not an unambiguous namespaced class member:
    template names (contain ``<``), scopeless symbols, global-namespace
    classes (``'Class::member'`` — bare already matches), or junk tails
    (parens/spaces). Pure function — no ctypes, unit-testable anywhere."""
    if not display or "<" in display or "::" not in display:
        return None
    scope = display[:display.rfind("::")]
    if "::" not in scope:          # 'Class::member' — global ns, bare already works
        return None
    bare = scope.rsplit("::", 1)[-1]
    if not bare or "<" in bare or " " in bare or "(" in bare:
        return None
    return bare, scope


class SymbolEntry:
    """One symbol: address + size + owning module + tag + names."""

    __slots__ = ("address", "size", "module", "tag", "name", "undecorated")

    def __init__(self, address: int, size: int = 0, module: str = "",
                 tag: int = 0, name: str = "", undecorated: str = ""):
        self.address = int(address)
        self.size = int(size or 0)
        self.module = module or ""
        self.tag = int(tag or 0)
        self.name = name or ""                 # raw name from DbgHelp
        self.undecorated = undecorated or ""   # UnDecorateSymbolName result

    @property
    def display_name(self) -> str:
        """The name a caller almost always wants: undecorated if we have one,
        else the raw name."""
        return self.undecorated or self.name

    def to_dict(self, with_offset: int | None = None) -> dict:
        d = {
            "address": hex(self.address),
            "size": self.size,
            "type": _tag_name(self.tag),
            "module": self.module,
            "name": self.display_name,
        }
        if with_offset is not None:
            d["offset"] = with_offset
        return d

    def __repr__(self) -> str:
        return (f"<SymbolEntry {self.display_name} @ {hex(self.address)} "
                f"[{self.module}] {self.size}B { _tag_name(self.tag)}>")


class SymbolCache:
    """In-memory symbol index. Build once with :meth:`build`, then query."""

    def __init__(self):
        self._lock = threading.RLock()
        # name (undecorated-or-raw) → entry, for exact lookup
        self._by_name: dict[str, SymbolEntry] = {}
        # raw/decorated name → entry, second lookup tier
        self._by_decorated: dict[str, SymbolEntry] = {}
        # every distinct entry (for address sort + search dedup)
        self._entries: list[SymbolEntry] = []
        self._modules: list[dict] = []
        # type layout cache: type_name → {field_name: byte_offset} (flat, legacy)
        self._type_layouts: dict[str, dict[str, int]] = {}
        # rich layouts (DbgHelp-extracted): type_name → TypeLayout
        self._rich_layouts: dict = {}
        # bare class name → {qualified names}, harvested from demangled symbol
        # names at build time so a bare-name type lookup can be resolved.
        self._class_aliases: dict[str, set[str]] = {}
        # live DbgHelp session kept after build() for lazy type extraction.
        self._windbg = None
        self._symbol_path = None
        # address-indexed views (built by finalize())
        self._sorted: list[SymbolEntry] | None = None
        self._addr_keys: list[int] | None = None
        self.built: bool = False
        self.build_error: str | None = None
        self.symbol_count: int = 0

    # ------------------------------------------------------------------ #
    # Population (used by build() and directly by unit tests)            #
    # ------------------------------------------------------------------ #

    def add_symbol(self, name: str, address: int, size: int = 0,
                   module: str = "", tag: int = 0,
                   undecorated: str | None = None,
                   decorated: str | None = None) -> SymbolEntry:
        """Register one symbol. ``name`` is the raw DbgHelp name; pass
        ``undecorated``/``decorated`` to control the lookup keys explicitly.
        Safe to call before :meth:`finalize`."""
        if not name and not undecorated and not decorated:
            return SymbolEntry(address, size, module, tag)
        undec = undecorated if undecorated is not None else name
        entry = SymbolEntry(address, size, module, tag,
                            name=name, undecorated=undec)
        alias = _harvest_class_alias(undec)   # bare<->qualified (may be None)
        with self._lock:
            if undec:
                self._by_name.setdefault(undec, entry)
            # raw/decorated key: the literal DbgHelp string (e.g. ?inst@C@@…)
            raw = decorated if decorated is not None else name
            if raw and raw != undec:
                self._by_decorated.setdefault(raw, entry)
            elif raw and raw not in self._by_name:
                # plain (non-decorated) C name: also reachable via decorated map
                self._by_decorated.setdefault(raw, entry)
            self._entries.append(entry)
            self.symbol_count = len(self._entries)
            self._sorted = None  # invalidate; rebuilt lazily
            if alias is not None:
                self._class_aliases.setdefault(alias[0], set()).add(alias[1])
        return entry

    def add_module(self, name: str, base: int, size: int, path: str = "") -> dict:
        info = {"name": name, "base": int(base), "size": int(size), "path": path}
        with self._lock:
            self._modules.append(info)
        return info

    def put_type_layout(self, type_name: str, layout: dict[str, int]) -> None:
        """Cache a struct's {field: byte_offset} map.
        Lets read/read_pointer_chain skip re-extraction on repeat queries
        for the same type."""
        with self._lock:
            self._type_layouts[type_name] = dict(layout)

    def field_offset(self, type_name: str, field: str) -> int | None:
        with self._lock:
            layout = self._type_layouts.get(type_name)
        if layout is None:
            return None
        return layout.get(field)

    def get_type_layout(self, type_name: str) -> dict[str, int] | None:
        with self._lock:
            return dict(self._type_layouts.get(type_name)) if type_name in self._type_layouts else None

    def has_type_layout(self, type_name: str) -> bool:
        with self._lock:
            return type_name in self._type_layouts

    # ---- rich (DbgHelp) layouts: typed reads ----------------------------

    def load_type_layout(self, type_name: str):
        """Return a :class:`TypeLayout` for ``type_name``, extracting it from
        the PDB via DbgHelp on first use and caching it. No debugger.

        Returns None if no DbgHelp session is available (build() not run or not
        on Windows) or the type isn't found in any loaded module. A bare class
        name (e.g. ``CGateEntityManager``) is resolved through the class-alias
        index when the exact name misses, so namespaced types can be looked up
        without their full qualifier."""
        with self._lock:
            cached = self._rich_layouts.get(type_name)
        if cached is not None:
            return cached
        win = self._windbg
        if win is None or getattr(win, "_handle", None) is None:
            return None
        found = self._find_type_with_aliases(win, type_name)
        if not found:
            return None
        mod_base, type_id = found
        try:
            layout = win.extract_layout(mod_base, type_id)
        except Exception:
            return None
        if layout is None:
            return None
        with self._lock:
            self._rich_layouts[type_name] = layout
            # also populate the flat {field: offset} cache for legacy callers.
            self._type_layouts[type_name] = {
                n: fi.offset for n, fi in layout.fields.items()}
        return layout

    def _find_type_with_aliases(self, win, type_name: str):
        """Locate a UDT via ``win.find_type`` (``SymGetTypeFromName``).

        Tries the name as-is first; on a miss, if it is a BARE class name (no
        ``::``), resolves it through the class-alias index built at cache time
        (e.g. ``CGateEntityManager`` → ``GateApp::CGateEntityManager``) and
        retries each candidate. Returns ``(mod_base, type_id)`` or ``None``.
        Qualified names skip the alias step — it only helps bare names."""
        try:
            found = win.find_type(type_name)
        except Exception:
            found = None
        if found:
            return found
        if not type_name or "::" in type_name:
            return None  # already qualified (or empty) — aliases can't help
        with self._lock:
            candidates = list(self._class_aliases.get(type_name, ()))
        for qname in candidates:
            try:
                found = win.find_type(qname)
            except Exception:
                continue
            if found:
                return found
        return None

    def rich_layout(self, type_name: str):
        """Cached rich layout only (no extraction). None if not yet loaded."""
        with self._lock:
            return self._rich_layouts.get(type_name)

    def close(self) -> None:
        """Release the kept DbgHelp session (type-extraction session)."""
        with self._lock:
            win = self._windbg
            self._windbg = None
        if win is not None:
            try:
                win.end()
            except Exception:
                pass

    # ------------------------------------------------------------------ #
    # Finalize: build the address-sorted view                            #
    # ------------------------------------------------------------------ #

    def finalize(self) -> None:
        with self._lock:
            self._entries.sort(key=lambda e: e.address)
            self._sorted = self._entries
            self._addr_keys = [e.address for e in self._entries]
            self.built = True

    def _ensure_sorted(self) -> None:
        if self._sorted is None or self._addr_keys is None:
            with self._lock:
                if self._sorted is None or self._addr_keys is None:
                    self._entries.sort(key=lambda e: e.address)
                    self._sorted = self._entries
                    self._addr_keys = [e.address for e in self._entries]

    # ------------------------------------------------------------------ #
    # Queries                                                            #
    # ------------------------------------------------------------------ #

    def lookup(self, name: str) -> dict | None:
        """Exact name → {address,size,type,module,name}. Tries the undecorated
        key first, then the raw/decorated key. Returns None if not found."""
        if not self._by_name and not self._by_decorated:
            return None
        key = name.strip()
        with self._lock:
            e = self._by_name.get(key)
            if e is None:
                e = self._by_decorated.get(key)
        return e.to_dict() if e is not None else None

    def search(self, pattern: str, module: str = "",
               limit: int = 200, symbol_type: str = "") -> list[dict]:
        """In-memory wildcard/substring search.

        * ``*X*`` / ``X*`` / ``*X`` / exact → fast plain-string test
          (C-level ``in``/startswith/endswith, case-insensitive).
        * Complex patterns (``?``, or ``*`` in the middle) → regex fallback.

        ``module`` (optional) restricts to one module.
        ``symbol_type``: ``"data"`` → only data symbols (SymTagData = 7,
          includes globals, static locals), ``"function"`` → only functions
          (SymTagFunction = 5), ``""`` (default) → all. Useful to find the
          backing data symbol of a singleton without being flooded by function
          symbols that share the same name.

        This is an O(N) scan over the whole index — a hash table can only do
        EXACT lookups in O(1), never substring/wildcard. Plain-string tests
        (no regex) keep the scan cheap; for exact names use :meth:`lookup`."""
        if not self._entries:
            return []
        pat = pattern.strip()
        mod = module.strip().lower() if module else ""
        matcher = self._build_matcher(pat)
        # SymTag filter: tag 7 = Data, tag 5 = Function.
        tag_filter: set[int] | None = None
        if symbol_type:
            t = symbol_type.strip().lower()
            if t == "data":
                tag_filter = {7}
            elif t == "function":
                tag_filter = {5}

        seen: set[int] = set()
        results: list[SymbolEntry] = []
        with self._lock:
            for e in self._entries:
                if mod and e.module.lower() != mod:
                    continue
                if tag_filter is not None and e.tag not in tag_filter:
                    continue
                if matcher(e.display_name):
                    if e.address in seen:
                        continue
                    seen.add(e.address)
                    results.append(e)
                    if len(results) >= limit:
                        break
        results.sort(key=lambda e: e.address)
        return [e.to_dict() for e in results]

    @staticmethod
    def _build_matcher(pat: str):
        """Return a ``name -> bool`` predicate for ``pat``.

        Common shapes (single leading/trailing/both ``*``, or no wildcard) use
        plain C-level string ops instead of a regex — regex per name over
        millions of symbols is ~3-4x slower. Complex shapes (``?`` or an
        interior ``*``) fall back to fnmatch regex. Matching is case-insensitive
        (case-insensitive matching)."""
        if pat == "*" or pat == "":
            return lambda name: True
        if "?" in pat or pat.count("*") > 2:
            rx = re.compile(fnmatch.translate(pat), re.IGNORECASE)
            return lambda name: rx.fullmatch(name) is not None

        body = pat.replace("*", "")
        body_l = body.lower()

        # *X*  (substring)
        if pat.startswith("*") and pat.endswith("*"):
            return lambda name: body_l in name.lower()
        # X*   (prefix)
        if pat.endswith("*"):
            return lambda name: name.lower().startswith(body_l)
        # *X   (suffix)
        if pat.startswith("*"):
            return lambda name: name.lower().endswith(body_l)
        # X*Y  (one interior *) -> regex
        if "*" in pat:
            rx = re.compile(fnmatch.translate(pat), re.IGNORECASE)
            return lambda name: rx.fullmatch(name) is not None
        # no wildcard -> substring (contains), matching the old regex.search
        # behaviour. Exact-name callers normally hit O(1) lookup() first.
        return lambda name: body_l in name.lower()

    def nearest(self, address) -> dict | None:
        """Find the symbol whose address is ≤ ``address``.
        Returns {address, name, module, size, type, offset} or None."""
        addr = _parse_addr(address)
        if addr is None or not self._entries:
            return None
        self._ensure_sorted()
        i = bisect.bisect_right(self._addr_keys, addr) - 1
        if i < 0:
            # address is below the lowest symbol; report the lowest anyway
            i = 0
        e = self._sorted[i]
        offset = addr - e.address
        return e.to_dict(with_offset=offset)

    def modules(self) -> list[dict]:
        """Module list gathered during build()."""
        with self._lock:
            return [dict(m) for m in self._modules]

    # ------------------------------------------------------------------ #
    # Build (DbgHelp / psapi — Windows only)                             #
    # ------------------------------------------------------------------ #

    def build(self, pid: int, symbol_path: str | None = None,
              progress=None, module_filter=None, deadline=None) -> None:
        """Enumerate every module of process ``pid``, load its PDB and pour all
        symbols into the index. Idempotent-ish: clears any prior data first.

        Args:
            pid: target process id.
            symbol_path: DbgHelp search path (e.g. ``srv*C:\\symbols``). If
                None, DbgHelp uses the default (``_NT_SYMBOL_PATH`` env).
            progress: optional ``callback(index, total, module_name, count)``
                invoked once per module so the caller can print progress.
            module_filter: optional predicate ``name -> bool``; only modules
                whose name passes are loaded (use to load just GateApp).
            deadline: optional ``time.monotonic()`` instant after which the
                build aborts (cooperatively, between modules) by raising.

        Raises ``SymbolCacheError`` on failure (no DbgHelp, can't open target,
        nothing loaded)."""
        if sys.platform != "win32":
            raise SymbolCacheError("symbol cache build requires Windows")
        try:
            win = _WinDbg()
        except SymbolCacheError:
            raise

        # Reset state.
        with self._lock:
            self._by_name.clear()
            self._by_decorated.clear()
            self._entries.clear()
            self._modules.clear()
            self._class_aliases.clear()
            self._sorted = None
            self._addr_keys = None
            self.built = False
            self.build_error = None

        try:
            modules = win.list_modules(pid)
        except SymbolCacheError:
            raise
        except OSError as exc:
            raise SymbolCacheError(f"could not enumerate modules of pid {pid}: {exc}") from exc

        if not modules:
            raise SymbolCacheError(f"pid {pid} has no loadable modules")

        win.begin(symbol_path)
        try:
            total = len(modules)
            for idx, mod in enumerate(modules):
                if deadline is not None:
                    import time as _time
                    if _time.monotonic() > deadline:
                        raise SymbolCacheError(
                            "cache build exceeded the configured timeout")
                mname = mod["name"]
                if module_filter is not None and not module_filter(mname):
                    continue
                if progress is not None:
                    try:
                        progress(idx, total, mname, self.symbol_count)
                    except Exception:
                        pass
                self.add_module(mname, mod["base"], mod["size"], mod["path"])
                undec = win.undecorate  # reuse the bound DbgHelp session
                count = win.enum_module(
                    mod["base"], mod["size"], mod["path"], mname,
                    lambda nm, ad, sz, tg, mn: self._ingest(
                        nm, ad, sz, tg, mn, undec),
                    keep_loaded=True)
                if progress is not None:
                    try:
                        progress(idx + 1, total, mname, self.symbol_count)
                    except Exception:
                        pass
        except BaseException:
            try:
                win.end()
            except Exception:
                pass
            raise

        if self.symbol_count == 0:
            try:
                win.end()
            except Exception:
                pass
            raise SymbolCacheError(
                "no symbols enumerated — PDBs may be missing or the symbol "
                "path is wrong. Set symbol_path (srv*C:\\symbols) and ensure "
                "PDBs are available.")
        self.finalize()
        # Keep the DbgHelp session + loaded PDBs alive so load_type_layout() can
        # extract struct layouts lazily (the typed-read path). Freed in close().
        if self._windbg is not None:
            try:
                self._windbg.end()
            except Exception:
                pass
        self._windbg = win
        self._symbol_path = symbol_path

    def _ingest(self, name: str, address: int, size: int, tag: int,
                mod_name: str, undecorate=None) -> None:
        """Callback target for ``_WinDbg.enum_module``: undecorate and store."""
        if not name:
            return
        undec = ""
        decorated = name
        if name[0] == "?" and undecorate is not None:  # MSVC decorated name
            undec = undecorate(name)
        # Some exports/publics arrive already plain.
        self.add_symbol(name=name, address=address, size=size,
                        module=mod_name, tag=tag,
                        undecorated=undec or name, decorated=decorated)


# ====================================================================== #
# DbgHelp / psapi plumbing (Windows-only, lazily bound)                  #
# ====================================================================== #

# DbgHelp option flags.
_SYMOPT_UNDNAME = 0x0002
_SYMOPT_DEFERRED_LOADS = 0x0004
_SYMOPT_LOAD_LINES = 0x0010
_SYMOPT_NO_PROMPTS = 0x00080000
_MAX_SYM_NAME = 2048
_UNDNAME_NAME_ONLY = 0x1000

# psapi EnumProcessModulesEx filter.
_LIST_MODULES_ALL = 0x03

# ---- DbgHelp type-info (SymGetTypeInfo) --------------------------------
# IMAGEHLP_SYMBOL_TYPE_INFO enum — selects what SymGetTypeInfo returns.
# (Values must match the DbgHelp enum exactly; offset/count were once
# mis-counted here and silently returned 0 children — do not renumber.)
_TI_GET_SYMTAG = 0          # DWORD  — the SymTagEnum value of the type
_TI_GET_SYMNAME = 1         # WCHAR* — type name (LocalAlloc'd; caller frees)
_TI_GET_LENGTH = 2          # ULONG64 — byte size
_TI_GET_TYPE = 3            # DWORD  — referenced type id (pointer/array/typedef)
_TI_GET_TYPEID = 4          # DWORD  — type id
_TI_GET_BASETYPE = 5        # DWORD  — BasicType enum (for base types)
_TI_GET_ARRAYINDEXTYPEID = 6
_TI_FINDCHILDREN = 7        # TI_FINDCHILDREN_PARAMS* — child type ids
_TI_GET_DATAKIND = 8
_TI_GET_ADDRESSOFFSET = 9
_TI_GET_OFFSET = 10         # DWORD  — byte offset of a data field
_TI_GET_VALUE = 11
_TI_GET_COUNT = 12          # DWORD  — array element count
_TI_GET_CHILDRENCOUNT = 13  # DWORD  — number of children
_TI_GET_BITPOSITION = 14    # DWORD  — bitfield bit position

# SymTagEnum (the values DbgHelp actually reports).
_SYMTAG_DATA = 7
_SYMTAG_UDT = 11
_SYMTAG_ENUM = 12
_SYMTAG_POINTER = 14
_SYMTAG_ARRAY = 15
_SYMTAG_BASETYPE = 16
_SYMTAG_TYPEDEF = 17
_SYMTAG_BASECLASS = 18

# BasicType (TI_GET_BASETYPE).
_BT_CHAR = 2
_BT_WCHAR = 3
_BT_INT = 6
_BT_UINT = 7
_BT_FLOAT = 8
_BT_BOOL = 10
_BT_LONG = 11
_BT_ULONG = 12

# Set FRIDAMCP_TYPE_DEBUG=1 to log DbgHelp type-layout extraction to stderr — the
# fastest way to see why a struct's fields come back empty (tag, child count,
# each child's kind/name/offset).
_TYPE_DEBUG = bool(os.environ.get("FRIDAMCP_TYPE_DEBUG"))


def _tlog(msg: str) -> None:
    if _TYPE_DEBUG:
        sys.stderr.write(f"[type] {msg}\n")
        sys.stderr.flush()


class _WinDbg:
    """Lazy ctypes bindings for dbghelp.dll + psapi.dll + kernel32. Built once
    per :meth:`SymbolCache.build`. All DbgHelp calls use a pseudo process handle
    (:c:func:`GetCurrentProcess`) as the context token — DbgHelp only parses the
    PE/PDB off disk; it never touches the target's memory, so no real attach is
    needed. Module base/size come from the *target* process so emitted addresses
    are real target virtual addresses."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self._ctypes = ctypes
        self._wintypes = wintypes
        try:
            self.dbg = ctypes.WinDLL("dbghelp", use_last_error=True)
            self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            self.psapi = ctypes.WinDLL("psapi", use_last_error=True)
        except OSError as exc:  # pragma: no cover - non-Windows path guarded earlier
            raise SymbolCacheError(f"could not load DbgHelp/psapi: {exc}") from exc

        c = ctypes
        WT = wintypes
        c_ulonglong = c.c_uint64

        # ---- structures -------------------------------------------------
        class SYMBOL_INFO(c.Structure):
            _fields_ = [
                ("SizeOfStruct", WT.ULONG),
                ("TypeIndex", WT.ULONG),
                ("Reserved", c_ulonglong * 2),
                ("Index", WT.ULONG),
                ("Size", WT.ULONG),
                ("ModBase", c_ulonglong),
                ("Flags", WT.ULONG),
                ("Value", c_ulonglong),
                ("Address", c_ulonglong),
                ("Register", WT.ULONG),
                ("Scope", WT.ULONG),
                ("Tag", WT.ULONG),
                ("NameLen", WT.ULONG),
                ("MaxNameLen", WT.ULONG),
                ("Name", c.c_char * 1),  # variable-length; read via string_at
            ]

        class MODULEINFO(c.Structure):
            _fields_ = [
                ("lpBaseOfDll", c.c_void_p),
                ("SizeOfImage", WT.DWORD),
                ("EntryPoint", c.c_void_p),
            ]

        self._SYMBOL_INFO = SYMBOL_INFO
        self._MODULEINFO = MODULEINFO
        self._name_offset = SYMBOL_INFO.Name.offset

        # BOOL CALLBACK(PSYMBOL_INFO, ULONG SymbolSize, PVOID UserContext)
        self._CBTYPE = c.WINFUNCTYPE(
            WT.BOOL, c.POINTER(SYMBOL_INFO), WT.ULONG, c.c_void_p)

        # ---- dbghelp prototypes ----------------------------------------
        self.dbg.SymSetOptions.argtypes = [WT.DWORD]
        self.dbg.SymSetOptions.restype = WT.DWORD
        self.dbg.SymInitialize.argtypes = [WT.HANDLE, c.c_char_p, WT.BOOL]
        self.dbg.SymInitialize.restype = WT.BOOL
        self.dbg.SymCleanup.argtypes = [WT.HANDLE]
        self.dbg.SymCleanup.restype = WT.BOOL
        self.dbg.SymSetSearchPathW.argtypes = [WT.HANDLE, WT.LPCWSTR]
        self.dbg.SymSetSearchPathW.restype = WT.BOOL
        self.dbg.SymLoadModuleExW.argtypes = [
            WT.HANDLE, WT.HANDLE, WT.LPCWSTR, WT.LPCWSTR,
            c_ulonglong, WT.DWORD, c.c_void_p, WT.DWORD]
        self.dbg.SymLoadModuleExW.restype = c_ulonglong
        self.dbg.SymUnloadModule64.argtypes = [WT.HANDLE, c_ulonglong]
        self.dbg.SymUnloadModule64.restype = WT.BOOL
        self.dbg.SymEnumSymbols.argtypes = [
            WT.HANDLE, c_ulonglong, c.c_char_p, self._CBTYPE, c.c_void_p]
        self.dbg.SymEnumSymbols.restype = WT.BOOL
        self.dbg.UnDecorateSymbolName.argtypes = [
            c.c_char_p, c.c_char_p, WT.DWORD, WT.DWORD]
        self.dbg.UnDecorateSymbolName.restype = WT.DWORD
        # Type-layout extraction (read/read_pointer_chain).
        # SymGetTypeFromName: ANSI form reuses our SYMBOL_INFO struct (Name as
        # c_char). ModBase must be the module that owns the type.
        self.dbg.SymGetTypeFromName.argtypes = [
            WT.HANDLE, c_ulonglong, c.c_char_p, c.c_void_p]
        self.dbg.SymGetTypeFromName.restype = WT.BOOL
        # SymGetTypeInfo: polymorphic — `pinfo` points at a DWORD / ULONG64 /
        # WCHAR* / TI_FINDCHILDREN_PARAMS depending on `kind`.
        self.dbg.SymGetTypeInfo.argtypes = [
            WT.HANDLE, c_ulonglong, WT.ULONG, WT.ULONG, c.c_void_p]
        self.dbg.SymGetTypeInfo.restype = WT.BOOL

        # ---- kernel32 / psapi prototypes -------------------------------
        self.k32.OpenProcess.argtypes = [WT.DWORD, WT.BOOL, WT.DWORD]
        self.k32.OpenProcess.restype = WT.HANDLE
        self.k32.CloseHandle.argtypes = [WT.HANDLE]
        self.k32.CloseHandle.restype = WT.BOOL
        self.k32.GetCurrentProcess.argtypes = []
        self.k32.GetCurrentProcess.restype = WT.HANDLE
        # LocalFree frees the WCHAR* that SymGetTypeInfo allocates for names.
        self.k32.LocalFree.argtypes = [c.c_void_p]
        self.k32.LocalFree.restype = c.c_void_p

        self.psapi.EnumProcessModulesEx.argtypes = [
            WT.HANDLE, c.POINTER(WT.HMODULE), WT.DWORD,
            c.POINTER(WT.DWORD), WT.DWORD]
        self.psapi.EnumProcessModulesEx.restype = WT.BOOL
        self.psapi.GetModuleFileNameExW.argtypes = [
            WT.HANDLE, WT.HMODULE, WT.LPWSTR, WT.DWORD]
        self.psapi.GetModuleFileNameExW.restype = WT.DWORD
        self.psapi.GetModuleInformation.argtypes = [
            WT.HANDLE, WT.HMODULE, c.POINTER(MODULEINFO), WT.DWORD]
        self.psapi.GetModuleInformation.restype = WT.BOOL

        self._handle = None  # set in begin()
        self._loaded_bases = []  # module bases with a loaded PDB (for find_type)

    # ---- module enumeration of the TARGET process ----------------------

    def list_modules(self, pid: int) -> list[dict]:
        c = self._ctypes
        WT = self._wintypes
        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        hProc = self.k32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not hProc:
            err = c.get_last_error()
            raise SymbolCacheError(
                f"OpenProcess(pid={pid}) failed (err={err}). The target may be "
                "elevated/protected, or the process is gone.")
        try:
            return self._enum_modules(hProc)
        finally:
            self.k32.CloseHandle(hProc)

    def _enum_modules(self, hProc) -> list[dict]:
        c = self._ctypes
        WT = self._wintypes
        # Two-pass: query needed size, then allocate.
        needed = WT.DWORD(0)
        arr = (WT.HMODULE * 1024)()
        ok = self.psapi.EnumProcessModulesEx(
            hProc, arr, c.sizeof(arr), c.byref(needed), _LIST_MODULES_ALL)
        if not ok:
            raise SymbolCacheError(
                f"EnumProcessModulesEx failed (err={c.get_last_error()})")
        count = needed.value // c.sizeof(WT.HMODULE)
        if count > len(arr):
            arr = (WT.HMODULE * count)()
            ok = self.psapi.EnumProcessModulesEx(
                hProc, arr, c.sizeof(arr), c.byref(needed), _LIST_MODULES_ALL)
            if not ok:
                raise SymbolCacheError("EnumProcessModulesEx (2nd) failed")
            count = needed.value // c.sizeof(WT.HMODULE)

        out = []
        name_buf = c.create_unicode_buffer(1024)
        for i in range(count):
            hmod = arr[i]
            if not hmod:
                continue
            n = self.psapi.GetModuleFileNameExW(hProc, hmod, name_buf, 1024)
            path = name_buf.value[:n] if n else ""
            info = self._MODULEINFO()
            ok2 = self.psapi.GetModuleInformation(hProc, hmod, c.byref(info),
                                                  c.sizeof(info))
            if not ok2:
                continue
            base = info.lpBaseOfDll or 0
            size = int(info.SizeOfImage)
            out.append({"name": _module_name_from_path(path),
                        "base": int(base), "size": size, "path": path})
        return out

    # ---- DbgHelp session ----------------------------------------------

    def begin(self, symbol_path: str | None) -> None:
        c = self._ctypes
        h = self.k32.GetCurrentProcess()
        # Immediate (non-deferred) loads, line info; we undecorate ourselves.
        opts = _SYMOPT_LOAD_LINES
        self.dbg.SymSetOptions(opts)
        if not self.dbg.SymInitialize(h, None, False):
            raise SymbolCacheError(
                f"SymInitialize failed (err={c.get_last_error()})")
        self._handle = h
        if symbol_path:
            self.dbg.SymSetSearchPathW(h, str(symbol_path))

    def end(self) -> None:
        if self._handle is not None:
            try:
                self.dbg.SymCleanup(self._handle)
            except Exception:
                pass
            self._handle = None

    def enum_module(self, base: int, size: int, path: str, mod_name: str,
                    ingest, keep_loaded: bool = False) -> int:
        """Load ``path``'s PDB at target ``base`` and enumerate its symbols,
        passing each (name, address, size, tag, mod_name) to ``ingest``.
        Returns the number of symbols enumerated. When ``keep_loaded`` is True
        the module is left loaded so later type-layout queries can use it."""
        c = self._ctypes
        h = self._handle
        if h is None or not path:
            return 0
        # SymLoadModuleExW returns the base; 0 == failure (or already loaded).
        loaded = self.dbg.SymLoadModuleExW(
            h, None, path, mod_name, int(base), int(size), None, 0)
        if not loaded:
            return 0
        if keep_loaded:
            self._loaded_bases.append(int(base))

        count = {"n": 0}
        name_offset = self._name_offset
        SYM = self._SYMBOL_INFO

        def cb(psym, sym_size, _ctx):
            try:
                si = psym.contents
                nlen = int(si.NameLen)
                if nlen <= 0:
                    return True  # continue
                ptr = c.cast(psym, c.c_void_p).value
                raw = c.string_at(ptr + name_offset, nlen)
                name = raw.decode("latin-1", "replace")
                addr = int(si.Address)
                sz = int(si.Size) or int(sym_size)
                tag = int(si.Tag)
                ingest(name, addr, sz, tag, mod_name)
                count["n"] += 1
            except Exception:
                # Never let a single bad symbol abort the whole enum.
                pass
            return True  # continue enumeration

        cb_ref = self._CBTYPE(cb)  # keep ref alive for the call duration
        self.dbg.SymEnumSymbols(h, int(base), None, cb_ref, None)
        if not keep_loaded:
            try:
                self.dbg.SymUnloadModule64(h, int(base))
            except Exception:
                pass
        return count["n"]

    # ---- helpers -------------------------------------------------------

    def undecorate(self, decorated: str) -> str:
        """Best-effort MSVC demangle via UnDecorateSymbolName (reuses this
        session's bound dbghelp). Returns '' on failure."""
        try:
            buf = self._ctypes.create_string_buffer(_MAX_SYM_NAME)
            n = self.dbg.UnDecorateSymbolName(
                decorated.encode("latin-1", "replace"), buf, _MAX_SYM_NAME,
                _UNDNAME_NAME_ONLY)
            if n > 0:
                return buf.raw[:n].decode("latin-1", "replace")
        except Exception:
            pass
        return ""

    # ---- type-layout extraction (read) ---------------------------

    def _ti_dword(self, mod_base, type_id, kind):
        """SymGetTypeInfo returning a DWORD (symtag/basetype/offset/count/...)."""
        c = self._ctypes
        out = c.c_uint32(0)
        ok = self.dbg.SymGetTypeInfo(
            self._handle, mod_base, int(type_id), kind, c.byref(out))
        return int(out.value) if ok else None

    def _ti_ulong64(self, mod_base, type_id, kind):
        c = self._ctypes
        out = c.c_uint64(0)
        ok = self.dbg.SymGetTypeInfo(
            self._handle, mod_base, int(type_id), kind, c.byref(out))
        return int(out.value) if ok else None

    def _ti_symname(self, mod_base, type_id):
        """SymGetTypeInfo returning a type/field name (WCHAR*, LocalAlloc'd)."""
        c = self._ctypes
        p = c.c_void_p()
        ok = self.dbg.SymGetTypeInfo(
            self._handle, mod_base, int(type_id), _TI_GET_SYMNAME, c.byref(p))
        if not ok or not p.value:
            return ""
        try:
            return c.wstring_at(p.value)
        except Exception:
            return ""
        finally:
            try:
                self.k32.LocalFree(p.value)
            except Exception:
                pass

    def _children(self, mod_base, type_id):
        """Return the list of child type ids for a UDT/enum (empty on failure)."""
        c = self._ctypes
        n = self._ti_dword(mod_base, type_id, _TI_GET_CHILDRENCOUNT)
        if not n:
            return []
        # TI_FINDCHILDREN_PARAMS: [Count, Start, ChildId...]. Allocate inline.
        arr = (c.c_uint32 * (2 + n))()
        arr[0] = n
        arr[1] = 0
        ok = self.dbg.SymGetTypeInfo(
            self._handle, mod_base, int(type_id), _TI_FINDCHILDREN, arr)
        if not ok:
            return []
        return [int(arr[2 + i]) for i in range(n)]

    def find_type(self, name: str):
        """Find a UDT by name. Returns (mod_base, type_id) or None. Tries every
        loaded module base via SymGetTypeFromName."""
        c = self._ctypes
        from .type_layout import TypeLayout  # noqa: F401 (kept for clarity)
        SYM = self._SYMBOL_INFO
        base_size = c.sizeof(SYM)
        buf = (c.c_char * (base_size + _MAX_SYM_NAME))()
        sym = c.cast(buf, c.POINTER(SYM)).contents
        sym.SizeOfStruct = base_size
        needle = name.encode("latin-1", "replace")
        for mb in self._loaded_bases:
            # Reset TypeIndex between attempts.
            try:
                sym.TypeIndex = 0
            except Exception:
                pass
            ok = self.dbg.SymGetTypeFromName(
                self._handle, int(mb), needle, c.byref(sym))
            if ok and int(sym.TypeIndex):
                return (int(mb), int(sym.TypeIndex))
        return None

    def _basictype_kind(self, bt, size):
        """Map a DbgHelp BasicType + size to a type_layout read kind."""
        from .type_layout import (K_INT, K_UINT, K_FLOAT, K_BOOL, K_CHAR)
        if bt in (_BT_INT, _BT_LONG):
            return K_INT, True
        if bt in (_BT_UINT, _BT_ULONG):
            return K_UINT, False
        if bt == _BT_FLOAT:
            return K_FLOAT, False
        if bt == _BT_BOOL:
            return K_BOOL, False
        if bt in (_BT_CHAR, _BT_WCHAR):
            return K_CHAR, False
        # Default: treat unknown base types as a signed int of that size.
        return K_INT, True

    def extract_layout(self, mod_base: int, type_id: int,
                       depth: int = 0, max_depth: int = 6) -> "TypeLayout":
        """Build a TypeLayout (field offsets + read kinds) for a UDT, recursing
        into nested struct field TYPES (one level per depth, capped). Pointer
        and array fields are described but not eagerly expanded."""
        from .type_layout import (TypeLayout, FieldInfo,
            K_POINTER, K_STRUCT, K_ARRAY, K_INT, K_UINT, K_ENUM, K_OPAQUE)
        tag = self._ti_dword(mod_base, type_id, _TI_GET_SYMTAG)
        length = self._ti_ulong64(mod_base, type_id, _TI_GET_LENGTH) or 0
        name = self._ti_symname(mod_base, type_id) or ""

        # Resolve typedefs/aliases to the underlying type id+tag.
        while tag == _SYMTAG_TYPEDEF:
            tid = self._ti_dword(mod_base, type_id, _TI_GET_TYPE)
            if not tid:
                break
            type_id = tid
            tag = self._ti_dword(mod_base, type_id, _TI_GET_SYMTAG)
            if not length:
                length = self._ti_ulong64(mod_base, type_id, _TI_GET_LENGTH) or 0

        layout = TypeLayout(name=name or f"type{type_id}", size=int(length),
                            fields={})

        if tag != _SYMTAG_UDT:
            _tlog(f"type_id={type_id} not a UDT (tag={tag}); no fields")
            return layout

        children = self._children(mod_base, type_id)
        _tlog(f"UDT {name!r} type_id={type_id} size={length} "
              f"children={len(children)} depth={depth}")
        for child in children:
            ctag = self._ti_dword(mod_base, child, _TI_GET_SYMTAG)
            cname = self._ti_symname(mod_base, child) or ""
            coff = self._ti_dword(mod_base, child, _TI_GET_OFFSET)
            _tlog(f"  child tid={child} tag={ctag} name={cname!r} off={coff}")
            if ctag == _SYMTAG_BASECLASS and depth < max_depth:
                # Inherited members: recurse into the base class, offsetting
                # each inherited field by the base subobject's position.
                base_off = coff or 0
                base_tid = self._ti_dword(mod_base, child, _TI_GET_TYPE)
                if base_tid:
                    bl = self.extract_layout(mod_base, base_tid,
                                             depth + 1, max_depth)
                    for bname, bfi in bl.fields.items():
                        layout.fields[bname] = FieldInfo(
                            bname, base_off + bfi.offset, bfi.size, bfi.kind,
                            type_name=bfi.type_name, is_signed=bfi.is_signed,
                            element_kind=bfi.element_kind,
                            element_size=bfi.element_size,
                            element_count=bfi.element_count,
                            element_type=bfi.element_type,
                            bit_position=bfi.bit_position,
                            bit_length=bfi.bit_length)
                continue
            if ctag != _SYMTAG_DATA:
                continue  # nested-type defs, methods, etc.
            fname = cname
            if not fname:
                continue
            foff = coff
            if foff is None:
                continue  # static / non-instance member
            # The field's TYPE id (resolve one typedef hop).
            ftid = self._ti_dword(mod_base, child, _TI_GET_TYPE)
            if not ftid:
                layout.fields[fname] = FieldInfo(
                    fname, int(foff), 0, K_OPAQUE)
                continue
            fi = self._describe_field(mod_base, ftid, fname, int(foff),
                                      depth, max_depth)
            layout.fields[fname] = fi
        _tlog(f"  -> {len(layout.fields)} field(s): {list(layout.fields)}")
        return layout

    def _describe_field(self, mod_base, type_id, name, offset,
                        depth, max_depth) -> "FieldInfo":
        from .type_layout import (FieldInfo,
            K_POINTER, K_STRUCT, K_ARRAY, K_INT, K_UINT, K_ENUM, K_OPAQUE)
        tag = self._ti_dword(mod_base, type_id, _TI_GET_SYMTAG)
        size = self._ti_ulong64(mod_base, type_id, _TI_GET_LENGTH) or 0
        # Follow a leading typedef.
        while tag == _SYMTAG_TYPEDEF:
            tid = self._ti_dword(mod_base, type_id, _TI_GET_TYPE)
            if not tid:
                break
            type_id = tid
            tag = self._ti_dword(mod_base, type_id, _TI_GET_SYMTAG)
            if not size:
                size = self._ti_ulong64(mod_base, type_id, _TI_GET_LENGTH) or 0

        if tag == _SYMTAG_POINTER:
            pointee = self._ti_dword(mod_base, type_id, _TI_GET_TYPE)
            pname = ""
            if pointee:
                pname = self._ti_symname(mod_base, pointee) or ""
            return FieldInfo(name, offset, int(size) or 8, K_POINTER,
                             type_name=pname)
        if tag == _SYMTAG_ARRAY:
            elt = self._ti_dword(mod_base, type_id, _TI_GET_TYPE) or 0
            count = self._ti_dword(mod_base, type_id, _TI_GET_COUNT) or 0
            elt_size = self._ti_ulong64(mod_base, elt, _TI_GET_LENGTH) if elt else 0
            ekind, esigned = (K_INT, True)
            if elt:
                etag = self._ti_dword(mod_base, elt, _TI_GET_SYMTAG)
                ebt = self._ti_dword(mod_base, elt, _TI_GET_BASETYPE)
                if etag == _SYMTAG_BASETYPE and ebt is not None:
                    ekind, esigned = self._basictype_kind(ebt, int(elt_size or 1))
            return FieldInfo(name, offset, int(size), K_ARRAY,
                             element_kind=ekind, element_size=int(elt_size or 0),
                             element_count=int(count), is_signed=esigned)
        if tag == _SYMTAG_UDT:
            tname = self._ti_symname(mod_base, type_id) or ""
            return FieldInfo(name, offset, int(size), K_STRUCT, type_name=tname)
        if tag == _SYMTAG_ENUM:
            return FieldInfo(name, offset, int(size) or 4, K_ENUM, is_signed=True)
        if tag == _SYMTAG_BASETYPE:
            bt = self._ti_dword(mod_base, type_id, _TI_GET_BASETYPE)
            kind, signed = self._basictype_kind(bt, int(size or 4))
            bitpos = self._ti_dword(mod_base, type_id, _TI_GET_BITPOSITION)
            # bitfield: size is the storage unit; real width comes from the
            # enclosing bitfield node — approximate by reading the whole unit.
            return FieldInfo(name, offset, int(size or 4), kind, is_signed=signed)
        return FieldInfo(name, offset, int(size), K_OPAQUE)



def _module_name_from_path(path: str) -> str:
    """GateApp.exe → GateApp (matches the ``module`` arg of symbol_query)."""
    if not path:
        return ""
    base = path.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if "." in base:
        base = base.rsplit(".", 1)[0]
    return base
