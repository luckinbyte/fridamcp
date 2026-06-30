"""Tests for the symbol cache layer.

Three layers:

1. **Pure-Python unit tests** (always run, no Windows/DbgHelp needed) — the
   in-memory index algorithms: parse_addr, lookup, wildcard/substring search,
   nearest-symbol bisect, and the type-layout cache.

2. **DbgHelp smoke test** (Windows only, skippable) — builds the cache against
   the *current* process via the real DbgHelp ctypes path and checks that
   symbols are enumerated and that lookup/search/nearest work on whatever was
   found. Does NOT need GateApp.exe or any specific PDB.

3. **Wiring tests** — symbol_query cache fast path + no-cache fallback,
   and config option parsing.

Run:  python tests/test_symbol_cache.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from fridamcp.symbol_cache import (SymbolCache, SymbolEntry, SymbolCacheError,
                                 _parse_addr, _module_name_from_path,
                                 _harvest_class_alias)
from fridamcp import symbol_search


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _toy_cache() -> SymbolCache:
    """A small hand-populated cache (no DbgHelp) covering all code paths."""
    c = SymbolCache()
    # MSVC-decorated data symbol, demangled to CGateEntity::instance
    c.add_symbol("?instance@CGateEntity@@...", 0x401000, 4, "GateApp", 7,
                 undecorated="CGateEntity::instance",
                 decorated="?instance@CGateEntity@@...")
    c.add_symbol("g_player", 0x405000, 4, "GateApp", 7,
                 undecorated="g_player", decorated="g_player")
    c.add_symbol("?Init@World@@...", 0x402000, 32, "GateApp", 5,
                 undecorated="World::Init", decorated="?Init@World@@...")
    c.add_symbol("CreateFileW", 0x77000000, 0, "KERNEL32", 10,
                 undecorated="CreateFileW", decorated="CreateFileW")
    c.finalize()
    return c


class FakeCtl:
    """Minimal controller stub carrying a symbol_cache."""

    def __init__(self, cache=None):
        self.symbol_cache = cache


# --------------------------------------------------------------------------- #
# Layer 1 — pure-Python unit tests
# --------------------------------------------------------------------------- #

def test_parse_addr():
    assert _parse_addr("0x7ff6a3b20000") == 0x7ff6a3b20000
    assert _parse_addr("7ff6") == 0x7ff6          # bare hex (contains a-f)
    assert _parse_addr("100") == 100              # decimal (no hex letters)
    assert _parse_addr("00000000`0000000c") == 0xc  # backtick grouping
    assert _parse_addr(1234) == 1234
    assert _parse_addr("0xff") == 255
    assert _parse_addr(None) is None
    assert _parse_addr("") is None
    assert _parse_addr("nope") is None
    print("  [ok] _parse_addr (hex/dec/backtick/handling)")


def test_module_name_from_path():
    assert _module_name_from_path(r"C:\app\GateApp.exe") == "GateApp"
    assert _module_name_from_path("ntdll.dll") == "ntdll"
    assert _module_name_from_path("/usr/lib/x.so") == "x"
    assert _module_name_from_path("") == ""
    print("  [ok] _module_name_from_path")


def test_lookup():
    c = _toy_cache()
    r = c.lookup("CGateEntity::instance")
    assert r and r["address"] == "0x401000" and r["module"] == "GateApp", r
    assert c.lookup("g_player")["address"] == "0x405000"
    # decorated (raw) key as second tier
    r2 = c.lookup("?instance@CGateEntity@@...")
    assert r2 and r2["address"] == "0x401000", r2
    assert c.lookup("does_not_exist") is None
    print("  [ok] lookup (undecorated + decorated tiers)")


def test_search():
    c = _toy_cache()
    # wildcard
    res = c.search("*instance*")
    assert [r["name"] for r in res] == ["CGateEntity::instance"], res
    # global wildcard across all modules
    assert len(c.search("*")) == 4
    # substring (no wildcard chars) is case-insensitive contains
    res = c.search("world", module="GateApp")
    assert len(res) == 1 and res[0]["name"] == "World::Init", res
    # module filter
    res = c.search("*", module="KERNEL32")
    assert [r["name"] for r in res] == ["CreateFileW"], res
    # limit
    assert len(c.search("*", limit=2)) == 2
    # miss
    assert c.search("ZZZNope*") == []
    print("  [ok] search (wildcard/substring/module/limit/miss)")


def test_nearest():
    c = _toy_cache()
    n = c.nearest(0x401050)
    assert n["name"] == "CGateEntity::instance" and n["offset"] == 0x50, n
    # exact address -> offset 0
    n = c.nearest("0x401000")
    assert n["offset"] == 0, n
    # between two symbols -> nearest lower
    n = c.nearest("0x404000")
    assert n["name"] == "World::Init" and n["offset"] == 0x2000, n
    # below the lowest symbol -> report the lowest
    n = c.nearest(0x100)
    assert n["name"] == "CGateEntity::instance", n
    print("  [ok] nearest (offset / exact / gap / below-lowest)")


def test_type_layout_cache():
    c = _toy_cache()
    assert not c.has_type_layout("CPlayer")
    c.put_type_layout("CPlayer", {"hp": 0x10, "name": 0x20})
    assert c.has_type_layout("CPlayer")
    assert c.field_offset("CPlayer", "hp") == 0x10
    assert c.field_offset("CPlayer", "nope") is None
    assert c.get_type_layout("CPlayer") == {"hp": 0x10, "name": 0x20}
    print("  [ok] type layout cache")


def test_class_alias_harvest():
    # namespaced class member -> (bare, qualified)
    assert _harvest_class_alias("GateApp::CGateEntityManager::instance") == \
        ("CGateEntityManager", "GateApp::CGateEntityManager")
    # nested namespace
    assert _harvest_class_alias("A::B::C::method") == ("C", "A::B::C")
    # static data member
    assert _harvest_class_alias("NS::Klass::g_inst") == ("Klass", "NS::Klass")
    # template -> None
    assert _harvest_class_alias("std::vector<int>::push_back") is None
    # global-namespace class (bare already matches) -> None
    assert _harvest_class_alias("Fixture::foo") is None
    # no scope -> None
    assert _harvest_class_alias("g_player") is None
    # empty -> None
    assert _harvest_class_alias("") is None
    # method-local static (parens in tail) -> None
    assert _harvest_class_alias("C::instance()::inst") is None
    print("  [ok] _harvest_class_alias (namespaced/template/global/junk)")


def test_class_alias_indexed_on_add_symbol():
    c = SymbolCache()
    c.add_symbol("?inst@K@NS@@...", 0x1000, 8, "GateApp", 7,
                 undecorated="NS::Klass::inst", decorated="?inst@K@NS@@...")
    c.add_symbol("?bar@K@NS@@...", 0x2000, 32, "GateApp", 5,
                 undecorated="NS::Klass::bar", decorated="?bar@K@NS@@...")
    # bare 'Klass' -> { 'NS::Klass' } (deduped across both members)
    assert c._class_aliases.get("Klass") == {"NS::Klass"}, c._class_aliases
    # a global-namespace class contributes no alias
    c.add_symbol("Fixture::foo", 0x3000, 4, "GateApp", 5,
                 undecorated="Fixture::foo", decorated="Fixture::foo")
    assert "Fixture" not in c._class_aliases
    print("  [ok] add_symbol populates class-alias index (dedup, skip global)")


def test_find_type_with_aliases_resolves_bare_name():
    """A bare name misses win.find_type but is resolved via the alias index;
    a qualified name skips the alias step entirely."""
    c = SymbolCache()
    c.add_symbol("?inst@M@NS@@...", 0x1000, 8, "GateApp", 7,
                 undecorated="NS::Manager::inst", decorated="?inst@M@NS@@...")

    class FakeWin:
        def __init__(self):
            self.calls = []

        def find_type(self, name):
            self.calls.append(name)
            return (0x7F0000, 999) if name == "NS::Manager" else None

    win = FakeWin()
    found = c._find_type_with_aliases(win, "Manager")
    assert found == (0x7F0000, 999), found
    assert win.calls == ["Manager", "NS::Manager"], win.calls  # bare tried first
    print("  [ok] bare name resolved through alias index")

    # qualified name that misses everywhere: alias path NOT consulted (no extra
    # find_type calls), even though 'Manager' has alias candidates.
    class FakeWinMiss:
        def __init__(self):
            self.calls = []

        def find_type(self, name):
            self.calls.append(name)
            return None

    win2 = FakeWinMiss()
    assert c._find_type_with_aliases(win2, "NS::Manager") is None
    assert win2.calls == ["NS::Manager"], win2.calls
    print("  [ok] qualified name skips alias resolution")


def test_describe_type_layout_and_path():
    """The `layout` tool: direct-field dump + dotted-path offset resolution,
    sourced from the type-layout cache (no DbgHelp, no memory read)."""
    from fridamcp.type_layout import TypeLayout, FieldInfo as F
    c = SymbolCache()
    c.finalize()                       # built=True so _get_cache accepts it
    val2 = TypeLayout("Val2", 24,
                      {"_Mysize": F("_Mysize", 16, 8, "uint", is_signed=False)})
    inner = TypeLayout("Inner", 8,
                       {"x": F("x", 0, 4, "int"), "y": F("y", 4, 4, "int")})
    root = TypeLayout("Mgr", 16, {
        "_map": F("_map", 0, 8, "struct", type_name="Val2"),
        "_inner": F("_inner", 8, 8, "struct", type_name="Inner"),
    })
    # Pre-seed the rich-layout cache so load_type_layout never hits DbgHelp.
    c._rich_layouts.update({"Mgr": root, "Val2": val2, "Inner": inner})
    ctl = FakeCtl(c)

    # no path -> direct fields with offsets/kinds/types
    r = json.loads(symbol_search.describe_type(ctl, None, "Mgr"))
    assert r["type"] == "Mgr" and r["size"] == 16, r
    by_name = {f["name"]: f for f in r["fields"]}
    assert set(by_name) == {"_map", "_inner"}, r
    assert by_name["_map"]["offset"] == 0 and by_name["_map"]["kind"] == "struct" \
        and by_name["_map"]["type"] == "Val2", r

    # path -> cumulative offset + terminal field info
    r = json.loads(symbol_search.describe_type(ctl, None, "Mgr", path="_map._Mysize"))
    assert r["offset"] == 16 and r["terminal"] == "_Mysize" \
        and r["kind"] == "uint" and r["size"] == 8, r

    # "->" accepted as "."
    r = json.loads(symbol_search.describe_type(ctl, None, "Mgr", path="_map->_Mysize"))
    assert r.get("offset") == 16, r

    # missing hop surfaces the failure + available fields + partial offset
    r = json.loads(symbol_search.describe_type(ctl, None, "Mgr", path="_map.nope"))
    assert "error" in r and r.get("partial_offset") == 0, r

    # unknown type -> error, no crash
    r = json.loads(symbol_search.describe_type(ctl, None, "DoesNotExist"))
    assert "error" in r, r
    print("  [ok] describe_type (fields / path offset / '->' / missing hop / unknown)")


# --------------------------------------------------------------------------- #
# Layer 2 — DbgHelp smoke test (Windows, skippable)
# --------------------------------------------------------------------------- #

def _can_build():
    if sys.platform != "win32":
        return False, "Windows only"
    try:
        import ctypes  # noqa: F401
        ctypes.WinDLL("dbghelp")
    except Exception as exc:  # pragma: no cover
        return False, f"DbgHelp unavailable: {exc}"
    return True, None


def test_dbghelp_build_current_process():
    ok, reason = _can_build()
    if not ok:
        print(f"  [skip] DbgHelp smoke test: {reason}")
        return
    c = SymbolCache()
    progress_calls = []

    def prog(i, total, name, count):
        progress_calls.append((i, total))

    c.build(os.getpid(), progress=prog)
    assert c.built, "cache not marked built"
    assert c.symbol_count > 0, "no symbols enumerated"
    assert len(c.modules()) > 0
    assert progress_calls, "progress callback never invoked"

    # Pick a real enumerated symbol and round-trip lookup/nearest on it.
    # (A name may exist in several modules; lookup keeps the first insert, so we
    # verify lookup returns SOME entry with that name, and use the address
    # array — which holds every entry — for the exact nearest check.)
    hits = c.search("*", limit=50)
    assert hits, "search returned nothing"
    sample = hits[0]
    lk = c.lookup(sample["name"])
    assert lk and lk["name"] == sample["name"], (lk, sample)
    addr = int(sample["address"], 16)
    n = c.nearest(addr)
    assert n and n["address"] == sample["address"] and n["offset"] == 0, n
    # offset into the symbol
    n2 = c.nearest(addr + 1)
    assert n2["offset"] == 1, n2
    print(f"  [ok] DbgHelp build: {c.symbol_count} symbols / "
          f"{len(c.modules())} modules; lookup+nearest verified")


def test_dbghelp_build_failure_is_graceful():
    """A bogus pid must raise SymbolCacheError."""
    ok, _ = _can_build()
    if not ok:
        print("  [skip] DbgHelp failure test: Windows only")
        return
    c = SymbolCache()
    raised = False
    try:
        c.build(0xFFFFFF)  # almost-certainly-invalid pid
    except SymbolCacheError:
        raised = True
    assert raised, "expected SymbolCacheError for invalid pid"
    assert not c.built
    print("  [ok] invalid pid -> SymbolCacheError (graceful fallback)")


# --------------------------------------------------------------------------- #
# Layer 3 — wiring tests
# --------------------------------------------------------------------------- #

def test_symbol_query_cache_search_and_address():
    ctl = FakeCtl(_toy_cache())

    # global search now allowed with a cache (module optional). A single match
    # is returned as the bare entry dict.
    r = json.loads(symbol_search.query_symbol(
        ctl, cfg=None, symbol="*Entity*", module="", mode="search"))
    assert r["name"] == "CGateEntity::instance" and r["source"] == "symbol_cache", r

    # multiple matches -> {count, matches}
    r = json.loads(symbol_search.query_symbol(
        ctl, cfg=None, symbol="*", module="GateApp", mode="search"))
    assert r["count"] == 3 and r["source"] == "symbol_cache", r

    # single match returns the entry directly
    r = json.loads(symbol_search.query_symbol(
        ctl, cfg=None, symbol="g_player", module="GateApp", mode="search"))
    assert r["name"] == "g_player" and r["address"] == "0x405000", r

    # address mode: exact vs near
    r = json.loads(symbol_search.query_symbol(
        ctl, cfg=None, symbol="0x401000", mode="address"))
    assert r["match_type"] == "exact" and r["name"] == "CGateEntity::instance", r
    r = json.loads(symbol_search.query_symbol(
        ctl, cfg=None, symbol="0x4010a0", mode="address"))
    assert r["match_type"] == "near" and r["offset"] == 0xa0, r

    # search miss
    r = json.loads(symbol_search.query_symbol(
        ctl, cfg=None, symbol="ZZZ*", module="", mode="search"))
    assert r.get("error") and r["source"] == "symbol_cache", r
    print("  [ok] symbol_query cache paths (search/address/miss)")


def test_symbol_query_no_cache_falls_back_to_suggestion():
    # ctl=None -> no cache -> returns "symbol cache not available" error.
    r = json.loads(symbol_search.query_symbol(
        ctl=None, cfg=None, symbol="Foo*instance*", module="", mode="search"))
    assert r.get("error") == "symbol cache not available", r
    assert "suggestion" in r, r
    print("  [ok] no-cache search without module -> suggestion")


def test_config_options():
    from fridamcp.config import Config, load_config
    c = Config(pid=0)
    assert c.symbol_cache_enabled is True
    assert c.cache_build_timeout == 300.0
    assert c.cache_modules == []

    cfg = load_config([
        "--pid", "1",
        "--no-symbol-cache", "--cache-build-timeout", "42",
        "--cache-modules", "GateApp, engine",
    ])
    assert cfg.symbol_cache_enabled is False
    assert cfg.cache_build_timeout == 42.0
    assert cfg.cache_modules == ["GateApp", "engine"]
    print("  [ok] config defaults + CLI overrides")


# --------------------------------------------------------------------------- #
# New feature tests: symbol_type filter + execute_call
# --------------------------------------------------------------------------- #

def test_symbol_type_filter():
    """symbol_type='data' returns only SymTagData entries, 'function' only
    SymTagFunction, '' returns all."""
    c = SymbolCache()
    # tag 7 = Data, tag 5 = Function, tag 10 = PublicSymbol
    c.add_symbol("g_entity", 0x1000, 4, "GateApp", 7, "g_entity", "g_entity")
    c.add_symbol("?GetEntity@C@@...", 0x2000, 32, "GateApp", 5,
                 "C::GetEntity", "?GetEntity@C@@...")
    c.add_symbol("?Create@C@@...", 0x3000, 16, "GateApp", 5,
                 "C::Create", "?Create@C@@...")
    c.add_symbol("?inst@?0??instance@C@@...", 0x4000, 8, "GateApp", 7,
                 "C::instance()::inst", "?inst@?0??instance@C@@...")
    c.finalize()

    # data only -> 2 data symbols
    r = c.search("*", symbol_type="data")
    names = {e["name"] for e in r}
    assert names == {"g_entity", "C::instance()::inst"}, names
    # function only -> 2 function symbols
    r = c.search("*", symbol_type="function")
    names = {e["name"] for e in r}
    assert names == {"C::GetEntity", "C::Create"}, names
    # all -> 4
    r = c.search("*", symbol_type="")
    assert len(r) == 4, len(r)
    # wildcard + type filter combined
    r = c.search("*instance*", symbol_type="data")
    assert len(r) == 1 and r[0]["name"] == "C::instance()::inst", r
    # wildcard + function filter
    r = c.search("*Entity*", symbol_type="function")
    assert len(r) == 1 and r[0]["name"] == "C::GetEntity", r
    print("  [ok] symbol_type filter (data/function/empty)")


def test_symbol_query_symbol_type_wiring():
    """symbol_type param flows from symbol_search.query_symbol through
    _search_via_cache to cache.search."""
    c = SymbolCache()
    c.add_symbol("g_player", 0x1000, 4, "GateApp", 7, "g_player", "g_player")
    c.add_symbol("?GetPlayer@C@@...", 0x2000, 32, "GateApp", 5,
                 "C::GetPlayer", "?GetPlayer@C@@...")
    c.finalize()
    ctl = FakeCtl(c)

    # data-only (1 result → bare entry, no "count" key)
    r = json.loads(symbol_search.query_symbol(
        ctl, cfg=None, symbol="*", module="", mode="search", symbol_type="data"))
    assert r.get("name") == "g_player" and r.get("source") == "symbol_cache", r
    # function-only (1 result → bare entry)
    r = json.loads(symbol_search.query_symbol(
        ctl, cfg=None, symbol="*", module="", mode="search", symbol_type="function"))
    assert r.get("name") == "C::GetPlayer" and r.get("source") == "symbol_cache", r
    # all (2 results → count dict)
    r = json.loads(symbol_search.query_symbol(
        ctl, cfg=None, symbol="*", module="", mode="search"))
    assert r.get("count") == 2 and r.get("source") == "symbol_cache", r
    print("  [ok] symbol_query symbol_type wiring (data/function/all)")


# --------------------------------------------------------------------------- #

def main():
    tests = [
        test_parse_addr,
        test_module_name_from_path,
        test_lookup,
        test_search,
        test_nearest,
        test_type_layout_cache,
        test_class_alias_harvest,
        test_class_alias_indexed_on_add_symbol,
        test_find_type_with_aliases_resolves_bare_name,
        test_describe_type_layout_and_path,
        test_dbghelp_build_current_process,
        test_dbghelp_build_failure_is_graceful,
        test_symbol_query_cache_search_and_address,
        test_symbol_query_no_cache_falls_back_to_suggestion,
        test_config_options,
        test_symbol_type_filter,
        test_symbol_query_symbol_type_wiring,
    ]
    for t in tests:
        print(f"== {t.__name__} ==")
        t()
    print("\nSYMBOL CACHE TESTS PASSED")


if __name__ == "__main__":
    main()
