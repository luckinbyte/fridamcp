// struct_fixture.cpp — a struct with a known, extractable layout, for testing
// fridamcp's DbgHelp type extraction (symbol_cache._WinDbg.extract_layout).
//
// Built with /Zi so the PDB carries full type info. The exe stays alive
// (Sleep INFINITE) so the test can open it and read its PDB via DbgHelp.
//
// Fields:
//   Fixture: int a; double b; void* c; char name[4]; Inner sub;
//   Inner:   int x; int y;
//   Derived (inheritance): Base { int base_field; } + int derived_field;

#include <cstdio>
#include <windows.h>

struct Inner {
    int x;
    int y;
};

struct Fixture {
    int    a;
    double b;
    void*  c;
    char   name[4];
    Inner  sub;
};

struct Base {
    int base_field;
};

struct Derived : Base {
    int derived_field;
};

Fixture g_fixture = { 42, 3.5, 0, "hi", { 7, 9 } };
Derived g_derived;  // value irrelevant — only the TYPE matters for the extraction test

int main() {
    printf("PID=%lu\n", (unsigned long)GetCurrentProcessId());
    fflush(stdout);
    Sleep(INFINITE);  // keep alive for DbgHelp inspection
    return 0;
}
