@echo off
REM Build struct_fixture.cpp with MSVC x64 + /Zi (debug info for DbgHelp).
REM Produces struct_fixture.exe + struct_fixture.pdb.
REM
REM Usage:
REM   build_struct_fixture.bat        (auto-detect VS2022, default x64)
REM   build_struct_fixture.bat x86    (build x86 instead)

setlocal
cd /d "%~dp0"

REM ---- find vcvarsall.bat ----
set "VCVARS="
for %%V in (2022 2019 2017) do (
    for %%E in (Community Professional Enterprise) do (
        if exist "C:\Program Files\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvarsall.bat" (
            set "VCVARS=C:\Program Files\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvarsall.bat"
            goto :found
        )
        if exist "C:\Program Files (x86)\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvarsall.bat" (
            set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvarsall.bat"
            goto :found
        )
    )
)
echo ERROR: vcvarsall.bat not found. Install Visual Studio or Build Tools.
exit /b 1

:found
set "ARCH=x64"
if /i "%~1"=="x86" set "ARCH=x86"

call "%VCVARS%" %ARCH%
if errorlevel 1 (
    echo ERROR: vcvarsall.bat failed
    exit /b 1
)

echo [build] compiling struct_fixture.cpp (%ARCH%)...
cl /Zi /EHsc /Fe:struct_fixture.exe struct_fixture.cpp /link kernel32.lib
if errorlevel 1 (
    echo BUILD FAILED
    exit /b 1
)

echo BUILD OK: struct_fixture.exe + struct_fixture.pdb
