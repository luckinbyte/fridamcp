@echo off
REM Build gateapp_test.cpp with MSVC x86 (debug info).
REM Produces gateapp_test.exe + gateapp_test.pdb.
REM
REM Usage:
REM   build_gateapp.bat           (auto-detect VS2022)
REM   build_gateapp.bat x64       (build x64 instead of x86)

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
echo [build] using: %VCVARS%

REM ---- set target architecture (default x86 to match GateApp) ----
set "ARCH=x86"
if /i "%~1"=="x64" set "ARCH=x64"

REM ---- activate MSVC environment ----
call "%VCVARS%" %ARCH%
if errorlevel 1 (
    echo ERROR: vcvarsall.bat failed
    exit /b 1
)

REM ---- compile ----
echo [build] compiling gateapp_test.cpp (%ARCH%)...
cl /Zi /EHsc /Fe:gateapp_test.exe gateapp_test.cpp /link kernel32.lib
if errorlevel 1 (
    echo BUILD FAILED
    exit /b 1
)

echo.
echo BUILD OK: gateapp_test.exe + gateapp_test.pdb
echo Run:  gateapp_test.exe
echo.
