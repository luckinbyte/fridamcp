@echo off
REM Build deep_fixture.cpp with MSVC x64 + /Zi (debug info for DbgHelp).
setlocal
cd /d "%~dp0"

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
echo ERROR: vcvarsall.bat not found.
exit /b 1

:found
set "ARCH=x64"
if /i "%~1"=="x86" set "ARCH=x86"

call "%VCVARS%" %ARCH%
if errorlevel 1 ( echo ERROR: vcvarsall.bat failed & exit /b 1 )

echo [build] compiling deep_fixture.cpp (%ARCH%)...
cl /Zi /EHsc /Fe:deep_fixture.exe deep_fixture.cpp /link kernel32.lib
if errorlevel 1 ( echo BUILD FAILED & exit /b 1 )

echo.
echo BUILD OK: deep_fixture.exe + deep_fixture.pdb
