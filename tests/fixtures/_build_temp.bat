@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64
cd /d C:\Users\Administrator\Desktop\ai\fridamcp\fridamcp\tests\fixtures
cl /Zi /EHsc /Fe:deep_fixture.exe deep_fixture.cpp /link kernel32.lib
