@echo off
rem build_wxtrace3.bat -- build wxtrace3.dll (IAT probe for WeChat 4.x native image path)
rem Requirements: MSVC x64 (VS 2022), MANDATORY /guard:cf (WeChat runs with CFG)
setlocal EnableExtensions
pushd "%~dp0"

set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"

where cl.exe >nul 2>nul
if errorlevel 1 (
    if exist "%VCVARS%" (
        echo [build] calling vcvars64.bat
        call "%VCVARS%" >nul
    ) else (
        echo [build] ERROR: cl.exe not found
        echo BUILD_EXIT=1
        popd
        exit /b 1
    )
)

set "CXXFLAGS=/nologo /O2 /MT /EHsc /std:c++17 /utf-8 /W3 /guard:cf /D_CRT_SECURE_NO_WARNINGS /GS-"

echo [build] compiler:
cl 2>&1 | findstr /C:"Version"

del /q wxtrace3.obj wxtrace3.dll wxtrace3.exp wxtrace3.lib 2>nul
echo [build] building wxtrace3.dll
cl %CXXFLAGS% /LD wxtrace3.cpp /Fe:wxtrace3.dll /link /guard:cf /INCREMENTAL:NO
if errorlevel 1 goto fail

echo BUILD_EXIT=0
popd
exit /b 0

:fail
echo BUILD_EXIT=1
popd
exit /b 1

