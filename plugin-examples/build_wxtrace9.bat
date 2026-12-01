@echo off
rem build_wxtrace9.bat -- build wxtrace9.dll (multi-function entry-hook probe)
setlocal EnableExtensions
pushd "%~dp0"

set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
where cl.exe >nul 2>nul
if errorlevel 1 (
    if exist "%VCVARS%" (
        call "%VCVARS%" >nul
    ) else (
        echo [build] ERROR: cl.exe not found
        echo BUILD_EXIT=1
        popd
        exit /b 1
    )
)

set "CXXFLAGS=/nologo /O2 /MT /EHsc /std:c++17 /utf-8 /W3 /guard:cf /D_CRT_SECURE_NO_WARNINGS /GS-"

del /q wxtrace9.obj wxtrace9.dll wxtrace9.exp wxtrace9.lib 2>nul
echo [build] building wxtrace9.dll
cl %CXXFLAGS% /LD wxtrace9.cpp /Fe:wxtrace9.dll /link /guard:cf /INCREMENTAL:NO
if errorlevel 1 goto fail
echo BUILD_EXIT=0
popd
exit /b 0
:fail
echo BUILD_EXIT=1
popd
exit /b 1

