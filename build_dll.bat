@echo off
setlocal
cd /d "%~dp0"

set "GPP=C:\Users\sonah\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\g++.exe"
if not exist "%GPP%" (
    for /f "delims=" %%i in ('where g++ 2^>nul') do set "GPP=%%i"
)

if not exist "%GPP%" (
    echo [ERROR] MinGW-w64 g++.exe not found in PATH!
    exit /b 1
)

echo [Bridge] Compiling generic SignPath-ready version.dll with %GPP% ...
"%GPP%" -shared -O2 -s -std=c++17 -static -fno-ident -Wl,--build-id=none -o version.dll version_proxy.cpp version.def -lws2_32 -luser32
if errorlevel 1 (
    echo [ERROR] Compilation failed!
    exit /b 1
)

echo [OK] Built %~dp0version.dll
endlocal
