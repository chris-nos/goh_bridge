@echo off
setlocal
cd /d "%~dp0"
if not exist "%~dp0version.dll" (
    call "%~dp0build_dll.bat"
    if errorlevel 1 exit /b 1
)
set "TARGET=%~dp0..\..\..\binaries\x64\version.dll"
copy /Y "%~dp0version.dll" "%TARGET%" >nul
if errorlevel 1 (
    echo [ERROR] Could not copy version.dll to %TARGET% (close Gates of Hell first).
    exit /b 1
)
echo [OK] Installed generic version.dll to %TARGET%
endlocal
