@echo off
setlocal
set "TARGET=%~dp0..\..\..\binaries\x64\version.dll"
if exist "%TARGET%" (
    del /F /Q "%TARGET%"
    if errorlevel 1 (
        echo [ERROR] Could not remove %TARGET% (close Gates of Hell first).
        exit /b 1
    )
    echo [OK] Removed %TARGET% (Conquest Rouque will now run in DLL-free Manual Save Mode).
) else (
    echo [INFO] %TARGET% is not installed.
)
endlocal
