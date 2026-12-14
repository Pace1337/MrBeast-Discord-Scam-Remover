@echo off
setlocal EnableExtensions
title MrBeast Discord Scam Remover
cd /d "%~dp0"

rem Double-click this file. It finds the PowerShell engine and runs it.
rem No installation, no service, no scheduled task, no switches.

set "PS1=%~dp0MrBeast-Discord-Scam-Remover.ps1"
if not exist "%PS1%" set "PS1=%~dp0src\MrBeast-Discord-Scam-Remover.ps1"

if not exist "%PS1%" (
    echo.
    echo   I could not find MrBeast-Discord-Scam-Remover.ps1.
    echo   Keep the .cmd and the .ps1 in the same folder, or run the .cmd
    echo   from the repository root.
    echo.
    pause
    exit /b 1
)

where powershell.exe >nul 2>&1
if errorlevel 1 (
    echo.
    echo   Windows PowerShell was not found on this system.
    echo.
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS1%"
set "RC=%ERRORLEVEL%"

if not "%RC%"=="0" (
    echo.
    echo   The tool stopped with exit code %RC%.
    pause
)

endlocal & exit /b %RC%
