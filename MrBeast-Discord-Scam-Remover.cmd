@echo off
setlocal EnableExtensions
title MrBeast Discord Scam Remover
cd /d "%~dp0"

rem MrBeast-Discord-Scam-Remover.cmd - double-click entry point.
rem It only locates the PowerShell engine and starts it with the execution
rem policy bypassed for this one process. No installation, no service, no
rem scheduled task, no registry change.

set "PS1=%~dp0MrBeast-Discord-Scam-Remover.ps1"
if not exist "%PS1%" set "PS1=%~dp0src\MrBeast-Discord-Scam-Remover.ps1"

if not exist "%PS1%" (
    echo.
    echo   MrBeast-Discord-Scam-Remover.ps1 was not found.
    echo.
    echo   Keep MrBeast-Discord-Scam-Remover.cmd and MrBeast-Discord-Scam-Remover.ps1 in the same folder,
    echo   or run this launcher from the repository root.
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

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -Interactive %*
set "RC=%ERRORLEVEL%"

if not "%RC%"=="0" (
    echo.
    echo   The tool stopped with exit code %RC%.
    pause
)

endlocal & exit /b %RC%
