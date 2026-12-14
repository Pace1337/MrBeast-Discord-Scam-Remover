@echo off
setlocal EnableExtensions
title ClickFixGuard
cd /d "%~dp0"

rem ClickFixGuard.cmd - double-click entry point.
rem It only locates the PowerShell engine and starts it with the execution
rem policy bypassed for this one process. No installation, no service, no
rem scheduled task, no registry change.

set "PS1=%~dp0ClickFixGuard.ps1"
if not exist "%PS1%" set "PS1=%~dp0src\ClickFixGuard.ps1"

if not exist "%PS1%" (
    echo.
    echo   ClickFixGuard.ps1 was not found.
    echo.
    echo   Keep ClickFixGuard.cmd and ClickFixGuard.ps1 in the same folder,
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
