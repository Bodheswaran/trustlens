@echo off
setlocal
cd /d "%~dp0"
title TrustLens Environment Setup & Dependency Downloader
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup_env.ps1" -IncludeDev
if errorlevel 1 (
    echo.
    echo Setup encountered an error. Review the message above and press any key to close...
    pause >nul
    exit /b 1
)
echo.
pause
