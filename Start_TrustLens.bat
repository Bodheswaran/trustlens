@echo off
setlocal
cd /d "%~dp0"
title TrustLens Launcher
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\launch_app.ps1"
if errorlevel 1 (
    echo.
    echo TrustLens exited with an error. Press any key to close...
    pause >nul
)
