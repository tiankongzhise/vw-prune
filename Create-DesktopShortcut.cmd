@echo off
REM Double-click launcher for Create-DesktopShortcut.ps1 (bypasses PS execution policy for this script only).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Create-DesktopShortcut.ps1"
if errorlevel 1 (
    echo.
    echo Script failed. Please check the error message above.
    pause
    exit /b 1
)
echo.
echo Done. Press any key to close this window.
pause >nul
