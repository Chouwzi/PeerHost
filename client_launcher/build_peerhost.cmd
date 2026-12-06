@echo off
setlocal enabledelayedexpansion

cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel% equ 0 (
    set "PYTHON_CMD=py -3"
) else (
    where python >nul 2>nul
    if %errorlevel% equ 0 (
        set "PYTHON_CMD=python"
    ) else (
        echo [Build] ERROR: Python 3.11+ was not found on PATH.
        exit /b 1
    )
)

echo [Build] Installing build and runtime dependencies...
%PYTHON_CMD% -m pip install --upgrade "pyinstaller>=6.0,<7" "requests>=2.32,<3"
if errorlevel 1 (
    echo [Build] ERROR: Failed to install PyInstaller or requests.
    exit /b 1
)

echo [Build] Building PeerHost Bootstrapper (bootstrap.py)...
%PYTHON_CMD% -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --onefile ^
    --console ^
    --name "PeerHost" ^
    --hidden-import=requests ^
    bootstrap.py
if errorlevel 1 (
    echo [Build] ERROR: PyInstaller build failed.
    exit /b 1
)

echo.
echo [Build] Build complete: %~dp0dist\PeerHost.exe
echo [Build] Configure PEERHOST_SERVER_URL (and optional PEERHOST_API_KEY / PEERHOST_LAUNCHER_SHA256)
echo [Build] or place launcher.json beside PeerHost.exe before running.

if not defined CI (
    if /i not "%~1"=="--no-pause" pause
)
endlocal
