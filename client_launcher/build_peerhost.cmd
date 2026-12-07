@echo off
setlocal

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
%PYTHON_CMD% -m pip install --disable-pip-version-check --upgrade "pyinstaller>=6.0,<7" "requests>=2.32,<3"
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
echo [Build] Build complete: "%~dp0dist\PeerHost.exe"
echo [Build] Configure PEERHOST_SERVER_URL (and optional PEERHOST_API_KEY / PEERHOST_LAUNCHER_SHA256)
echo [Build] or place launcher.json beside PeerHost.exe before running.

set "SHOULD_PAUSE=1"
if defined CI set "SHOULD_PAUSE=0"
if /I "%~1"=="--no-pause" set "SHOULD_PAUSE=0"
if "%SHOULD_PAUSE%"=="1" pause
endlocal
